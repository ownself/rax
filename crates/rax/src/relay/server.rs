use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::config::store::{decode_b64url, encode_b64url, random_bytes_vec};

const PUBKEY_LEN: usize = 32;
const MAX_RELAY_FRAME_BYTES: usize = 4096;

pub fn relay_register_message(nonce: &str, x25519_pk_b64: &str) -> Vec<u8> {
    format!("rax-relay-v1:{nonce}:{x25519_pk_b64}").into_bytes()
}

fn verify_ed25519(ed_pub_raw: &[u8], msg: &[u8], sig_raw: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; 32], _> = ed_pub_raw.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    verifying.verify(msg, &sig).is_ok()
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayServerStats {
    pub ok: bool,
    pub peers_online: usize,
    pub packets_forwarded: u64,
    pub bytes_forwarded: u64,
    pub dropped_unknown_dest: u64,
    pub rejected_auth: u64,
}

struct PeerHandle {
    conn_seq: u64,
    tx: mpsc::UnboundedSender<Message>,
}

struct RelayState {
    peers: Mutex<HashMap<String, PeerHandle>>,
    next_seq: AtomicU64,
    packets_forwarded: AtomicU64,
    bytes_forwarded: AtomicU64,
    dropped_unknown_dest: AtomicU64,
    rejected_auth: AtomicU64,
}

impl RelayState {
    fn new() -> Self {
        Self {
            peers: Mutex::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
            packets_forwarded: AtomicU64::new(0),
            bytes_forwarded: AtomicU64::new(0),
            dropped_unknown_dest: AtomicU64::new(0),
            rejected_auth: AtomicU64::new(0),
        }
    }

    async fn stats(&self) -> RelayServerStats {
        let peers_online = self.peers.lock().await.len();
        RelayServerStats {
            ok: true,
            peers_online,
            packets_forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            bytes_forwarded: self.bytes_forwarded.load(Ordering::Relaxed),
            dropped_unknown_dest: self.dropped_unknown_dest.load(Ordering::Relaxed),
            rejected_auth: self.rejected_auth.load(Ordering::Relaxed),
        }
    }
}

pub struct RaxRelayServer {
    listen_addr: SocketAddr,
    url: String,
    state: Arc<RelayState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RaxRelayServer {
    pub async fn start(listen_address: &str, listen_port: u16) -> Result<Self> {
        let bind_str = if listen_address.contains(':') {
            format!("[{listen_address}]:{listen_port}")
        } else {
            format!("{listen_address}:{listen_port}")
        };
        let listener = TcpListener::bind(&bind_str).await?;
        let local_addr = listener.local_addr()?;
        let host_label = if listen_address == "0.0.0.0" {
            "127.0.0.1"
        } else {
            listen_address
        };
        let url = if host_label.contains(':') {
            format!("ws://[{host_label}]:{}/relay", local_addr.port())
        } else {
            format!("ws://{host_label}:{}/relay", local_addr.port())
        };

        let state = Arc::new(RelayState::new());
        let app = Router::new()
            .route("/health", get(health_handler))
            .route("/relay", get(ws_handler))
            .route("/", get(root_handler))
            .with_state(state.clone());

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
        });

        Ok(Self {
            listen_addr: local_addr,
            url,
            state,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub async fn stats(&self) -> RelayServerStats {
        self.state.stats().await
    }

    pub async fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        {
            let mut peers = self.state.peers.lock().await;
            peers.clear();
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

async fn health_handler(State(state): State<Arc<RelayState>>) -> Json<RelayServerStats> {
    Json(state.stats().await)
}

async fn root_handler() -> &'static str {
    "rax E2EE relay (connect via WebSocket on /relay)"
}

async fn ws_handler(
    State(state): State<Arc<RelayState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    ws.max_message_size(MAX_RELAY_FRAME_BYTES)
        .on_upgrade(move |socket| handle_ws(socket, state, addr))
}

#[derive(Deserialize)]
struct ControlMsg {
    #[serde(rename = "type")]
    kind: Option<String>,
    pk: Option<String>,
    #[serde(rename = "edPk")]
    ed_pk: Option<String>,
    sig: Option<String>,
}

async fn handle_ws(socket: WebSocket, state: Arc<RelayState>, remote_addr: SocketAddr) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let nonce = encode_b64url(&random_bytes_vec(24));
    let conn_seq = state.next_seq.fetch_add(1, Ordering::Relaxed);
    let remote_ip = remote_addr.ip().to_string();

    let challenge = serde_json::json!({ "type": "challenge", "nonce": nonce }).to_string();
    if out_tx.send(Message::Text(challenge.into())).is_err() {
        writer.abort();
        return;
    }

    let mut registered_pk_hex: Option<String> = None;
    let mut registered_pk_bytes: Option<[u8; PUBKEY_LEN]> = None;

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Text(text) => {
                let Ok(ctrl) = serde_json::from_str::<ControlMsg>(&text) else {
                    break;
                };
                match ctrl.kind.as_deref() {
                    Some("ping") => {
                        let _ = out_tx.send(Message::Text(r#"{"type":"pong"}"#.into()));
                    }
                    Some("register") => {
                        let (Some(pk_b64), Some(ed_pk_b64), Some(sig_b64)) =
                            (ctrl.pk, ctrl.ed_pk, ctrl.sig)
                        else {
                            state.rejected_auth.fetch_add(1, Ordering::Relaxed);
                            let _ = out_tx.send(Message::Text(
                                r#"{"type":"error","message":"invalid register payload"}"#.into(),
                            ));
                            break;
                        };
                        let Ok(x_bytes) = decode_b64url(&pk_b64) else {
                            state.rejected_auth.fetch_add(1, Ordering::Relaxed);
                            break;
                        };
                        let Ok(ed_bytes) = decode_b64url(&ed_pk_b64) else {
                            state.rejected_auth.fetch_add(1, Ordering::Relaxed);
                            break;
                        };
                        let Ok(sig_bytes) = decode_b64url(&sig_b64) else {
                            state.rejected_auth.fetch_add(1, Ordering::Relaxed);
                            break;
                        };
                        let Ok(x_arr): Result<[u8; PUBKEY_LEN], _> = x_bytes.try_into() else {
                            state.rejected_auth.fetch_add(1, Ordering::Relaxed);
                            break;
                        };
                        let to_verify = relay_register_message(&nonce, &pk_b64);
                        if !verify_ed25519(&ed_bytes, &to_verify, &sig_bytes) {
                            state.rejected_auth.fetch_add(1, Ordering::Relaxed);
                            let _ = out_tx.send(Message::Text(
                                r#"{"type":"error","message":"invalid signature"}"#.into(),
                            ));
                            break;
                        }
                        let pk_hex = hex::encode(x_arr);
                        {
                            let mut peers = state.peers.lock().await;
                            peers.insert(
                                pk_hex.clone(),
                                PeerHandle {
                                    conn_seq,
                                    tx: out_tx.clone(),
                                },
                            );
                        }
                        registered_pk_hex = Some(pk_hex);
                        registered_pk_bytes = Some(x_arr);
                        let resp = serde_json::json!({
                            "type": "registered",
                            "observedIp": remote_ip,
                        })
                        .to_string();
                        let _ = out_tx.send(Message::Text(resp.into()));
                    }
                    _ => {
                        state.rejected_auth.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            Message::Binary(frame) => {
                let Some(src_pk) = registered_pk_bytes else {
                    continue;
                };
                if frame.len() <= PUBKEY_LEN {
                    continue;
                }
                let dest_hex = hex::encode(&frame[..PUBKEY_LEN]);
                let dest_tx = {
                    let peers = state.peers.lock().await;
                    peers.get(&dest_hex).map(|p| p.tx.clone())
                };
                let Some(dest_tx) = dest_tx else {
                    state.dropped_unknown_dest.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let payload = &frame[PUBKEY_LEN..];
                let mut out = Vec::with_capacity(PUBKEY_LEN + payload.len());
                out.extend_from_slice(&src_pk);
                out.extend_from_slice(payload);
                if dest_tx.send(Message::Binary(out.into())).is_ok() {
                    state.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                    state
                        .bytes_forwarded
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
            }
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }

    if let Some(pk_hex) = registered_pk_hex {
        let mut peers = state.peers.lock().await;
        if peers.get(&pk_hex).is_some_and(|p| p.conn_seq == conn_seq) {
            peers.remove(&pk_hex);
        }
    }
    drop(out_tx);
    writer.abort();
}
