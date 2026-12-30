use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use ed25519_dalek::Signer;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMsg;

use crate::config::store::{LoadedIdentity, encode_b64url};
use crate::relay::server::relay_register_message;
use crate::transport::agent_net::{RaxEndpoint, VirtualLink};

const PUBKEY_LEN: usize = 32;

pub struct RelayClient {
    endpoint: RaxEndpoint,
    link_cost: u8,
    ws_out_tx: Arc<Mutex<Option<mpsc::UnboundedSender<WsMsg>>>>,
    links: Arc<Mutex<HashMap<[u8; PUBKEY_LEN], VirtualLink>>>,
    observed_ip: Arc<Mutex<String>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Deserialize)]
struct RelayControl {
    #[serde(rename = "type")]
    kind: Option<String>,
    nonce: Option<String>,
    #[serde(rename = "observedIp")]
    observed_ip: Option<String>,
    message: Option<String>,
}

impl RelayClient {
    pub async fn connect(
        relay_url: String,
        identity: LoadedIdentity,
        endpoint: RaxEndpoint,
        link_cost: u8,
        auto_reconnect: bool,
        timeout_ms: u64,
    ) -> Result<Self> {
        let normalized_url = if let Some(rest) = relay_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else if let Some(rest) = relay_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else {
            relay_url
        };

        let ws_out_tx: Arc<Mutex<Option<mpsc::UnboundedSender<WsMsg>>>> =
            Arc::new(Mutex::new(None));
        let links: Arc<Mutex<HashMap<[u8; PUBKEY_LEN], VirtualLink>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let observed_ip = Arc::new(Mutex::new(String::new()));

        let (ready_tx, ready_rx) = oneshot::channel::<Result<String>>();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let ws_out_ref = ws_out_tx.clone();
        let links_ref = links.clone();
        let observed_ref = observed_ip.clone();
        let endpoint_ref = endpoint.clone();

        let task = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);

            loop {
                let conn_res = connect_async(&normalized_url).await;
                let (ws_stream, _) = match conn_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Err(anyhow::anyhow!(
                                "failed to connect to relay {normalized_url}: {e}"
                            )));
                            return;
                        }
                        if !auto_reconnect {
                            return;
                        }
                        tokio::select! {
                            _ = &mut shutdown_rx => return,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                        }
                    }
                };

                let (mut ws_sink, mut ws_read) = ws_stream.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<WsMsg>();
                *ws_out_ref.lock().await = Some(tx.clone());

                let writer = tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if ws_sink.send(msg).await.is_err() {
                            break;
                        }
                    }
                });

                let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
                ping_interval.tick().await;
                let mut registered = false;

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => {
                            *ws_out_ref.lock().await = None;
                            writer.abort();
                            return;
                        }
                        _ = ping_interval.tick(), if registered => {
                            let _ = tx.send(WsMsg::Text(r#"{"type":"ping"}"#.into()));
                        }
                        next_msg = ws_read.next() => {
                            match next_msg {
                                Some(Ok(WsMsg::Text(text))) => {
                                    let Ok(ctrl) = serde_json::from_str::<RelayControl>(&text) else { continue; };
                                    match ctrl.kind.as_deref() {
                                        Some("challenge") => {
                                            if let Some(nonce) = ctrl.nonce {
                                                let to_sign = relay_register_message(&nonce, &identity.x25519_public_key_b64);
                                                let sig = identity.ed25519_signing_key.sign(&to_sign);
                                                let reg = serde_json::json!({
                                                    "type": "register",
                                                    "pk": identity.x25519_public_key_b64,
                                                    "edPk": identity.ed25519_public_key_b64,
                                                    "sig": encode_b64url(&sig.to_bytes()),
                                                }).to_string();
                                                let _ = tx.send(WsMsg::Text(reg.into()));
                                            }
                                        }
                                        Some("registered") => {
                                            registered = true;
                                            let ip = ctrl.observed_ip.unwrap_or_default();
                                            *observed_ref.lock().await = ip.clone();
                                            if let Some(rtx) = ready_tx.take() {
                                                let _ = rtx.send(Ok(ip));
                                            }
                                        }
                                        Some("error") => {
                                            if !registered {
                                                if let Some(rtx) = ready_tx.take() {
                                                    let _ = rtx.send(Err(anyhow::anyhow!(
                                                        "relay auth error: {}",
                                                        ctrl.message.unwrap_or_else(|| "unknown".into())
                                                    )));
                                                }
                                                writer.abort();
                                                return;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                Some(Ok(WsMsg::Binary(bytes))) => {
                                    if bytes.len() <= PUBKEY_LEN {
                                        continue;
                                    }
                                    let mut src_pk = [0u8; PUBKEY_LEN];
                                    src_pk.copy_from_slice(&bytes[..PUBKEY_LEN]);
                                    let datagram = bytes[PUBKEY_LEN..].to_vec();
                                    let link = get_or_create_link_inner(
                                        &endpoint_ref,
                                        &links_ref,
                                        &ws_out_ref,
                                        link_cost,
                                        src_pk,
                                    ).await;
                                    link.deliver(datagram);
                                }
                                Some(Ok(WsMsg::Close(_))) | Some(Err(_)) | None => {
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }

                *ws_out_ref.lock().await = None;
                writer.abort();

                if !registered {
                    if let Some(rtx) = ready_tx.take() {
                        let _ = rtx.send(Err(anyhow::anyhow!(
                            "relay connection closed before registration"
                        )));
                    }
                    return;
                }
                if !auto_reconnect {
                    return;
                }
                tokio::select! {
                    _ = &mut shutdown_rx => return,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
        });

        match tokio::time::timeout(Duration::from_millis(timeout_ms), ready_rx).await {
            Ok(Ok(Ok(_))) => Ok(Self {
                endpoint,
                link_cost,
                ws_out_tx,
                links,
                observed_ip,
                shutdown_tx: Some(shutdown_tx),
                task: Some(task),
            }),
            Ok(Ok(Err(e))) => {
                let _ = shutdown_tx.send(());
                task.abort();
                Err(e)
            }
            Ok(Err(_)) => {
                let _ = shutdown_tx.send(());
                task.abort();
                bail!("relay registration cancelled")
            }
            Err(_) => {
                let _ = shutdown_tx.send(());
                task.abort();
                bail!("relay registration timed out")
            }
        }
    }

    pub async fn observed_ip(&self) -> String {
        self.observed_ip.lock().await.clone()
    }

    pub async fn get_or_create_link(&self, remote_pk: [u8; PUBKEY_LEN]) -> VirtualLink {
        get_or_create_link_inner(
            &self.endpoint,
            &self.links,
            &self.ws_out_tx,
            self.link_cost,
            remote_pk,
        )
        .await
    }

    pub async fn close(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let existing: Vec<VirtualLink> = self.links.lock().await.drain().map(|(_, v)| v).collect();
        for link in existing {
            link.close();
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(300), task).await;
        }
    }
}

async fn get_or_create_link_inner(
    endpoint: &RaxEndpoint,
    links: &Arc<Mutex<HashMap<[u8; PUBKEY_LEN], VirtualLink>>>,
    ws_out_tx: &Arc<Mutex<Option<mpsc::UnboundedSender<WsMsg>>>>,
    link_cost: u8,
    remote_pk: [u8; PUBKEY_LEN],
) -> VirtualLink {
    let mut guard = links.lock().await;
    if let Some(existing) = guard.get(&remote_pk) {
        return existing.clone();
    }

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let ws_ref = ws_out_tx.clone();
    tokio::spawn(async move {
        while let Some(datagram) = out_rx.recv().await {
            let maybe_tx = ws_ref.lock().await.clone();
            if let Some(tx) = maybe_tx {
                let mut frame = Vec::with_capacity(PUBKEY_LEN + datagram.len());
                frame.extend_from_slice(&remote_pk);
                frame.extend_from_slice(&datagram);
                let _ = tx.send(WsMsg::Binary(frame.into()));
            }
        }
    });

    let link = endpoint.create_link(link_cost, out_tx).await;
    guard.insert(remote_pk, link.clone());
    link
}
