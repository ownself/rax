use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use futures_util::{SinkExt, StreamExt};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::config::store::{encode_b64url, random_bytes_vec};

pub const TUNNEL_MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
pub const MCP_SSE_KEEPALIVE_MS: u64 = 15_000;

const FORWARDED_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
];

#[derive(Clone, Debug)]
pub struct TunnelHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct TunnelHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

pub type TunnelHttpFuture = Pin<Box<dyn Future<Output = Result<TunnelHttpResponse>> + Send>>;

pub trait TunnelHandler: Send + Sync + 'static {
    fn handle_http(&self, req: TunnelHttpRequest, cancel: CancellationToken) -> TunnelHttpFuture;
    fn on_ws_open(&self, _conn_id: String, _path: String) {}
    fn on_ws_message(&self, _conn_id: String, _data: String) {}
    fn on_ws_close(&self, _conn_id: String) {}
    fn ws_enabled(&self) -> bool {
        false
    }
}

struct TunnelState {
    token: String,
    keepalive_ms: u64,
    handler: Arc<dyn TunnelHandler>,
    pending_mcp: Mutex<HashMap<String, CancellationToken>>,
    active_cancels: Mutex<HashMap<u64, CancellationToken>>,
    next_req_id: AtomicU64,
    ws_conns: Mutex<HashMap<String, mpsc::UnboundedSender<WsMsg>>>,
    next_ws_id: AtomicU64,
}

pub struct RunTunnel {
    pub url: String,
    pub ws_url: String,
    pub token: String,
    state: Arc<TunnelState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunTunnel {
    pub async fn start(handler: Arc<dyn TunnelHandler>, keepalive_ms: Option<u64>) -> Result<Self> {
        let token = encode_b64url(&random_bytes_vec(32));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let url = format!("http://127.0.0.1:{port}");
        let ws_url = format!("ws://127.0.0.1:{port}");

        let state = Arc::new(TunnelState {
            token: token.clone(),
            keepalive_ms: keepalive_ms.unwrap_or(MCP_SSE_KEEPALIVE_MS),
            handler,
            pending_mcp: Mutex::new(HashMap::new()),
            active_cancels: Mutex::new(HashMap::new()),
            next_req_id: AtomicU64::new(1),
            ws_conns: Mutex::new(HashMap::new()),
            next_ws_id: AtomicU64::new(1),
        });

        let app = Router::new()
            .route("/", any(tunnel_dispatch))
            .route("/{*rest}", any(tunnel_dispatch))
            .with_state(state.clone());

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            url,
            ws_url,
            token,
            state,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn send_ws(&self, conn_id: &str, data: String) {
        if let Some(tx) = self.state.ws_conns.lock().unwrap().get(conn_id) {
            let _ = tx.send(WsMsg::Text(data.into()));
        }
    }

    pub fn close_ws(&self, conn_id: &str) {
        if let Some(tx) = self.state.ws_conns.lock().unwrap().remove(conn_id) {
            let _ = tx.send(WsMsg::Close(None));
        }
    }

    pub async fn close(&mut self) {
        {
            let mut cancels = self.state.active_cancels.lock().unwrap();
            for (_, c) in cancels.drain() {
                c.cancel();
            }
        }
        {
            let mut pending = self.state.pending_mcp.lock().unwrap();
            for (_, c) in pending.drain() {
                c.cancel();
            }
        }
        {
            let mut ws = self.state.ws_conns.lock().unwrap();
            for (_, tx) in ws.drain() {
                let _ = tx.send(WsMsg::Close(None));
            }
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
        }
    }
}

fn same_token(given: &str, expected: &str) -> bool {
    let a = given.as_bytes();
    let b = expected.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn authorized_path(url_with_query: &str, headers: &HeaderMap, token: &str) -> Option<String> {
    let target = if url_with_query.is_empty() {
        "/"
    } else {
        url_with_query
    };
    if let Some(after_t) = target.strip_prefix("/t/") {
        if let Some(slash) = after_t.find('/') {
            let raw_tok = &after_t[..slash];
            let rest = &after_t[slash..];
            if let Ok(decoded) = percent_decode_str(raw_tok).decode_utf8() {
                if same_token(&decoded, token) {
                    return Some(rest.to_string());
                }
            }
        }
        return None;
    }
    let auth = headers.get("authorization")?.to_str().ok()?;
    let bearer = auth.strip_prefix("Bearer ")?;
    same_token(bearer, token).then(|| target.to_string())
}

fn accepts_sse(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get("accept").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    accept.split(',').any(|part| {
        part.trim()
            .split(';')
            .next()
            .map(|s| s.trim().eq_ignore_ascii_case("text/event-stream"))
            .unwrap_or(false)
    })
}

enum McpEvent {
    Call { key: String, raw_id: Value },
    Cancel { key: String },
}

fn rpc_id_key(id: &Value) -> Option<String> {
    if let Some(s) = id.as_str() {
        Some(format!("string:{s}"))
    } else if let Some(n) = id.as_i64() {
        Some(format!("number:{n}"))
    } else if let Some(n) = id.as_u64() {
        Some(format!("number:{n}"))
    } else {
        id.as_f64().map(|n| format!("number:{n}"))
    }
}

fn parse_mcp_event(method: &str, request_path: &str, body: &[u8]) -> Option<McpEvent> {
    if method != "POST" || request_path.split('?').next() != Some("/mcp/rax_exec") {
        return None;
    }
    let parsed: Value = serde_json::from_slice(body).ok()?;
    if parsed.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return None;
    }
    let rpc_method = parsed.get("method").and_then(|v| v.as_str())?;
    if rpc_method == "tools/call" {
        let id = parsed.get("id")?.clone();
        let key = rpc_id_key(&id)?;
        return Some(McpEvent::Call { key, raw_id: id });
    }
    if parsed.get("id").is_none() && rpc_method == "notifications/cancelled" {
        let req_id = parsed.get("params")?.get("requestId")?;
        let key = rpc_id_key(req_id)?;
        return Some(McpEvent::Cancel { key });
    }
    None
}

async fn tunnel_dispatch(
    State(state): State<Arc<TunnelState>>,
    req: Request,
) -> axum::response::Response {
    let (mut parts, body) = req.into_parts();
    let url_with_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let Some(request_path) = authorized_path(&url_with_query, &parts.headers, &state.token) else {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    };

    let is_ws_upgrade = parts
        .headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    if is_ws_upgrade {
        if !state.handler.ws_enabled() {
            return (StatusCode::NOT_FOUND, "WebSocket not enabled").into_response();
        }
        let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(u) => u,
            Err(rej) => return rej.into_response(),
        };
        let state_ws = state.clone();
        let ws_path = request_path.clone();
        return upgrade
            .on_upgrade(move |socket| handle_tunnel_ws(socket, state_ws, ws_path))
            .into_response();
    }

    let method = parts.method.as_str().to_string();
    let sse_requested = accepts_sse(&parts.headers);
    let mut forwarded_headers = Vec::new();
    for (k, v) in &parts.headers {
        let lower = k.as_str().to_ascii_lowercase();
        if FORWARDED_HEADERS.contains(&lower.as_str()) {
            if let Ok(vs) = v.to_str() {
                forwarded_headers.push((lower, vs.to_string()));
            }
        }
    }

    let body_bytes = match axum::body::to_bytes(body, TUNNEL_MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response(),
    };
    let body_opt = if body_bytes.is_empty() {
        None
    } else {
        Some(body_bytes.to_vec())
    };

    let mcp_ev = body_opt
        .as_deref()
        .and_then(|b| parse_mcp_event(&method, &request_path, b));

    if let Some(McpEvent::Cancel { key }) = &mcp_ev {
        if let Some(cancel) = state.pending_mcp.lock().unwrap().remove(key) {
            cancel.cancel();
        }
        return StatusCode::ACCEPTED.into_response();
    }

    let cancel = CancellationToken::new();
    let req_id = state.next_req_id.fetch_add(1, Ordering::Relaxed);
    state
        .active_cancels
        .lock()
        .unwrap()
        .insert(req_id, cancel.clone());

    if let Some(McpEvent::Call { key, raw_id }) = mcp_ev {
        if sse_requested {
            state.pending_mcp.lock().unwrap().insert(key.clone(), cancel.clone());
            let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, std::io::Error>>();
            let state_c = state.clone();
            let req_obj = TunnelHttpRequest {
                method,
                path: request_path,
                headers: forwarded_headers,
                body: body_opt,
            };
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from_static(b": waiting\n\n")));
                let mut call_fut = state_c.handler.handle_http(req_obj, cancel.clone());
                let keepalive_ms = state_c.keepalive_ms;
                let mut keepalive_interval = if keepalive_ms > 0 {
                    Some(tokio::time::interval(Duration::from_millis(keepalive_ms)))
                } else {
                    None
                };
                if let Some(ref mut iv) = keepalive_interval {
                    iv.tick().await;
                }

                let final_payload: Value = loop {
                    tokio::select! {
                        res = &mut call_fut => {
                            break match res {
                                Ok(r) if r.status == 200 => {
                                    if let Some(b) = r.body {
                                        serde_json::from_slice(&b).unwrap_or_else(|_| json!({
                                            "jsonrpc": "2.0",
                                            "id": raw_id,
                                            "error": { "code": -32603, "message": "Invalid JSON tool response." }
                                        }))
                                    } else {
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": raw_id,
                                            "error": { "code": -32603, "message": "Empty tool response." }
                                        })
                                    }
                                }
                                Ok(_) => json!({
                                    "jsonrpc": "2.0",
                                    "id": raw_id,
                                    "error": { "code": -32603, "message": "Tool request could not be completed." }
                                }),
                                Err(e) => json!({
                                    "jsonrpc": "2.0",
                                    "id": raw_id,
                                    "error": {
                                        "code": if cancel.is_cancelled() { -32800 } else { -32603 },
                                        "message": e.to_string()
                                    }
                                }),
                            };
                        }
                        _ = cancel.cancelled() => {
                            break json!({
                                "jsonrpc": "2.0",
                                "id": raw_id,
                                "error": { "code": -32800, "message": "Request cancelled." }
                            });
                        }
                        _ = async {
                            match &mut keepalive_interval {
                                Some(iv) => iv.tick().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            if tx.send(Ok(Bytes::from_static(b": waiting\n\n"))).is_err() {
                                cancel.cancel();
                                break Value::Null;
                            }
                        }
                    }
                };

                state_c.pending_mcp.lock().unwrap().remove(&key);
                state_c.active_cancels.lock().unwrap().remove(&req_id);
                if !final_payload.is_null() {
                    let msg = format!("event: message\ndata: {}\n\n", final_payload);
                    let _ = tx.send(Ok(Bytes::from(msg)));
                }
            });

            let stream = UnboundedReceiverStream::new(rx);
            let mut resp = axum::response::Response::new(Body::from_stream(stream));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("text/event-stream"));
            resp.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-cache"));
            return resp;
        }
        state.pending_mcp.lock().unwrap().insert(key.clone(), cancel.clone());
        let call_fut = state.handler.handle_http(
            TunnelHttpRequest {
                method,
                path: request_path,
                headers: forwarded_headers,
                body: body_opt,
            },
            cancel.clone(),
        );
        let resp = tokio::select! {
            res = call_fut => build_http_response(res),
            _ = cancel.cancelled() => {
                let body = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": raw_id,
                    "error": { "code": -32800, "message": "Request cancelled." }
                })).unwrap_or_default();
                let mut r = axum::response::Response::new(Body::from(body));
                *r.status_mut() = StatusCode::OK;
                r.headers_mut().insert("content-type", HeaderValue::from_static("application/json"));
                r
            }
        };
        state.pending_mcp.lock().unwrap().remove(&key);
        state.active_cancels.lock().unwrap().remove(&req_id);
        return resp;
    }

    let res = state
        .handler
        .handle_http(
            TunnelHttpRequest {
                method,
                path: request_path,
                headers: forwarded_headers,
                body: body_opt,
            },
            cancel,
        )
        .await;
    state.active_cancels.lock().unwrap().remove(&req_id);
    build_http_response(res)
}

fn build_http_response(res: Result<TunnelHttpResponse>) -> axum::response::Response {
    match res {
        Ok(r) => {
            let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let body = r.body.map(Body::from).unwrap_or_else(Body::empty);
            let mut resp = axum::response::Response::new(body);
            *resp.status_mut() = status;
            for (k, v) in r.headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    resp.headers_mut().insert(hn, hv);
                }
            }
            resp
        }
        Err(e) => (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

async fn handle_tunnel_ws(socket: WebSocket, state: Arc<TunnelState>, ws_path: String) {
    let conn_id = format!("ws_{}", state.next_ws_id.fetch_add(1, Ordering::Relaxed));
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WsMsg>();
    state
        .ws_conns
        .lock()
        .unwrap()
        .insert(conn_id.clone(), out_tx);
    state.handler.on_ws_open(conn_id.clone(), ws_path);

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            WsMsg::Text(t) => state.handler.on_ws_message(conn_id.clone(), t.to_string()),
            WsMsg::Binary(b) => {
                state
                    .handler
                    .on_ws_message(conn_id.clone(), String::from_utf8_lossy(&b).to_string());
            }
            WsMsg::Close(_) => break,
            _ => {}
        }
    }

    state.ws_conns.lock().unwrap().remove(&conn_id);
    writer.abort();
    state.handler.on_ws_close(conn_id);
}
