use std::collections::HashMap;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_net_core::Priority;
use anyhow::{Result, bail};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::cli::terminal::{RawTerminalGuard, terminal_size_or_default};
use crate::config::store::{
    PairedHost, RaxStore, decode_b64url, now_unix_ms, random_bytes_vec,
};
use crate::exec::codex_relay::{CodexExecServerRelay, CodexRelayCallbacks};
use crate::exec::executor::{AuditEvent, LocalExecutor, LocalExecutorOptions};
use crate::exec::mcp_server::handle_exec_mcp_request;
use crate::exec::pi_router::handle_pi_exec_request;
use crate::host::daemon::which_binary;
use crate::protocol::messages::{AgentKind, CodexMode, ControlMessage, WorkspaceMeta};
use crate::protocol::streams::{
    DecodedStream, ReverseHttpReqMeta, ReverseHttpResMeta, STREAM_KIND_PTY_IN,
    decode_incoming_stream, encode_pty_stream_header, encode_reverse_http_res,
};
use crate::transport::agent_net::{
    ConnectToHostOptions, RaxConnHandle, connect_to_host, default_auth_handshake_payload,
};

pub struct RunAgentOptions {
    pub store: RaxStore,
    pub host: PairedHost,
    pub agent: AgentKind,
    pub agent_args: Vec<String>,
    pub workspace_root: PathBuf,
    pub allow_outside: bool,
    pub codex_mode: Option<CodexMode>,
    pub codex_binary_path: Option<PathBuf>,
    pub keepalive_interval_ms: u64,
    pub tty: Option<bool>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub attach_terminal: bool,
    pub on_stdout: Option<Arc<dyn Fn(&[u8]) + Send + Sync>>,
    pub on_audit: Option<Arc<dyn Fn(AuditEvent) + Send + Sync>>,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug)]
pub struct RunAgentResult {
    pub exit_code: Option<i32>,
    pub tool_calls: usize,
    pub denied_calls: usize,
}

struct ClientCodexCallbacks {
    conn: RaxConnHandle,
    session_id: String,
    closed: Arc<AtomicBool>,
}

impl CodexRelayCallbacks for ClientCodexCallbacks {
    fn send_message(&self, conn_id: &str, data: String) {
        if !self.closed.load(Ordering::SeqCst) {
            let _ = self.conn.send_control(&ControlMessage::WsMessage {
                session_id: self.session_id.clone(),
                conn_id: conn_id.to_string(),
                data,
            });
        }
    }

    fn send_close(&self, conn_id: &str) {
        if !self.closed.load(Ordering::SeqCst) {
            let _ = self.conn.send_control(&ControlMessage::WsClose {
                session_id: self.session_id.clone(),
                conn_id: conn_id.to_string(),
            });
        }
    }
}

fn platform_label() -> &'static str {
    if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    }
}

fn arch_label() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

pub async fn run_remote_agent(opts: RunAgentOptions) -> Result<RunAgentResult> {
    let identity = opts.store.load_or_create_identity(None)?;
    let tool_calls = Arc::new(AtomicUsize::new(0));
    let denied_calls = Arc::new(AtomicUsize::new(0));

    let tc_audit = tool_calls.clone();
    let dc_audit = denied_calls.clone();
    let user_audit = opts.on_audit.clone();

    let executor = LocalExecutor::new(LocalExecutorOptions {
        workspace_root: opts.workspace_root,
        allow_outside: opts.allow_outside,
        home_dir: None,
        rg_path: None,
        shell: None,
        on_audit: Some(Arc::new(move |ev: AuditEvent| {
            tc_audit.fetch_add(1, Ordering::Relaxed);
            if !ev.allowed {
                dc_audit.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(cb) = &user_audit {
                cb(ev);
            }
        })),
    });

    let pk_vec = decode_b64url(&opts.host.public_key)?;
    let host_pk: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid host public key length"))?;

    let payload = default_auth_handshake_payload(
        Some(&opts.store),
        &identity,
        Some(opts.host.mesh_id.as_deref()),
    );

    let client_sess = connect_to_host(ConnectToHostOptions {
        identity: identity.clone(),
        host_public_key: host_pk,
        host_address: opts.host.address.clone(),
        host_port: opts.host.port,
        relay_url: opts.host.relay_url.clone(),
        handshake_payload: payload,
        udp: true,
        timeout_ms: opts.timeout_ms,
    })
    .await?;

    let (conn, mut ctrl_rx, mut streams_rx, _hello_ack, closer) = client_sess.into_parts();
    let session_id = hex::encode(random_bytes_vec(8));
    let session_closed = Arc::new(AtomicBool::new(false));
    let pending_http: Arc<Mutex<HashMap<u32, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let local_codex_path = opts
        .codex_binary_path
        .or_else(|| which_binary("codex"));
    let local_has_codex = local_codex_path.is_some();

    let codex_relay = if opts.agent == AgentKind::Codex {
        local_codex_path.map(|codex_path| {
            Arc::new(CodexExecServerRelay::new(
                executor.workspace_root.clone(),
                Some(codex_path),
                None,
                Arc::new(ClientCodexCallbacks {
                    conn: conn.clone(),
                    session_id: session_id.clone(),
                    closed: session_closed.clone(),
                }),
            ))
        })
    } else {
        None
    };

    let attach_terminal = opts.attach_terminal;
    let is_tty = opts.tty.unwrap_or_else(|| {
        attach_terminal && io::stdin().is_terminal() && io::stdout().is_terminal()
    });
    let (default_cols, default_rows) = if is_tty {
        terminal_size_or_default()
    } else {
        (120, 36)
    };
    let cols = opts.cols.unwrap_or(default_cols);
    let rows = opts.rows.unwrap_or(default_rows);

    let write_out: Arc<dyn Fn(&[u8]) + Send + Sync> = opts.on_stdout.unwrap_or_else(|| {
        Arc::new(|chunk: &[u8]| {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(chunk);
            let _ = stdout.flush();
        })
    });

    // Channel to observe PTY stdout EOF
    let (pty_out_done_tx, pty_out_done_rx) = oneshot::channel::<()>();
    let pty_out_done_tx = Arc::new(Mutex::new(Some(pty_out_done_tx)));
    let pty_out_seen = Arc::new(AtomicBool::new(false));

    // Spawn incoming stream handler (PtyOut + ReverseHttpReq)
    let sid_streams = session_id.clone();
    let exec_streams = executor.clone();
    let conn_streams = conn.clone();
    let pending_streams = pending_http.clone();
    let closed_streams = session_closed.clone();
    let write_out_streams = write_out.clone();
    let pty_out_seen_streams = pty_out_seen.clone();
    let pty_out_done_streams = pty_out_done_tx.clone();

    let streams_task = tokio::spawn(async move {
        while let Some(recv_stream) = streams_rx.recv().await {
            let sid = sid_streams.clone();
            let exec = exec_streams.clone();
            let conn = conn_streams.clone();
            let pending = pending_streams.clone();
            let closed = closed_streams.clone();
            let write_out = write_out_streams.clone();
            let pty_seen = pty_out_seen_streams.clone();
            let pty_done = pty_out_done_streams.clone();

            tokio::spawn(async move {
                match decode_incoming_stream(recv_stream).await {
                    Ok(DecodedStream::PtyOut {
                        session_id: stream_sid,
                        initial,
                        mut rx,
                    }) => {
                        if stream_sid != sid {
                            return;
                        }
                        pty_seen.store(true, Ordering::SeqCst);
                        if !initial.is_empty() {
                            write_out(&initial);
                        }
                        while let Some(chunk) = rx.recv().await {
                            if !chunk.is_empty() {
                                write_out(&chunk);
                            }
                        }
                        if let Some(tx) = pty_done.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    }
                    Ok(DecodedStream::ReverseHttpReq { meta, body }) => {
                        if meta.session_id != sid {
                            return;
                        }
                        handle_reverse_http_req(&exec, &conn, &pending, &closed, meta, body).await;
                    }
                    _ => {}
                }
            });
        }
    });

    // Spawn control message handler
    let (ready_tx, ready_rx) = oneshot::channel::<Result<u32>>();
    let (exit_tx, exit_rx) = oneshot::channel::<Result<Option<i32>>>();
    let sid_ctrl = session_id.clone();
    let conn_ctrl = conn.clone();
    let pending_ctrl = pending_http.clone();
    let closed_ctrl = session_closed.clone();
    let relay_ctrl = codex_relay.clone();

    let ctrl_task = tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        let mut exit_tx = Some(exit_tx);
        while let Some(msg) = ctrl_rx.recv().await {
            match msg {
                ControlMessage::SessionReady { session_id, pid } if session_id == sid_ctrl => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Ok(pid));
                    }
                }
                ControlMessage::HttpCancel { session_id, req_id } if session_id == sid_ctrl => {
                    if let Some(c) = pending_ctrl.lock().unwrap().remove(&req_id) {
                        c.cancel();
                    }
                }
                ControlMessage::WsOpen {
                    session_id,
                    conn_id,
                    path,
                } if session_id == sid_ctrl => {
                    if let Some(relay) = &relay_ctrl {
                        relay.open(conn_id, &path);
                    } else if !closed_ctrl.load(Ordering::SeqCst) {
                        let _ = conn_ctrl.send_control(&ControlMessage::WsClose {
                            session_id: sid_ctrl.clone(),
                            conn_id,
                        });
                    }
                }
                ControlMessage::WsMessage {
                    session_id,
                    conn_id,
                    data,
                } if session_id == sid_ctrl => {
                    if let Some(relay) = &relay_ctrl {
                        relay.send_to_process(&conn_id, data);
                    }
                }
                ControlMessage::WsClose {
                    session_id,
                    conn_id,
                } if session_id == sid_ctrl => {
                    if let Some(relay) = &relay_ctrl {
                        relay.close_conn(&conn_id);
                    }
                }
                ControlMessage::SessionExit {
                    session_id,
                    exit_code,
                    ..
                } if session_id == sid_ctrl => {
                    if let Some(tx) = exit_tx.take() {
                        let _ = tx.send(Ok(exit_code));
                    }
                    break;
                }
                ControlMessage::Error {
                    code,
                    message,
                    session_id,
                } if session_id.as_deref().is_none()
                    || session_id.as_deref() == Some(sid_ctrl.as_str()) =>
                {
                    let err = anyhow::anyhow!("{code}: {message}");
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(anyhow::anyhow!("{err}")));
                    }
                    if let Some(tx) = exit_tx.take() {
                        let _ = tx.send(Err(err));
                    }
                    break;
                }
                ControlMessage::Kicked { reason } => {
                    let err = anyhow::anyhow!("kicked by host: {reason}");
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(anyhow::anyhow!("{err}")));
                    }
                    if let Some(tx) = exit_tx.take() {
                        let _ = tx.send(Err(err));
                    }
                    break;
                }
                _ => {}
            }
        }
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(anyhow::anyhow!(
                "connection closed before session became ready"
            )));
        }
        if let Some(tx) = exit_tx.take() {
            let _ = tx.send(Err(anyhow::anyhow!(
                "connection closed before session exited"
            )));
        }
    });

    // Put local terminal into raw + Win32 DISABLE_NEWLINE_AUTO_RETURN mode BEFORE opening session,
    // so early remote TUI frames (e.g., Antigravity ASCII banner) never suffer auto-CR misalignment.
    let _terminal_guard = RawTerminalGuard::enter(attach_terminal && is_tty);

    let term_env = if is_tty {
        let t = std::env::var("TERM").ok();
        Some(
            t.filter(|v| !v.is_empty() && v != "dumb")
                .unwrap_or_else(|| "xterm-256color".to_string()),
        )
    } else {
        None
    };
    let colorterm_env = if is_tty {
        let ct = std::env::var("COLORTERM").ok();
        Some(
            ct.filter(|v| !v.is_empty())
                .unwrap_or_else(|| "truecolor".to_string()),
        )
    } else {
        None
    };

    conn.send_control(&ControlMessage::SessionOpen {
        session_id: session_id.clone(),
        agent: opts.agent,
        agent_args: opts.agent_args,
        workspace: WorkspaceMeta {
            root: executor.workspace_root.to_string_lossy().to_string(),
            platform: platform_label().to_string(),
            arch: arch_label().to_string(),
            shell: executor.shell_info.label.clone(),
        },
        tty: is_tty,
        cols,
        rows,
        term: term_env,
        colorterm: colorterm_env,
        codex_mode: opts.codex_mode,
        local_has_codex: if opts.agent == AgentKind::Codex {
            Some(local_has_codex)
        } else {
            None
        },
    })?;

    // Wait for SessionReady
    let ready_res = tokio::time::timeout(Duration::from_millis(opts.timeout_ms), ready_rx)
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for remote session_ready"))??;
    if let Err(err) = ready_res {
        cleanup_run(
            &session_closed,
            &pending_http,
            &codex_relay,
            streams_task,
            ctrl_task,
            closer,
        )
        .await;
        return Err(err);
    }

    // Open PtyIn stream
    let pty_in = conn
        .open_stream(Priority::level(0).unwrap_or(Priority::Interactive))
        .await?;
    pty_in.write(encode_pty_stream_header(STREAM_KIND_PTY_IN, &session_id)?);

    // Keepalive ping task
    let keepalive_task = if opts.keepalive_interval_ms > 0 {
        let conn_ka = conn.clone();
        let closed_ka = session_closed.clone();
        let dur = Duration::from_millis(opts.keepalive_interval_ms);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(dur);
            ticker.tick().await;
            let mut seq: u32 = 1;
            loop {
                ticker.tick().await;
                if closed_ka.load(Ordering::SeqCst) {
                    break;
                }
                let _ = conn_ka.send_control(&ControlMessage::Ping {
                    seq,
                    sent_at: now_unix_ms(),
                });
                seq = seq.wrapping_add(1);
            }
        }))
    } else {
        None
    };

    // Resize watcher task (interactive TTY only)
    let resize_task = if attach_terminal && is_tty {
        let conn_rz = conn.clone();
        let sid_rz = session_id.clone();
        let closed_rz = session_closed.clone();
        Some(tokio::spawn(async move {
            let mut last = (cols, rows);
            #[cfg(unix)]
            let mut sigwinch =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok();
            let mut poll = tokio::time::interval(Duration::from_millis(250));
            poll.tick().await;
            loop {
                if closed_rz.load(Ordering::SeqCst) {
                    break;
                }
                #[cfg(unix)]
                {
                    tokio::select! {
                        _ = poll.tick() => {}
                        _ = async {
                            match &mut sigwinch {
                                Some(s) => { s.recv().await; }
                                None => std::future::pending::<()>().await,
                            }
                        } => {}
                    }
                }
                #[cfg(not(unix))]
                {
                    poll.tick().await;
                }
                if let Ok(sz) = crossterm::terminal::size() {
                    if sz != last && sz.0 > 0 && sz.1 > 0 {
                        last = sz;
                        let _ = conn_rz.send_control(&ControlMessage::SessionResize {
                            session_id: sid_rz.clone(),
                            cols: sz.0,
                            rows: sz.1,
                        });
                    }
                }
            }
        }))
    } else {
        None
    };

    // Signal handler for non-TTY attached mode (Ctrl+C sends SessionClose)
    let signal_task = if attach_terminal && !is_tty {
        let conn_sig = conn.clone();
        let sid_sig = session_id.clone();
        let closed_sig = session_closed.clone();
        Some(tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() && !closed_sig.load(Ordering::SeqCst) {
                let _ = conn_sig.send_control(&ControlMessage::SessionClose {
                    session_id: sid_sig,
                    reason: Some("signal".to_string()),
                });
            }
        }))
    } else {
        None
    };

    // Stdin forwarding
    if attach_terminal {
        let pty_in_rd = pty_in.clone();
        let closed_rd = session_closed.clone();
        let tty_flag = is_tty;
        let _ = std::thread::Builder::new()
            .name("rax-stdin-rd".to_string())
            .spawn(move || {
                let mut stdin = io::stdin();
                let mut buf = [0u8; 4096];
                loop {
                    if closed_rd.load(Ordering::SeqCst) {
                        break;
                    }
                    match stdin.read(&mut buf) {
                        Ok(0) => {
                            if !tty_flag {
                                pty_in_rd.finish();
                            }
                            break;
                        }
                        Ok(n) => {
                            if closed_rd.load(Ordering::SeqCst) {
                                break;
                            }
                            pty_in_rd.write(buf[..n].to_vec());
                        }
                        Err(_) => break,
                    }
                }
            });
    } else if !is_tty {
        // Non-interactive programmatic invocation: close stdin immediately so `-p` commands don't wait for EOF
        pty_in.finish();
    }

    // Await SessionExit
    let exit_result = exit_rx
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("session exit channel dropped")));

    // Wait briefly for PTY stdout tail to drain cleanly
    if pty_out_seen.load(Ordering::SeqCst) {
        let _ = tokio::time::timeout(Duration::from_millis(500), pty_out_done_rx).await;
    }

    if let Some(t) = keepalive_task {
        t.abort();
    }
    if let Some(t) = resize_task {
        t.abort();
    }
    if let Some(t) = signal_task {
        t.abort();
    }

    cleanup_run(
        &session_closed,
        &pending_http,
        &codex_relay,
        streams_task,
        ctrl_task,
        closer,
    )
    .await;

    let exit_code = exit_result?;
    Ok(RunAgentResult {
        exit_code,
        tool_calls: tool_calls.load(Ordering::Relaxed),
        denied_calls: denied_calls.load(Ordering::Relaxed),
    })
}

async fn cleanup_run(
    session_closed: &Arc<AtomicBool>,
    pending_http: &Arc<Mutex<HashMap<u32, CancellationToken>>>,
    codex_relay: &Option<Arc<CodexExecServerRelay>>,
    streams_task: tokio::task::JoinHandle<()>,
    ctrl_task: tokio::task::JoinHandle<()>,
    closer: crate::transport::agent_net::ClientTransportCloser,
) {
    session_closed.store(true, Ordering::SeqCst);
    {
        let mut map = pending_http.lock().unwrap();
        for (_, c) in map.drain() {
            c.cancel();
        }
    }
    if let Some(relay) = codex_relay {
        relay.close_all();
    }
    streams_task.abort();
    ctrl_task.abort();
    closer.close(200).await;
}

async fn handle_reverse_http_req(
    executor: &LocalExecutor,
    conn: &RaxConnHandle,
    pending_http: &Arc<Mutex<HashMap<u32, CancellationToken>>>,
    session_closed: &Arc<AtomicBool>,
    meta: ReverseHttpReqMeta,
    body: Vec<u8>,
) {
    let cancel = CancellationToken::new();
    pending_http
        .lock()
        .unwrap()
        .insert(meta.req_id, cancel.clone());

    let pathname = meta.path.split('?').next().unwrap_or("/");
    let body_slice = if body.is_empty() {
        None
    } else {
        Some(body.as_slice())
    };

    let res = if pathname == "/mcp/rax_exec" {
        handle_exec_mcp_request(executor, &meta.method, body_slice, cancel).await
    } else if pathname.starts_with("/exec/") {
        handle_pi_exec_request(executor, &meta.method, &meta.path, body_slice, cancel).await
    } else {
        crate::exec::mcp_server::McpHttpResponse {
            status: 404,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
            body: Some(format!("Not found: {pathname}").into_bytes()),
        }
    };

    pending_http.lock().unwrap().remove(&meta.req_id);

    if session_closed.load(Ordering::SeqCst) {
        return;
    }

    let res_meta = ReverseHttpResMeta {
        session_id: meta.session_id,
        req_id: meta.req_id,
        status: res.status,
        headers: res.headers,
    };
    if let Ok(encoded) = encode_reverse_http_res(&res_meta, res.body.as_deref()) {
        if let Ok(stream) = conn.open_stream(Priority::Normal).await {
            stream.write(encoded);
            stream.finish();
        }
    }
}

pub fn parse_agent_kind(s: &str) -> Result<AgentKind> {
    match s.to_ascii_lowercase().as_str() {
        "claude" => Ok(AgentKind::Claude),
        "pi" => Ok(AgentKind::Pi),
        "codex" => Ok(AgentKind::Codex),
        "agy" | "antigravity" => Ok(AgentKind::Agy),
        other => bail!("unsupported agent \"{other}\". Supported: claude, pi, codex, agy"),
    }
}

pub fn parse_codex_mode(s: &str) -> Result<CodexMode> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(CodexMode::Auto),
        "mcp" => Ok(CodexMode::Mcp),
        "exec-server" => Ok(CodexMode::ExecServer),
        other => bail!("invalid --codex-mode \"{other}\". Supported: auto, mcp, exec-server"),
    }
}
