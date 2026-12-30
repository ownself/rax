use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use agent_net_core::Priority;
use anyhow::{Result, bail};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::exec::executor::kill_process_tree;
use crate::host::launchers::AgentLaunchSpec;
use crate::host::launchers::agy::prepare_agy_launch;
use crate::host::launchers::claude::prepare_claude_launch;
use crate::host::launchers::codex::prepare_codex_launch;
use crate::host::launchers::pi::prepare_pi_launch;
use crate::host::tunnel::{
    RunTunnel, TunnelHandler, TunnelHttpFuture, TunnelHttpRequest, TunnelHttpResponse,
};
use crate::protocol::messages::{AgentKind, CodexMode, ControlMessage, WorkspaceMeta};
use crate::protocol::streams::{
    ReverseHttpReqMeta, ReverseHttpResMeta, STREAM_KIND_PTY_OUT, encode_pty_stream_header,
    encode_reverse_http_req,
};
use crate::transport::agent_net::{RaxConnHandle, RaxSendStream};

#[derive(Clone, Debug)]
pub struct RemoteSessionOpenParams {
    pub session_id: String,
    pub agent: AgentKind,
    pub agent_args: Vec<String>,
    pub workspace: WorkspaceMeta,
    pub tty: bool,
    pub cols: u16,
    pub rows: u16,
    pub term: Option<String>,
    pub colorterm: Option<String>,
    pub codex_mode: Option<CodexMode>,
    pub local_has_codex: bool,
}

struct SessionShared {
    session_id: String,
    conn: RaxConnHandle,
    next_req_id: AtomicU32,
    pending_http: Mutex<HashMap<u32, oneshot::Sender<TunnelHttpResponse>>>,
    closed: AtomicBool,
}

impl SessionShared {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

struct RemoteTunnelForwarder {
    shared: Arc<SessionShared>,
}

impl TunnelHandler for RemoteTunnelForwarder {
    fn handle_http(&self, req: TunnelHttpRequest, cancel: CancellationToken) -> TunnelHttpFuture {
        let shared = self.shared.clone();
        Box::pin(async move {
            if shared.is_closed() {
                bail!("session closed");
            }
            let req_id = shared.next_req_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel::<TunnelHttpResponse>();
            shared.pending_http.lock().unwrap().insert(req_id, tx);

            let meta = ReverseHttpReqMeta {
                session_id: shared.session_id.clone(),
                req_id,
                method: req.method,
                path: req.path,
                headers: req.headers,
            };
            let encoded = match encode_reverse_http_req(&meta, req.body.as_deref()) {
                Ok(b) => b,
                Err(e) => {
                    shared.pending_http.lock().unwrap().remove(&req_id);
                    return Err(e);
                }
            };

            let stream = match shared.conn.open_stream(Priority::Normal).await {
                Ok(s) => s,
                Err(e) => {
                    shared.pending_http.lock().unwrap().remove(&req_id);
                    return Err(e);
                }
            };
            stream.write(encoded);
            stream.finish();

            tokio::select! {
                res = rx => {
                    res.map_err(|_| anyhow::anyhow!("session closed"))
                }
                _ = cancel.cancelled() => {
                    shared.pending_http.lock().unwrap().remove(&req_id);
                    if !shared.is_closed() {
                        let _ = shared.conn.send_control(&ControlMessage::HttpCancel {
                            session_id: shared.session_id.clone(),
                            req_id,
                        });
                    }
                    bail!("request cancelled")
                }
            }
        })
    }

    fn ws_enabled(&self) -> bool {
        true
    }

    fn on_ws_open(&self, conn_id: String, path: String) {
        if !self.shared.is_closed() {
            let _ = self.shared.conn.send_control(&ControlMessage::WsOpen {
                session_id: self.shared.session_id.clone(),
                conn_id,
                path,
            });
        }
    }

    fn on_ws_message(&self, conn_id: String, data: String) {
        if !self.shared.is_closed() {
            let _ = self.shared.conn.send_control(&ControlMessage::WsMessage {
                session_id: self.shared.session_id.clone(),
                conn_id,
                data,
            });
        }
    }

    fn on_ws_close(&self, conn_id: String) {
        if !self.shared.is_closed() {
            let _ = self.shared.conn.send_control(&ControlMessage::WsClose {
                session_id: self.shared.session_id.clone(),
                conn_id,
            });
        }
    }
}

enum ProcessBackend {
    Pty {
        master: Mutex<Box<dyn MasterPty + Send>>,
        writer: Mutex<Box<dyn Write + Send>>,
        killer: Mutex<Box<dyn portable_pty::ChildKiller + Send + Sync>>,
        pid: Option<u32>,
    },
    Piped {
        stdin_tx: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
        pid: Option<u32>,
    },
}

pub struct RemoteAgentSession {
    pub session_id: String,
    shared: Arc<SessionShared>,
    tunnel: Mutex<Option<RunTunnel>>,
    launch_spec: Mutex<Option<AgentLaunchSpec>>,
    pty_out: Mutex<Option<RaxSendStream>>,
    backend: Mutex<Option<ProcessBackend>>,
}

impl RemoteAgentSession {
    pub async fn start(
        conn: RaxConnHandle,
        params: RemoteSessionOpenParams,
        on_exit: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> Result<(Arc<Self>, u32)> {
        let shared = Arc::new(SessionShared {
            session_id: params.session_id.clone(),
            conn: conn.clone(),
            next_req_id: AtomicU32::new(1),
            pending_http: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        });

        let forwarder = Arc::new(RemoteTunnelForwarder {
            shared: shared.clone(),
        });
        let tunnel = RunTunnel::start(forwarder, None).await?;

        let launch_spec = match params.agent {
            AgentKind::Claude => prepare_claude_launch(
                &params.session_id,
                &tunnel.url,
                &tunnel.token,
                &params.workspace,
                &params.agent_args,
            )?,
            AgentKind::Pi => prepare_pi_launch(
                &params.session_id,
                &tunnel.url,
                &tunnel.token,
                &params.workspace,
                &params.agent_args,
            )?,
            AgentKind::Codex => prepare_codex_launch(
                &params.session_id,
                &tunnel.url,
                &tunnel.ws_url,
                &tunnel.token,
                &params.workspace,
                &params.agent_args,
                params.codex_mode,
                params.local_has_codex,
            )?,
            AgentKind::Agy => prepare_agy_launch(
                &params.session_id,
                &tunnel.url,
                &tunnel.token,
                &params.workspace,
                &params.agent_args,
                None,
            )?,
        };

        let pty_out = conn
            .open_stream(Priority::level(0).unwrap_or(Priority::Interactive))
            .await?;
        let header = encode_pty_stream_header(STREAM_KIND_PTY_OUT, &params.session_id)?;
        pty_out.write(header);

        let session = Arc::new(Self {
            session_id: params.session_id.clone(),
            shared: shared.clone(),
            tunnel: Mutex::new(Some(tunnel)),
            launch_spec: Mutex::new(Some(launch_spec)),
            pty_out: Mutex::new(Some(pty_out.clone())),
            backend: Mutex::new(None),
        });

        let pid = if params.tty {
            session.spawn_pty(&params, pty_out, on_exit)?
        } else {
            session.spawn_piped(pty_out, on_exit)?
        };

        Ok((session, pid))
    }

    fn spawn_pty(
        self: &Arc<Self>,
        params: &RemoteSessionOpenParams,
        pty_out: RaxSendStream,
        on_exit: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> Result<u32> {
        let cols = params.cols.clamp(20, 400);
        let rows = params.rows.clamp(5, 200);

        let pty_system = native_pty_system();
        let pair = pty_system.openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })?;

        let cmd = {
            let guard = self.launch_spec.lock().unwrap();
            let spec = guard.as_ref().ok_or_else(|| anyhow::anyhow!("missing launch spec"))?;
            if spec.command.is_empty() {
                bail!("empty agent command");
            }
            let mut cb = CommandBuilder::new(&spec.command[0]);
            for arg in &spec.command[1..] {
                cb.arg(arg);
            }
            cb.cwd(&spec.cwd);
            for k in &spec.env_remove {
                cb.env_remove(k);
            }
            cb.env_remove("NO_COLOR");
            for (k, v) in &spec.env_set {
                cb.env(k, v);
            }
            let term = params
                .term
                .as_deref()
                .filter(|t| !t.is_empty() && *t != "dumb")
                .unwrap_or("xterm-256color");
            let colorterm = params
                .colorterm
                .as_deref()
                .filter(|t| !t.is_empty())
                .unwrap_or("truecolor");
            cb.env("TERM", term);
            cb.env("COLORTERM", colorterm);
            cb.env("FORCE_COLOR", "3");
            cb
        };

        let mut child = pair.slave.spawn_command(cmd)?;
        // Drop slave end immediately so master observes EOF when child exits.
        drop(pair.slave);

        let pid = child.process_id();
        let killer = child.clone_killer();
        let mut reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;

        *self.backend.lock().unwrap() = Some(ProcessBackend::Pty {
            master: Mutex::new(pair.master),
            writer: Mutex::new(writer),
            killer: Mutex::new(killer),
            pid,
        });

        let shared_read = self.shared.clone();
        let pty_out_read = pty_out.clone();
        let reader_handle = std::thread::Builder::new()
            .name(format!("rax-pty-rd-{}", &self.session_id[..self.session_id.len().min(8)]))
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if shared_read.is_closed() {
                                break;
                            }
                            pty_out_read.write(buf[..n].to_vec());
                        }
                    }
                }
            })?;

        let sess_exit = self.clone();
        let handle = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name(format!("rax-pty-wait-{}", &self.session_id[..self.session_id.len().min(8)]))
            .spawn(move || {
                let exit_code = match child.wait() {
                    Ok(status) => Some(status.exit_code() as i32),
                    Err(_) => None,
                };
                // Give reader thread a brief moment to flush remaining PTY output.
                let _ = reader_handle.join();
                handle.spawn(async move {
                    sess_exit.handle_exit(exit_code).await;
                    if let Some(cb) = on_exit {
                        cb(&sess_exit.session_id);
                    }
                });
            })?;

        Ok(pid.unwrap_or(0))
    }

    fn spawn_piped(
        self: &Arc<Self>,
        pty_out: RaxSendStream,
        on_exit: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> Result<u32> {
        let mut cmd = {
            let guard = self.launch_spec.lock().unwrap();
            let spec = guard.as_ref().ok_or_else(|| anyhow::anyhow!("missing launch spec"))?;
            if spec.command.is_empty() {
                bail!("empty agent command");
            }
            let mut c = Command::new(&spec.command[0]);
            c.args(&spec.command[1..])
                .current_dir(&spec.cwd)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            for k in &spec.env_remove {
                c.env_remove(k);
            }
            for (k, v) in &spec.env_set {
                c.env(k, v);
            }
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                c.creation_flags(CREATE_NO_WINDOW);
            }
            c
        };

        let mut child = cmd.spawn()?;
        let pid = child.id();
        let mut child_stdin = child.stdin.take();
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();

        let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        *self.backend.lock().unwrap() = Some(ProcessBackend::Piped {
            stdin_tx: Mutex::new(Some(stdin_tx)),
            pid,
        });

        tokio::spawn(async move {
            if let Some(mut stdin) = child_stdin.take() {
                while let Some(chunk) = stdin_rx.recv().await {
                    if stdin.write_all(&chunk).await.is_err() {
                        break;
                    }
                    let _ = stdin.flush().await;
                }
                let _ = stdin.shutdown().await;
            }
        });

        let shared_out = self.shared.clone();
        let out_stream_1 = pty_out.clone();
        let stdout_task = tokio::spawn(async move {
            if let Some(mut out) = child_stdout {
                let mut buf = [0u8; 8192];
                loop {
                    match out.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if shared_out.is_closed() {
                                break;
                            }
                            out_stream_1.write(buf[..n].to_vec());
                        }
                    }
                }
            }
        });

        let shared_err = self.shared.clone();
        let out_stream_2 = pty_out;
        let stderr_task = tokio::spawn(async move {
            if let Some(mut err) = child_stderr {
                let mut buf = [0u8; 8192];
                loop {
                    match err.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if shared_err.is_closed() {
                                break;
                            }
                            out_stream_2.write(buf[..n].to_vec());
                        }
                    }
                }
            }
        });

        let sess_exit = self.clone();
        tokio::spawn(async move {
            let exit_code = match child.wait().await {
                Ok(status) => status.code(),
                Err(_) => None,
            };
            let _ = stdout_task.await;
            let _ = stderr_task.await;
            sess_exit.handle_exit(exit_code).await;
            if let Some(cb) = on_exit {
                cb(&sess_exit.session_id);
            }
        });

        Ok(pid.unwrap_or(0))
    }

    pub fn write_stdin(&self, chunk: &[u8]) {
        if self.shared.is_closed() || chunk.is_empty() {
            return;
        }
        let guard = self.backend.lock().unwrap();
        match guard.as_ref() {
            Some(ProcessBackend::Pty { writer, .. }) => {
                if let Ok(mut w) = writer.lock() {
                    let _ = w.write_all(chunk);
                    let _ = w.flush();
                }
            }
            Some(ProcessBackend::Piped { stdin_tx, .. }) => {
                if let Some(tx) = stdin_tx.lock().unwrap().as_ref() {
                    let _ = tx.send(chunk.to_vec());
                }
            }
            None => {}
        }
    }

    pub fn end_stdin(&self) {
        if self.shared.is_closed() {
            return;
        }
        let guard = self.backend.lock().unwrap();
        if let Some(ProcessBackend::Piped { stdin_tx, .. }) = guard.as_ref() {
            let _ = stdin_tx.lock().unwrap().take();
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        if self.shared.is_closed() {
            return;
        }
        let c = cols.clamp(20, 400);
        let r = rows.clamp(5, 200);
        let guard = self.backend.lock().unwrap();
        if let Some(ProcessBackend::Pty { master, .. }) = guard.as_ref() {
            if let Ok(m) = master.lock() {
                let _ = m.resize(PtySize {
                    rows: r,
                    cols: c,
                    pixel_width: 0,
                    pixel_height: 0,
                });
            }
        }
    }

    pub fn handle_reverse_http_response(&self, meta: ReverseHttpResMeta, body: Vec<u8>) {
        if let Some(tx) = self.shared.pending_http.lock().unwrap().remove(&meta.req_id) {
            let _ = tx.send(TunnelHttpResponse {
                status: meta.status,
                headers: meta.headers,
                body: if body.is_empty() { None } else { Some(body) },
            });
        }
    }

    pub fn handle_client_ws_message(&self, conn_id: &str, data: String) {
        if !self.shared.is_closed() {
            if let Some(t) = self.tunnel.lock().unwrap().as_ref() {
                t.send_ws(conn_id, data);
            }
        }
    }

    pub fn handle_client_ws_close(&self, conn_id: &str) {
        if !self.shared.is_closed() {
            if let Some(t) = self.tunnel.lock().unwrap().as_ref() {
                t.close_ws(conn_id);
            }
        }
    }

    async fn handle_exit(&self, exit_code: Option<i32>) {
        let already_closed = self.shared.closed.swap(true, Ordering::SeqCst);
        if already_closed {
            return;
        }
        self.shared.pending_http.lock().unwrap().clear();

        if let Some(s) = self.pty_out.lock().unwrap().take() {
            s.finish();
        }
        let _ = self.shared.conn.send_control(&ControlMessage::SessionExit {
            session_id: self.session_id.clone(),
            exit_code,
            signal: None,
        });
        let tunnel = self.tunnel.lock().unwrap().take();
        if let Some(mut t) = tunnel {
            t.close().await;
        }
        if let Some(spec) = self.launch_spec.lock().unwrap().take() {
            spec.cleanup();
        }
        let _ = self.backend.lock().unwrap().take();
    }

    pub async fn close(&self) {
        let already_closed = self.shared.closed.swap(true, Ordering::SeqCst);
        if already_closed {
            return;
        }
        self.shared.pending_http.lock().unwrap().clear();

        if let Some(backend) = self.backend.lock().unwrap().take() {
            match backend {
                ProcessBackend::Pty { killer, pid, .. } => {
                    if let Ok(mut k) = killer.lock() {
                        let _ = k.kill();
                    }
                    if let Some(p) = pid {
                        kill_process_tree(p);
                    }
                }
                ProcessBackend::Piped { stdin_tx, pid } => {
                    let _ = stdin_tx.lock().unwrap().take();
                    if let Some(p) = pid {
                        kill_process_tree(p);
                    }
                }
            }
        }

        if let Some(s) = self.pty_out.lock().unwrap().take() {
            s.finish();
        }

        let tunnel = self.tunnel.lock().unwrap().take();
        if let Some(mut t) = tunnel {
            t.close().await;
        }

        if let Some(spec) = self.launch_spec.lock().unwrap().take() {
            spec.cleanup();
        }
    }
}
