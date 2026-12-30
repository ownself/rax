use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::exec::executor::kill_process_tree;
use crate::host::daemon::which_binary;

pub const EXEC_SERVER_WS_PATH: &str = "/ws/exec-server";
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

pub trait CodexRelayCallbacks: Send + Sync + 'static {
    fn send_message(&self, conn_id: &str, data: String);
    fn send_close(&self, conn_id: &str);
}

struct ActiveRelayConn {
    stdin_tx: mpsc::UnboundedSender<String>,
    pid: Option<u32>,
    task: tokio::task::JoinHandle<()>,
}

/// Bridges remote Codex `exec-server` WebSocket connections to a local
/// `codex exec-server --listen stdio://` child process running inside the local workspace.
pub struct CodexExecServerRelay {
    cwd: PathBuf,
    codex_path: PathBuf,
    spawn_args: Vec<String>,
    callbacks: Arc<dyn CodexRelayCallbacks>,
    connections: Arc<Mutex<HashMap<String, ActiveRelayConn>>>,
    closed: Arc<Mutex<bool>>,
}

impl CodexExecServerRelay {
    pub fn new(
        cwd: PathBuf,
        codex_path: Option<PathBuf>,
        spawn_args: Option<Vec<String>>,
        callbacks: Arc<dyn CodexRelayCallbacks>,
    ) -> Self {
        let codex_path = codex_path
            .or_else(|| which_binary("codex"))
            .unwrap_or_else(|| PathBuf::from("codex"));
        let spawn_args = spawn_args.unwrap_or_else(|| {
            vec![
                "exec-server".to_string(),
                "--listen".to_string(),
                "stdio://".to_string(),
            ]
        });
        Self {
            cwd,
            codex_path,
            spawn_args,
            callbacks,
            connections: Arc::new(Mutex::new(HashMap::new())),
            closed: Arc::new(Mutex::new(false)),
        }
    }

    pub fn open(&self, conn_id: String, ws_path: &str) {
        if *self.closed.lock().unwrap() {
            self.callbacks.send_close(&conn_id);
            return;
        }
        let clean = ws_path.split('?').next().unwrap_or("");
        if clean != EXEC_SERVER_WS_PATH || self.connections.lock().unwrap().contains_key(&conn_id) {
            self.callbacks.send_close(&conn_id);
            return;
        }

        let mut cmd = Command::new(&self.codex_path);
        cmd.args(&self.spawn_args)
            .current_dir(&self.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => {
                self.callbacks.send_close(&conn_id);
                return;
            }
        };

        let pid = child.id();
        let Some(mut child_stdin) = child.stdin.take() else {
            if let Some(p) = pid {
                kill_process_tree(p);
            }
            self.callbacks.send_close(&conn_id);
            return;
        };
        let Some(child_stdout) = child.stdout.take() else {
            if let Some(p) = pid {
                kill_process_tree(p);
            }
            self.callbacks.send_close(&conn_id);
            return;
        };

        let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<String>();
        let callbacks = self.callbacks.clone();
        let conns_ref = self.connections.clone();
        let cid = conn_id.clone();

        let task = tokio::spawn(async move {
            let writer = tokio::spawn(async move {
                while let Some(data) = stdin_rx.recv().await {
                    let payload = if data.ends_with('\n') {
                        data
                    } else {
                        format!("{data}\n")
                    };
                    if child_stdin.write_all(payload.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = child_stdin.flush().await;
                }
            });

            let mut reader = BufReader::new(child_stdout);
            let mut line_buf = Vec::new();
            loop {
                line_buf.clear();
                match reader.read_until(b'\n', &mut line_buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line_buf.len() > MAX_LINE_BYTES {
                            break;
                        }
                        let text = String::from_utf8_lossy(&line_buf);
                        let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
                        if !trimmed.trim().is_empty() {
                            callbacks.send_message(&cid, trimmed.to_string());
                        }
                    }
                }
            }

            writer.abort();
            if let Some(p) = pid {
                kill_process_tree(p);
            }
            let _ = child.kill().await;
            let _ = child.wait().await;

            let removed = conns_ref.lock().unwrap().remove(&cid).is_some();
            if removed {
                callbacks.send_close(&cid);
            }
        });

        self.connections.lock().unwrap().insert(
            conn_id,
            ActiveRelayConn {
                stdin_tx,
                pid,
                task,
            },
        );
    }

    pub fn send_to_process(&self, conn_id: &str, data: String) {
        if let Some(entry) = self.connections.lock().unwrap().get(conn_id) {
            let _ = entry.stdin_tx.send(data);
        }
    }

    pub fn close_conn(&self, conn_id: &str) {
        if let Some(entry) = self.connections.lock().unwrap().remove(conn_id) {
            drop(entry.stdin_tx);
            if let Some(p) = entry.pid {
                kill_process_tree(p);
            }
            entry.task.abort();
        }
    }

    pub fn close_all(&self) {
        *self.closed.lock().unwrap() = true;
        let drained: Vec<ActiveRelayConn> = self
            .connections
            .lock()
            .unwrap()
            .drain()
            .map(|(_, v)| v)
            .collect();
        for entry in drained {
            drop(entry.stdin_tx);
            if let Some(p) = entry.pid {
                kill_process_tree(p);
            }
            entry.task.abort();
        }
    }
}
