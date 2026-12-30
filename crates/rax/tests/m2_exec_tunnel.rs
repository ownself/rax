use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use rax::exec::codex_relay::{CodexExecServerRelay, CodexRelayCallbacks, EXEC_SERVER_WS_PATH};
use rax::exec::executor::{
    LocalExecutor, LocalExecutorOptions, McpContentItem, detect_local_shell,
};
use rax::exec::mcp_server::{MCP_PROTOCOL_VERSIONS, handle_exec_mcp_request};
use rax::exec::pi_router::handle_pi_exec_request;
use rax::host::tunnel::{
    RunTunnel, TunnelHandler, TunnelHttpFuture, TunnelHttpRequest, TunnelHttpResponse,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as ClientWsMsg;
use tokio_util::sync::CancellationToken;

fn make_executor(root: PathBuf, allow_outside: bool) -> LocalExecutor {
    LocalExecutor::new(LocalExecutorOptions {
        workspace_root: root,
        allow_outside,
        home_dir: None,
        rg_path: None,
        shell: None,
        on_audit: None,
    })
}

fn first_text(items: &[McpContentItem]) -> &str {
    items
        .iter()
        .find_map(|c| match c {
            McpContentItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .unwrap_or("")
}

async fn http_raw(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, String, Vec<u8>)> {
    let host_port = addr.trim_start_matches("http://");
    let mut stream = TcpStream::connect(host_port).await?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if let Some(b) = body {
        stream.write_all(b).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status"))?;

    let body_raw = &raw[header_end + 4..];
    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));

    let decoded = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    Ok((status, head, decoded))
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(data.len());
        out.extend_from_slice(&data[..take]);
        data = &data[take..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

#[tokio::test]
async fn local_executor_tools_and_security_gate() -> Result<()> {
    let tmp = TempDir::new()?;
    let outside = TempDir::new()?;
    let outside_file = outside.path().join("secret.txt");
    fs::write(&outside_file, "outside-secret")?;

    let exec = make_executor(tmp.path().to_path_buf(), false);

    // Write + Read with offset/limit
    let w = exec
        .call_tool(
            "Write",
            json!({
                "file_path": "src/demo.txt",
                "content": "line1\nline2\nline3\nline4\n"
            }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(w.is_error, Some(true), "write failed: {:?}", w);

    let r = exec
        .call_tool(
            "Read",
            json!({ "file_path": "src/demo.txt", "offset": 2, "limit": 2 }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(r.is_error, Some(true));
    let txt = first_text(&r.content);
    assert!(txt.contains("2\tline2"));
    assert!(txt.contains("3\tline3"));
    assert!(!txt.contains("line1"));
    assert!(!txt.contains("line4"));

    // Read PNG image -> base64 Image content item
    let png_bytes: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D',
        b'R',
    ];
    fs::write(tmp.path().join("tiny.png"), png_bytes)?;
    let img_res = exec
        .call_tool(
            "Read",
            json!({ "file_path": "tiny.png" }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(img_res.is_error, Some(true));
    match img_res.content.first() {
        Some(McpContentItem::Image { mime_type, data }) => {
            assert_eq!(mime_type, "image/png");
            assert!(!data.is_empty());
        }
        other => panic!("expected Image content, got {other:?}"),
    }

    // Edit: single match, duplicate error, replace_all
    let e_ok = exec
        .call_tool(
            "Edit",
            json!({
                "file_path": "src/demo.txt",
                "old_string": "line2",
                "new_string": "line2-edited"
            }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(e_ok.is_error, Some(true));

    let e_dup = exec
        .call_tool(
            "Edit",
            json!({
                "file_path": "src/demo.txt",
                "old_string": "line",
                "new_string": "ROW"
            }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(e_dup.is_error, Some(true));
    assert!(first_text(&e_dup.content).contains("replace_all"));

    let e_all = exec
        .call_tool(
            "Edit",
            json!({
                "file_path": "src/demo.txt",
                "old_string": "line",
                "new_string": "ROW",
                "replace_all": true
            }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(e_all.is_error, Some(true));
    assert!(fs::read_to_string(tmp.path().join("src/demo.txt"))?.contains("ROW2-edited"));

    // ReadDir, Glob, Grep
    let rd = exec
        .call_tool("ReadDir", json!({ "path": "." }), CancellationToken::new())
        .await;
    assert_ne!(rd.is_error, Some(true));
    assert!(first_text(&rd.content).contains("src/"));

    let gl = exec
        .call_tool(
            "Glob",
            json!({ "pattern": "**/*.txt" }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(gl.is_error, Some(true));
    assert!(first_text(&gl.content).contains("src/demo.txt"));

    let gr = exec
        .call_tool(
            "Grep",
            json!({ "pattern": "ROW2-edited" }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(gr.is_error, Some(true));
    assert!(first_text(&gr.content).contains("ROW2-edited"));

    // Bash success & non-zero exit
    let b_ok = exec
        .call_tool(
            "Bash",
            json!({ "command": "echo RAX_M2_OK" }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(b_ok.is_error, Some(true));
    assert!(first_text(&b_ok.content).contains("RAX_M2_OK"));

    let b_fail = exec
        .call_tool(
            "Bash",
            json!({ "command": "exit 7" }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(b_fail.is_error, Some(true));
    assert!(first_text(&b_fail.content).contains("[Exit code 7]"));

    // Bash cancellation kills child promptly
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        cancel_trigger.cancel();
    });
    let t0 = Instant::now();
    let b_cancel = exec
        .call_tool("Bash", json!({ "command": "sleep 15" }), cancel)
        .await;
    assert_eq!(b_cancel.is_error, Some(true));
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "cancellation took too long: {:?}",
        t0.elapsed()
    );

    // Security Gate checks
    let out_read = exec
        .call_tool(
            "Read",
            json!({ "file_path": outside_file.to_string_lossy() }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(out_read.is_error, Some(true));
    assert!(first_text(&out_read.content).contains("outside workspace"));

    fs::create_dir_all(tmp.path().join(".rax"))?;
    fs::write(tmp.path().join(".rax/identity.json"), "{}")?;
    let rax_dir_read = exec
        .call_tool(
            "Read",
            json!({ "file_path": ".rax/identity.json" }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(rax_dir_read.is_error, Some(true));

    fs::write(tmp.path().join("id_ed25519"), "dummy-key")?;
    let key_file_read = exec
        .call_tool(
            "Read",
            json!({ "file_path": "id_ed25519" }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(key_file_read.is_error, Some(true));
    assert!(first_text(&key_file_read.content).contains("sensitive credential path"));

    let cmd_secret = exec
        .call_tool(
            "Bash",
            json!({ "command": "echo '-----BEGIN OPENSSH PRIVATE KEY-----'" }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(cmd_secret.is_error, Some(true));
    assert!(first_text(&cmd_secret.content).contains("literal secret"));

    // Non-secret allowlist (.env.example) passes
    fs::write(tmp.path().join(".env.example"), "API_KEY=replace_me\n")?;
    let example_read = exec
        .call_tool(
            "Read",
            json!({ "file_path": ".env.example" }),
            CancellationToken::new(),
        )
        .await;
    assert_ne!(example_read.is_error, Some(true));

    // Blocked commands
    let cmd_cred = exec
        .call_tool(
            "Bash",
            json!({ "command": "git credential fill" }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(cmd_cred.is_error, Some(true));
    assert!(first_text(&cmd_cred.content).contains("exec denied"));

    let cmd_ssh = exec
        .call_tool(
            "Bash",
            json!({ "command": "cat ~/.ssh/id_ed25519" }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(cmd_ssh.is_error, Some(true));

    Ok(())
}

#[tokio::test]
async fn mcp_server_and_pi_router_protocol() -> Result<()> {
    let tmp = TempDir::new()?;
    let exec = make_executor(tmp.path().to_path_buf(), false);

    // MCP initialize negotiates 2025-11-25
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    }))?;
    let init_res =
        handle_exec_mcp_request(&exec, "POST", Some(&init_body), CancellationToken::new()).await;
    assert_eq!(init_res.status, 200);
    let init_json: Value = serde_json::from_slice(init_res.body.as_deref().unwrap())?;
    assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");

    // Fallback to newest version if requested unknown
    let fallback_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "initialize",
        "params": { "protocolVersion": "1999-01-01" }
    }))?;
    let fb_res =
        handle_exec_mcp_request(&exec, "POST", Some(&fallback_body), CancellationToken::new())
            .await;
    let fb_json: Value = serde_json::from_slice(fb_res.body.as_deref().unwrap())?;
    assert_eq!(fb_json["result"]["protocolVersion"], MCP_PROTOCOL_VERSIONS[0]);

    // Notification -> 202 with empty body
    let notif = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))?;
    let notif_res =
        handle_exec_mcp_request(&exec, "POST", Some(&notif), CancellationToken::new()).await;
    assert_eq!(notif_res.status, 202);
    assert!(notif_res.body.is_none());

    // GET -> 405, DELETE -> 200
    assert_eq!(
        handle_exec_mcp_request(&exec, "GET", None, CancellationToken::new())
            .await
            .status,
        405
    );
    assert_eq!(
        handle_exec_mcp_request(&exec, "DELETE", None, CancellationToken::new())
            .await
            .status,
        200
    );

    // Batch JSON-RPC (tools/list + ping)
    let batch = serde_json::to_vec(&json!([
        { "jsonrpc": "2.0", "id": 10, "method": "tools/list" },
        { "jsonrpc": "2.0", "id": 11, "method": "ping" }
    ]))?;
    let batch_res =
        handle_exec_mcp_request(&exec, "POST", Some(&batch), CancellationToken::new()).await;
    assert_eq!(batch_res.status, 200);
    let batch_json: Value = serde_json::from_slice(batch_res.body.as_deref().unwrap())?;
    assert_eq!(batch_json.as_array().unwrap().len(), 2);
    assert_eq!(batch_json[0]["result"]["tools"].as_array().unwrap().len(), 7);

    // Pi Router aliases (/exec/write, /exec/edit with oldText/newText, /exec/read, /exec/ls, /exec/find, /exec/grep, /exec/bash)
    let pw = handle_pi_exec_request(
        &exec,
        "POST",
        "/exec/write",
        Some(&serde_json::to_vec(&json!({ "path": "notes.md", "content": "hello pi\n" }))?),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(pw.status, 200);
    let pw_j: Value = serde_json::from_slice(pw.body.as_deref().unwrap())?;
    assert_eq!(pw_j["ok"], true);

    let pe = handle_pi_exec_request(
        &exec,
        "POST",
        "/exec/edit",
        Some(&serde_json::to_vec(&json!({
            "path": "notes.md",
            "oldText": "hello pi",
            "newText": "hello rust pi"
        }))?),
        CancellationToken::new(),
    )
    .await;
    let pe_j: Value = serde_json::from_slice(pe.body.as_deref().unwrap())?;
    assert_eq!(pe_j["ok"], true);

    let pr = handle_pi_exec_request(
        &exec,
        "POST",
        "/exec/read",
        Some(&serde_json::to_vec(&json!({ "path": "notes.md" }))?),
        CancellationToken::new(),
    )
    .await;
    let pr_j: Value = serde_json::from_slice(pr.body.as_deref().unwrap())?;
    assert_eq!(pr_j["ok"], true);
    assert!(pr_j["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("hello rust pi"));

    let pbash = handle_pi_exec_request(
        &exec,
        "POST",
        "/exec/bash",
        Some(&serde_json::to_vec(&json!({ "command": "echo PI_OK", "timeout": 10 }))?),
        CancellationToken::new(),
    )
    .await;
    let pbash_j: Value = serde_json::from_slice(pbash.body.as_deref().unwrap())?;
    assert_eq!(pbash_j["ok"], true);
    assert!(pbash_j["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("PI_OK"));

    let p404 = handle_pi_exec_request(&exec, "POST", "/exec/unknown", None, CancellationToken::new()).await;
    assert_eq!(p404.status, 404);
    let p405 = handle_pi_exec_request(&exec, "GET", "/exec/read", None, CancellationToken::new()).await;
    assert_eq!(p405.status, 405);

    Ok(())
}

struct ExecTunnelAdapter {
    executor: LocalExecutor,
}

impl TunnelHandler for ExecTunnelAdapter {
    fn handle_http(&self, req: TunnelHttpRequest, cancel: CancellationToken) -> TunnelHttpFuture {
        let exec = self.executor.clone();
        Box::pin(async move {
            let res = if req.path.starts_with("/exec/") {
                handle_pi_exec_request(&exec, &req.method, &req.path, req.body.as_deref(), cancel)
                    .await
            } else {
                handle_exec_mcp_request(&exec, &req.method, req.body.as_deref(), cancel).await
            };
            Ok(TunnelHttpResponse {
                status: res.status,
                headers: res.headers,
                body: res.body,
            })
        })
    }
}

#[tokio::test]
async fn run_tunnel_auth_sse_keepalive_and_cancel() -> Result<()> {
    let tmp = TempDir::new()?;
    let exec = make_executor(tmp.path().to_path_buf(), false);
    let adapter = Arc::new(ExecTunnelAdapter { executor: exec });
    let mut tunnel = RunTunnel::start(adapter, Some(60)).await?;

    // 1. Unauthorized -> 401
    let (st_unauth, _, _) = http_raw(&tunnel.url, "POST", "/mcp/rax_exec", &[], Some(b"{}")).await?;
    assert_eq!(st_unauth, 401);

    // 2. Bearer auth works
    let auth_header = format!("Bearer {}", tunnel.token);
    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ping"
    }))?;
    let (st_ok, _, b_ok) = http_raw(
        &tunnel.url,
        "POST",
        "/mcp/rax_exec",
        &[
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        Some(&ping_body),
    )
    .await?;
    assert_eq!(st_ok, 200);
    let parsed_ok: Value = serde_json::from_slice(&b_ok)?;
    assert_eq!(parsed_ok["id"], 1);

    // 3. Path token /t/<token>/mcp/rax_exec + SSE keepalive on slow Bash call
    let slow_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "Bash",
            "arguments": { "command": "sleep 0.25 && echo SSE_DONE" }
        }
    }))?;
    let path_tok = format!("/t/{}/mcp/rax_exec", tunnel.token);
    let (st_sse, head_sse, body_sse) = http_raw(
        &tunnel.url,
        "POST",
        &path_tok,
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        Some(&slow_body),
    )
    .await?;
    assert_eq!(st_sse, 200);
    assert!(head_sse.to_ascii_lowercase().contains("text/event-stream"));
    let sse_text = String::from_utf8_lossy(&body_sse);
    let keepalive_count = sse_text.matches(": waiting\n\n").count();
    assert!(
        keepalive_count >= 2,
        "expected >=2 SSE keepalive frames, got {keepalive_count} in:\n{sse_text}"
    );
    assert!(
        sse_text.contains("event: message\ndata: ") && sse_text.contains("SSE_DONE"),
        "missing final SSE message event:\n{sse_text}"
    );

    // 4. notifications/cancelled aborts in-flight Bash call quickly with -32800
    let url_clone = tunnel.url.clone();
    let path_clone = path_tok.clone();
    let long_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "Bash",
            "arguments": { "command": "sleep 20" }
        }
    }))?;

    let t0 = Instant::now();
    let call_task = tokio::spawn(async move {
        http_raw(
            &url_clone,
            "POST",
            &path_clone,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "text/event-stream"),
            ],
            Some(&long_body),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    let cancel_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 99, "reason": "user aborted" }
    }))?;
    let (st_cancel, _, _) = http_raw(
        &tunnel.url,
        "POST",
        &path_tok,
        &[("Content-Type", "application/json")],
        Some(&cancel_body),
    )
    .await?;
    assert_eq!(st_cancel, 202);

    let (st_aborted, _, body_aborted) = call_task.await??;
    assert_eq!(st_aborted, 200);
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "cancelled call took too long: {:?}",
        t0.elapsed()
    );
    let aborted_text = String::from_utf8_lossy(&body_aborted);
    assert!(
        aborted_text.contains("-32800"),
        "expected JSON-RPC -32800 in SSE response, got:\n{aborted_text}"
    );

    tunnel.close().await;
    Ok(())
}

struct WsRelayBridge {
    relay: Arc<CodexExecServerRelay>,
}

impl TunnelHandler for WsRelayBridge {
    fn handle_http(&self, _req: TunnelHttpRequest, _cancel: CancellationToken) -> TunnelHttpFuture {
        Box::pin(async {
            Ok(TunnelHttpResponse {
                status: 404,
                headers: vec![],
                body: None,
            })
        })
    }

    fn ws_enabled(&self) -> bool {
        true
    }

    fn on_ws_open(&self, conn_id: String, path: String) {
        self.relay.open(conn_id, &path);
    }

    fn on_ws_message(&self, conn_id: String, data: String) {
        self.relay.send_to_process(&conn_id, data);
    }

    fn on_ws_close(&self, conn_id: String) {
        self.relay.close_conn(&conn_id);
    }
}

struct TunnelSlotCallbacks {
    tunnel_tx: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<(String, Option<String>)>>>>,
}

impl CodexRelayCallbacks for TunnelSlotCallbacks {
    fn send_message(&self, conn_id: &str, data: String) {
        if let Some(tx) = self.tunnel_tx.lock().unwrap().as_ref() {
            let _ = tx.send((conn_id.to_string(), Some(data)));
        }
    }

    fn send_close(&self, conn_id: &str) {
        if let Some(tx) = self.tunnel_tx.lock().unwrap().as_ref() {
            let _ = tx.send((conn_id.to_string(), None));
        }
    }
}

#[tokio::test]
async fn codex_exec_server_relay_over_run_tunnel_ws() -> Result<()> {
    let tmp = TempDir::new()?;
    let shell = detect_local_shell();
    // Tiny cross-platform mock stdio JSON-RPC echo using local shell
    let (mock_cmd, mock_args) = if shell.label == "powershell" {
        (
            shell.cmd,
            vec![
                "-NoProfile".to_string(),
                "-Command".to_string(),
                "while ($line = [Console]::In.ReadLine()) { Write-Output ('{\"echo\":' + $line + ',\"cwd\":\"' + (Get-Location).Path.Replace('\\','/') + '\"}') }".to_string(),
            ],
        )
    } else {
        (
            shell.cmd,
            vec![
                shell.flag,
                "while IFS= read -r line; do printf '{\"echo\":%s,\"cwd\":\"%s\"}\\n' \"$line\" \"$(pwd)\"; done".to_string(),
            ],
        )
    };

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Option<String>)>();
    let cb = Arc::new(TunnelSlotCallbacks {
        tunnel_tx: Arc::new(Mutex::new(Some(ev_tx))),
    });
    let relay = Arc::new(CodexExecServerRelay::new(
        tmp.path().to_path_buf(),
        Some(mock_cmd),
        Some(mock_args),
        cb,
    ));

    let bridge = Arc::new(WsRelayBridge {
        relay: relay.clone(),
    });
    let tunnel = Arc::new(tokio::sync::Mutex::new(RunTunnel::start(bridge, None).await?));
    let (ws_url, token) = {
        let t = tunnel.lock().await;
        (t.ws_url.clone(), t.token.clone())
    };

    // Pump relay -> tunnel WS frames
    let tunnel_pump = tunnel.clone();
    let pump_task = tokio::spawn(async move {
        while let Some((cid, msg)) = ev_rx.recv().await {
            let t = tunnel_pump.lock().await;
            match msg {
                Some(data) => t.send_ws(&cid, data),
                None => t.close_ws(&cid),
            }
        }
    });

    // 1. Unauthorized WS upgrade must fail
    let unauth_res = tokio_tungstenite::connect_async(format!("{ws_url}{EXEC_SERVER_WS_PATH}")).await;
    assert!(unauth_res.is_err(), "unauthorized WS should be rejected");

    // 2. Authorized WS round-trip over /t/<token>/ws/exec-server
    let authed_url = format!("{ws_url}/t/{token}{EXEC_SERVER_WS_PATH}");
    let (mut ws, _) = tokio_tungstenite::connect_async(&authed_url).await?;

    let req_payload = json!({ "jsonrpc": "2.0", "id": 7, "method": "initialize" }).to_string();
    ws.send(ClientWsMsg::Text(req_payload.into())).await?;

    let reply_text = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = ws.next().await {
            if let Ok(ClientWsMsg::Text(txt)) = frame {
                return Some(txt.to_string());
            }
        }
        None
    })
    .await?
    .expect("expected echoed NDJSON frame over WS");

    let parsed: Value = serde_json::from_str(&reply_text)?;
    assert_eq!(parsed["echo"]["id"], 7);
    assert_eq!(parsed["echo"]["method"], "initialize");
    assert!(!parsed["cwd"].as_str().unwrap_or("").is_empty());

    let _ = ws.close(None).await;
    relay.close_all();
    pump_task.abort();
    tunnel.lock().await.close().await;
    Ok(())
}
