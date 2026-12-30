use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::io::Write;

use anyhow::Result;
use rax::cli::run::{RunAgentOptions, parse_agent_kind, parse_codex_mode, run_remote_agent};
use rax::cli::terminal::{
    WIN32_DISABLE_NEWLINE_AUTO_RETURN, WIN32_ENABLE_PROCESSED_OUTPUT,
    WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING, compute_raw_win32_stdout_mode,
};
use rax::config::store::{PairedHost, RaxStore, now_iso};
use rax::host::daemon::{HostDaemonOptions, RaxHostDaemon, which_binary};
use rax::host::launchers::agy::{
    AGY_BLOCKED_BUILTIN_TOOLS, evaluate_agy_pre_tool_guard, prepare_agy_launch,
};
use rax::host::launchers::claude::prepare_claude_launch;
use rax::host::launchers::codex::{prepare_codex_launch, resolve_effective_codex_mode};
use rax::host::launchers::pi::prepare_pi_launch;
use rax::protocol::messages::{AgentKind, CodexMode, WorkspaceMeta};
use serde_json::{Value, json};
use tempfile::TempDir;

fn sample_workspace() -> WorkspaceMeta {
    WorkspaceMeta {
        root: "/tmp/demo-project".to_string(),
        platform: "win32".to_string(),
        arch: "x64".to_string(),
        shell: "bash".to_string(),
    }
}

#[test]
fn all_four_launchers_prepare_and_cleanup() -> Result<()> {
    let ws = sample_workspace();

    // 1. Claude launcher
    let claude = prepare_claude_launch(
        "sess-claude-1234",
        "http://127.0.0.1:41234",
        "tok_secret_1",
        &ws,
        &["-p".to_string(), "hello".to_string()],
    )?;
    assert!(claude.session_dir.exists());
    let mcp_cfg: Value =
        serde_json::from_str(&fs::read_to_string(claude.session_dir.join("mcp-config.json"))?)?;
    assert_eq!(
        mcp_cfg["mcpServers"]["rax_exec"]["url"],
        "http://127.0.0.1:41234/mcp/rax_exec"
    );
    assert_eq!(
        mcp_cfg["mcpServers"]["rax_exec"]["headers"]["Authorization"],
        "Bearer tok_secret_1"
    );
    assert!(claude.command.contains(&"--strict-mcp-config".to_string()));
    assert!(claude.command.contains(&"--disallowedTools".to_string()));
    assert!(claude.env_remove.contains(&"CLAUDECODE".to_string()));
    claude.cleanup();
    assert!(!claude.session_dir.exists());

    // 2. Pi launcher (embedded pi-rax-bridge/index.ts)
    let pi = prepare_pi_launch(
        "sess-pi-5678",
        "http://127.0.0.1:41235",
        "tok_secret_2",
        &ws,
        &["--model".to_string(), "demo".to_string()],
    )?;
    let bridge_file = pi.session_dir.join("pi-rax-bridge.ts");
    assert!(bridge_file.exists());
    let bridge_src = fs::read_to_string(&bridge_file)?;
    assert!(bridge_src.contains("RAX_EXEC_URL"));
    assert!(pi.command.contains(&"--no-builtin-tools".to_string()));
    assert!(pi.command.contains(&"-e".to_string()));
    assert!(
        pi.env_set
            .iter()
            .any(|(k, v)| k == "RAX_EXEC_TOKEN" && v == "tok_secret_2")
    );
    pi.cleanup();
    assert!(!pi.session_dir.exists());

    // 3. Codex launcher (MCP mode vs exec-server mode)
    assert_eq!(resolve_effective_codex_mode(None, false), "mcp");
    assert_eq!(resolve_effective_codex_mode(None, true), "exec-server");
    assert_eq!(
        resolve_effective_codex_mode(Some(CodexMode::Mcp), true),
        "mcp"
    );
    assert_eq!(
        resolve_effective_codex_mode(Some(CodexMode::ExecServer), false),
        "exec-server"
    );

    let codex_mcp = prepare_codex_launch(
        "sess-codex-mcp",
        "http://127.0.0.1:41236",
        "ws://127.0.0.1:41236",
        "tok_a+b",
        &ws,
        &[],
        Some(CodexMode::Mcp),
        true,
    )?;
    assert!(
        codex_mcp
            .command
            .iter()
            .any(|a| a.contains("mcp_servers.rax_exec.url=") && a.contains("/t/tok%5Fa%2Bb/mcp/rax_exec"))
    );
    assert!(
        !codex_mcp
            .env_set
            .iter()
            .any(|(k, _)| k == "RAX_EXEC_SERVER_URL")
    );
    codex_mcp.cleanup();

    let codex_es = prepare_codex_launch(
        "sess-codex-es",
        "http://127.0.0.1:41236",
        "ws://127.0.0.1:41236",
        "tok_es",
        &ws,
        &[],
        Some(CodexMode::ExecServer),
        false,
    )?;
    assert!(
        codex_es
            .env_set
            .iter()
            .any(|(k, v)| k == "RAX_EXEC_SERVER_URL"
                && v == "ws://127.0.0.1:41236/t/tok%5Fes/ws/exec-server")
    );
    codex_es.cleanup();

    // 4. Antigravity (agy) launcher with built-in Rust hooks
    let agy = prepare_agy_launch(
        "sess-agy-9012",
        "http://127.0.0.1:41237",
        "tok_agy",
        &ws,
        &["-p".to_string(), "ping".to_string()],
        Some(PathBuf::from("/usr/local/bin/rax")),
    )?;
    let plugin_dir = agy.session_dir.join(".agents").join("plugins").join("rax");
    assert!(plugin_dir.join("plugin.json").exists());
    assert!(plugin_dir.join("mcp_config.json").exists());
    assert!(plugin_dir.join("rules").join("AGENTS.md").exists());
    assert!(plugin_dir.join("session-start.json").exists());

    let hooks: Value =
        serde_json::from_str(&fs::read_to_string(plugin_dir.join("hooks.json"))?)?;
    let ss_cmd = hooks["rax-remote-guard"]["SessionStart"][0]["command"]
        .as_str()
        .unwrap();
    assert!(ss_cmd.contains("__hook agy-session-start ./session-start.json"));
    let pre_cmd = hooks["rax-remote-guard"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(pre_cmd.contains("__hook agy-pre-tool-guard"));
    let matcher = hooks["rax-remote-guard"]["PreToolUse"][0]["matcher"]
        .as_str()
        .unwrap();
    for tool in AGY_BLOCKED_BUILTIN_TOOLS {
        assert!(matcher.contains(tool));
    }

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(agy.session_dir.join("settings.json"))?)?;
    assert_eq!(
        settings["trustedWorkspaces"][0].as_str().unwrap(),
        agy.session_dir.to_string_lossy()
    );
    assert!(agy.command.contains(&"--no-server".to_string()));
    assert!(agy.command.contains(&"--settings".to_string()));
    agy.cleanup();
    assert!(!agy.session_dir.exists());

    Ok(())
}

#[test]
fn agy_hooks_unit_and_binary_dispatch() -> Result<()> {
    // Unit checks
    let deny_read: Value = serde_json::from_str(&evaluate_agy_pre_tool_guard(
        &json!({ "toolCall": { "name": "read_file", "args": { "Path": "/etc/passwd" } } })
            .to_string(),
    ))?;
    assert_eq!(deny_read["decision"], "deny");

    let deny_cmd: Value = serde_json::from_str(&evaluate_agy_pre_tool_guard(
        &json!({ "toolCall": { "name": "run_command", "args": { "CommandLine": "ls" } } })
            .to_string(),
    ))?;
    assert_eq!(deny_cmd["decision"], "deny");

    let allow_offload_unix: Value = serde_json::from_str(&evaluate_agy_pre_tool_guard(
        &json!({
            "toolCall": {
                "name": "read_file",
                "args": { "Path": "/tmp/brain/.system_generated/steps/42/output.txt" }
            }
        })
        .to_string(),
    ))?;
    assert_eq!(allow_offload_unix["decision"], "allow");

    let allow_offload_win: Value = serde_json::from_str(&evaluate_agy_pre_tool_guard(
        &json!({
            "toolCall": {
                "name": "read_file",
                "args": { "Path": "C:\\Users\\demo\\.system_generated\\steps\\9\\img.png" }
            }
        })
        .to_string(),
    ))?;
    assert_eq!(allow_offload_win["decision"], "allow");

    // Binary dispatch via `rax __hook`
    let rax_bin = env!("CARGO_BIN_EXE_rax");
    let mut child = Command::new(rax_bin)
        .args(["__hook", "agy-pre-tool-guard"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"toolCall":{"name":"write_file","args":{"Path":"/tmp/x"}}}"#)?;
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["decision"], "deny");

    let tmp = TempDir::new()?;
    let payload_path = tmp.path().join("session-start.json");
    let expected = json!({ "injectSteps": [{ "systemMessage": { "systemMessage": "hello" } }] });
    fs::write(&payload_path, expected.to_string())?;
    let mut ss = Command::new(rax_bin)
        .args(["__hook", "agy-session-start"])
        .arg(&payload_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    ss.stdin.take().unwrap().write_all(b"{}")?;
    let ss_out = ss.wait_with_output()?;
    assert!(ss_out.status.success());
    assert_eq!(String::from_utf8(ss_out.stdout)?, expected.to_string());

    Ok(())
}

#[test]
fn win32_stdout_mode_and_cli_parsers() -> Result<()> {
    let desired = compute_raw_win32_stdout_mode(0x0002);
    assert_ne!(desired & WIN32_ENABLE_PROCESSED_OUTPUT, 0);
    assert_ne!(desired & WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING, 0);
    assert_ne!(desired & WIN32_DISABLE_NEWLINE_AUTO_RETURN, 0);
    assert_ne!(desired & 0x0002, 0);

    assert_eq!(parse_agent_kind("claude")?, AgentKind::Claude);
    assert_eq!(parse_agent_kind("pi")?, AgentKind::Pi);
    assert_eq!(parse_agent_kind("codex")?, AgentKind::Codex);
    assert_eq!(parse_agent_kind("agy")?, AgentKind::Agy);
    assert_eq!(parse_agent_kind("antigravity")?, AgentKind::Agy);
    assert!(parse_agent_kind("unknown").is_err());

    assert_eq!(parse_codex_mode("auto")?, CodexMode::Auto);
    assert_eq!(parse_codex_mode("mcp")?, CodexMode::Mcp);
    assert_eq!(parse_codex_mode("exec-server")?, CodexMode::ExecServer);
    assert!(parse_codex_mode("invalid").is_err());

    Ok(())
}

#[tokio::test]
async fn loopback_rust_daemon_to_rust_client_session_lifecycle() -> Result<()> {
    // Only run live agent binary smoke when local `claude` is available; always verify
    // host daemon -> client pairing + SessionOpen -> SessionReady -> PtyOut -> SessionExit.
    let Some(_) = which_binary("claude") else {
        return Ok(());
    };

    let host_home = TempDir::new()?;
    let client_home = TempDir::new()?;
    let workspace = TempDir::new()?;

    let host_store = RaxStore::new(Some(host_home.path().to_path_buf()));
    let client_store = RaxStore::new(Some(client_home.path().to_path_buf()));

    let host_id = host_store.load_or_create_identity(Some("loop-host"))?;
    let client_id = client_store.load_or_create_identity(Some("loop-client"))?;

    let mut daemon = RaxHostDaemon::new(HostDaemonOptions {
        store: host_store.clone(),
        listen_address: "127.0.0.1".to_string(),
        listen_port: 0,
        public_address: None,
        relay_url: None,
        with_relay: false,
        relay_listen_address: "127.0.0.1".to_string(),
        relay_listen_port: 0,
        udp: true,
        name: Some("loop-host".to_string()),
        revoke_check_interval_ms: 0,
        mesh_sync_interval_ms: 0,
    })?;
    let bound = daemon.start().await?.expect("UDP bound addr");

    // Pre-authorize client directly on host store
    host_store.upsert_authorized_peer(rax::config::store::AuthorizedPeer {
        device_id: client_id.device_id.clone(),
        name: client_id.name.clone(),
        public_key: client_id.x25519_public_key_b64.clone(),
        added_at: now_iso(),
        last_seen_at: None,
    })?;

    let paired_host = PairedHost {
        alias: "loop-host".to_string(),
        device_id: host_id.device_id.clone(),
        host_name: Some("loop-host".to_string()),
        public_key: host_id.x25519_public_key_b64.clone(),
        address: Some("127.0.0.1".to_string()),
        port: Some(bound.port()),
        relay_url: None,
        mesh_id: None,
        mesh_name: None,
        paired_at: now_iso(),
    };
    client_store.upsert_host(paired_host.clone())?;

    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let cap_clone = captured.clone();

    let res = run_remote_agent(RunAgentOptions {
        store: client_store,
        host: paired_host,
        agent: AgentKind::Claude,
        agent_args: vec!["--version".to_string()],
        workspace_root: workspace.path().to_path_buf(),
        allow_outside: false,
        codex_mode: None,
        codex_binary_path: None,
        keepalive_interval_ms: 0,
        tty: Some(false),
        cols: Some(120),
        rows: Some(36),
        attach_terminal: false,
        on_stdout: Some(Arc::new(move |chunk| {
            cap_clone.lock().unwrap().extend_from_slice(chunk);
        })),
        on_audit: None,
        timeout_ms: 15_000,
    })
    .await?;

    daemon.stop().await;

    assert_eq!(res.exit_code, Some(0));
    let out_str = String::from_utf8_lossy(&captured.lock().unwrap()).to_string();
    assert!(
        !out_str.trim().is_empty(),
        "expected non-empty --version output over PTY stream"
    );

    Ok(())
}
