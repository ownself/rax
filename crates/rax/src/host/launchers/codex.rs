use anyhow::Result;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use crate::host::daemon::which_binary;
use crate::host::launchers::{AgentLaunchSpec, create_session_temp_dir};
use crate::protocol::messages::{CodexMode, WorkspaceMeta};

fn resolve_codex_command() -> Vec<String> {
    let codex_bin = which_binary("codex")
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "codex".to_string());
    if cfg!(windows)
        && (codex_bin.to_ascii_lowercase().ends_with(".cmd")
            || codex_bin.to_ascii_lowercase().ends_with(".bat"))
    {
        return vec!["cmd.exe".to_string(), "/c".to_string(), codex_bin];
    }
    vec![codex_bin]
}

fn toml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""))
}

pub fn resolve_effective_codex_mode(requested: Option<CodexMode>, local_has_codex: bool) -> &'static str {
    match requested {
        Some(CodexMode::Mcp) => "mcp",
        Some(CodexMode::ExecServer) => "exec-server",
        Some(CodexMode::Auto) | None => {
            if local_has_codex {
                "exec-server"
            } else {
                "mcp"
            }
        }
    }
}

fn build_codex_developer_instructions(workspace: &WorkspaceMeta, mode: &str) -> String {
    let mut base = vec![
        "You are running remotely via rax (Remote Agent eXec).".to_string(),
        "The user project lives on another computer, NOT on the host where this Codex process runs.".to_string(),
        format!(
            "Target machine OS: {} ({}), shell: {}.",
            workspace.platform, workspace.arch, workspace.shell
        ),
        format!("Target workspace root: {}", workspace.root),
    ];
    if mode == "mcp" {
        base.push(
            "Use ONLY the `rax_exec` MCP server tools (`Read`, `Write`, `Edit`, `ReadDir`, `Glob`, `Grep`, `Bash`) for all file, search, and shell operations on the target workspace.".to_string(),
        );
        base.push(
            "Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.".to_string(),
        );
    } else {
        base.push(
            "All execution requests are routed via the local `codex exec-server` relay to the target workspace.".to_string(),
        );
    }
    base.join("\n")
}

pub fn prepare_codex_launch(
    session_id: &str,
    tunnel_url: &str,
    tunnel_ws_url: &str,
    tunnel_token: &str,
    workspace: &WorkspaceMeta,
    user_args: &[String],
    codex_mode: Option<CodexMode>,
    local_has_codex: bool,
) -> Result<AgentLaunchSpec> {
    let effective_mode = resolve_effective_codex_mode(codex_mode, local_has_codex);
    let session_dir = create_session_temp_dir("rax-codex", session_id)?;
    let mut command = resolve_codex_command();

    let encoded_tok = utf8_percent_encode(tunnel_token, NON_ALPHANUMERIC).to_string();
    let mcp_url = format!("{tunnel_url}/t/{encoded_tok}/mcp/rax_exec");
    let exec_server_ws_url = format!("{tunnel_ws_url}/t/{encoded_tok}/ws/exec-server");

    command.extend([
        "-c".to_string(),
        format!("mcp_servers.rax_exec.url={}", toml_string(&mcp_url)),
        "-c".to_string(),
        "mcp_servers.rax_exec.enabled=true".to_string(),
        "-c".to_string(),
        "mcp_servers.rax_exec.startup_timeout_sec=120".to_string(),
        "-c".to_string(),
        "mcp_servers.rax_exec.tool_timeout_sec=600".to_string(),
        "-c".to_string(),
        format!(
            "developer_instructions={}",
            toml_string(&build_codex_developer_instructions(workspace, effective_mode))
        ),
    ]);
    command.extend(user_args.iter().cloned());

    let mut env_set = vec![
        ("RAX_CODEX_MODE".to_string(), effective_mode.to_string()),
        ("RAX_EXEC_URL".to_string(), tunnel_url.to_string()),
        ("RAX_EXEC_TOKEN".to_string(), tunnel_token.to_string()),
        ("RAX_WORKSPACE_ROOT".to_string(), workspace.root.clone()),
    ];
    if effective_mode == "exec-server" {
        env_set.push(("RAX_EXEC_SERVER_URL".to_string(), exec_server_ws_url));
        env_set.push(("RAX_EXEC_SERVER_TOKEN".to_string(), tunnel_token.to_string()));
    }

    Ok(AgentLaunchSpec {
        command,
        cwd: session_dir.clone(),
        env_set,
        env_remove: vec![],
        session_dir,
    })
}
