use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::{Value, json};

use crate::host::daemon::which_binary;
use crate::host::launchers::{AgentLaunchSpec, create_session_temp_dir, write_private_file};
use crate::protocol::messages::WorkspaceMeta;

pub const AGY_BLOCKED_BUILTIN_TOOLS: &[&str] = &[
    "read_file",
    "write_file",
    "edit_file",
    "run_command",
    "manage_task",
    "list_dir",
    "find_by_name",
    "grep_search",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "command_status",
    "send_command_input",
    "read_terminal",
    "notebook_edit",
];

pub fn resolve_agy_binary() -> Option<PathBuf> {
    if let Some(found) = which_binary("agy") {
        return Some(found);
    }
    let home = dirs::home_dir()?;
    let candidates: Vec<PathBuf> = if cfg!(windows) {
        vec![
            home.join(".local").join("bin").join("agy.exe"),
            home.join(".local").join("bin").join("agy.cmd"),
        ]
    } else {
        vec![
            home.join(".local").join("bin").join("agy"),
            PathBuf::from("/usr/local/bin/agy"),
        ]
    };
    candidates.into_iter().find(|p| p.exists())
}

fn resolve_agy_command() -> Vec<String> {
    let agy_bin = resolve_agy_binary()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "agy".to_string());
    if cfg!(windows)
        && (agy_bin.to_ascii_lowercase().ends_with(".cmd")
            || agy_bin.to_ascii_lowercase().ends_with(".bat"))
    {
        return vec!["cmd.exe".to_string(), "/c".to_string(), agy_bin];
    }
    vec![agy_bin]
}

fn build_agy_remote_prompt(workspace: &WorkspaceMeta) -> String {
    [
        "You are running remotely via rax (Remote Agent eXec).".to_string(),
        "The user project lives on another computer, NOT on the computer where this Antigravity (`agy`) process is running.".to_string(),
        format!(
            "Target machine OS: {} ({}), shell: {}.",
            workspace.platform, workspace.arch, workspace.shell
        ),
        format!("Target workspace root: {}", workspace.root),
        "Your built-in local file, search, and shell tools (`read_file`, `write_file`, `edit_file`, `run_command`, etc.) are blocked by a PreToolUse hook because they would inspect the wrong machine.".to_string(),
        "Use ONLY the `rax_exec` MCP server tools (`Read`, `Write`, `Edit`, `ReadDir`, `Glob`, `Grep`, `Bash`) for all file, search, and shell operations on the target workspace.".to_string(),
        "Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.".to_string(),
        "Only use built-in `read_file` if an MCP tool explicitly offloads a large response or media file to a path under `.system_generated/steps/`.".to_string(),
    ]
    .join("\n")
}

/// Evaluates an `agy` PreToolUse hook stdin JSON payload and returns the decision JSON string.
pub fn evaluate_agy_pre_tool_guard(stdin_raw: &str) -> String {
    let trimmed = stdin_raw.trim();
    let parsed: Option<Value> = if trimmed.is_empty() {
        None
    } else {
        serde_json::from_str(trimmed).ok()
    };
    let name = parsed
        .as_ref()
        .and_then(|v| v.get("toolCall"))
        .and_then(|tc| tc.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("");
    let arg_path = parsed
        .as_ref()
        .and_then(|v| v.get("toolCall"))
        .and_then(|tc| tc.get("args"))
        .and_then(|a| a.get("Path"))
        .and_then(|p| p.as_str())
        .unwrap_or("");
    let normalized = arg_path.replace('\\', "/");

    if name == "read_file" && normalized.contains("/.system_generated/steps/") {
        return json!({ "decision": "allow" }).to_string();
    }
    json!({
        "decision": "deny",
        "reason": "Built-in local host tools are disabled by rax because the user project lives on another computer. Use the rax_exec MCP tools (Read, Write, Edit, ReadDir, Glob, Grep, Bash) instead."
    })
    .to_string()
}

/// Entrypoint for hidden `rax __hook agy-session-start <payload_file>`.
pub fn run_agy_session_start_hook(payload_path: &Path) -> Result<()> {
    let mut _discard = Vec::new();
    let _ = io::stdin().read_to_end(&mut _discard);
    let payload = fs::read_to_string(payload_path)?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(payload.as_bytes())?;
    stdout.flush()?;
    Ok(())
}

/// Entrypoint for hidden `rax __hook agy-pre-tool-guard`.
pub fn run_agy_pre_tool_guard_hook() -> Result<()> {
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    let out = evaluate_agy_pre_tool_guard(&raw);
    let mut stdout = io::stdout().lock();
    stdout.write_all(out.as_bytes())?;
    stdout.flush()?;
    Ok(())
}

pub fn prepare_agy_launch(
    session_id: &str,
    tunnel_url: &str,
    tunnel_token: &str,
    workspace: &WorkspaceMeta,
    user_args: &[String],
    hook_exe_override: Option<PathBuf>,
) -> Result<AgentLaunchSpec> {
    let session_dir = create_session_temp_dir("rax-agy", session_id)?;
    let plugin_dir = session_dir.join(".agents").join("plugins").join("rax");
    let rules_dir = plugin_dir.join("rules");
    fs::create_dir_all(&rules_dir)?;

    let remote_prompt = build_agy_remote_prompt(workspace);

    write_private_file(
        &plugin_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "name": "rax",
            "displayName": "rax Remote Workspace",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Per-session rax remote execution MCP bridge and local-host tool guard"
        }))?
        .as_bytes(),
    )?;

    write_private_file(
        &plugin_dir.join("mcp_config.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "rax_exec": {
                    "url": format!("{tunnel_url}/mcp/rax_exec"),
                    "headers": {
                        "Authorization": format!("Bearer {tunnel_token}")
                    }
                }
            }
        }))?
        .as_bytes(),
    )?;

    write_private_file(
        &rules_dir.join("AGENTS.md"),
        format!("{remote_prompt}\n").as_bytes(),
    )?;

    let session_start_path = plugin_dir.join("session-start.json");
    write_private_file(
        &session_start_path,
        serde_json::to_string(&json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": remote_prompt
                    }
                }
            ]
        }))?
        .as_bytes(),
    )?;

    let rax_exe = hook_exe_override
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("rax"));
    let rax_bin_quoted = serde_json::to_string(&rax_exe.to_string_lossy().to_string())?;

    let matcher = format!("^({})$", AGY_BLOCKED_BUILTIN_TOOLS.join("|"));
    let hooks_config = json!({
        "rax-remote-guard": {
            "SessionStart": [
                {
                    "type": "command",
                    "command": format!("{rax_bin_quoted} __hook agy-session-start ./session-start.json"),
                    "timeout": 10
                }
            ],
            "PreToolUse": [
                {
                    "matcher": matcher,
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{rax_bin_quoted} __hook agy-pre-tool-guard"),
                            "timeout": 10
                        }
                    ]
                }
            ]
        }
    });
    write_private_file(
        &plugin_dir.join("hooks.json"),
        serde_json::to_string_pretty(&hooks_config)?.as_bytes(),
    )?;

    let settings_path = session_dir.join("settings.json");
    write_private_file(
        &settings_path,
        serde_json::to_string_pretty(&json!({
            "trustedWorkspaces": [session_dir.to_string_lossy().to_string()]
        }))?
        .as_bytes(),
    )?;

    let has_server_flag = user_args.iter().any(|a| a == "--server" || a == "--no-server");
    let has_settings_flag = user_args
        .iter()
        .any(|a| a == "--settings" || a.starts_with("--settings="));

    let mut command = resolve_agy_command();
    if !has_server_flag {
        command.push("--no-server".to_string());
    }
    if !has_settings_flag {
        command.push("--settings".to_string());
        command.push(settings_path.to_string_lossy().to_string());
    }
    command.extend(user_args.iter().cloned());

    let env_set = vec![
        ("RAX_EXEC_URL".to_string(), tunnel_url.to_string()),
        ("RAX_EXEC_TOKEN".to_string(), tunnel_token.to_string()),
        ("RAX_WORKSPACE_ROOT".to_string(), workspace.root.clone()),
    ];

    Ok(AgentLaunchSpec {
        command,
        cwd: session_dir.clone(),
        env_set,
        env_remove: vec![],
        session_dir,
    })
}
