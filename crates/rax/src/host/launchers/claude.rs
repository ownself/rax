use anyhow::Result;
use serde_json::json;

use crate::host::daemon::which_binary;
use crate::host::launchers::{AgentLaunchSpec, create_session_temp_dir, write_private_file};
use crate::protocol::messages::WorkspaceMeta;

const CLAUDE_DISALLOWED_BUILTIN_TOOLS: &[&str] = &[
    "Bash",
    "Read",
    "Write",
    "Edit",
    "Glob",
    "Grep",
    "NotebookEdit",
];

fn build_claude_system_prompt(workspace: &WorkspaceMeta) -> String {
    [
        "You are running remotely via rax (Remote Agent eXec).".to_string(),
        "The user project lives on another computer, NOT on the computer where this Claude process is running.".to_string(),
        format!(
            "Target machine OS: {} ({}), shell: {}.",
            workspace.platform, workspace.arch, workspace.shell
        ),
        format!("Target workspace root: {}", workspace.root),
        "Your built-in local file, search, and shell tools are disabled because they would inspect the wrong machine.".to_string(),
        "Use ONLY the `rax_exec` MCP tools (`mcp__rax_exec__Read`, `mcp__rax_exec__Write`, `mcp__rax_exec__Edit`, `mcp__rax_exec__ReadDir`, `mcp__rax_exec__Glob`, `mcp__rax_exec__Grep`, `mcp__rax_exec__Bash`) for all file, search, and shell operations.".to_string(),
        "Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.".to_string(),
    ]
    .join("\n")
}

pub fn prepare_claude_launch(
    session_id: &str,
    tunnel_url: &str,
    tunnel_token: &str,
    workspace: &WorkspaceMeta,
    user_args: &[String],
) -> Result<AgentLaunchSpec> {
    let claude_bin = which_binary("claude")
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "claude".to_string());

    let session_dir = create_session_temp_dir("rax-claude", session_id)?;
    let mcp_config_path = session_dir.join("mcp-config.json");

    let mcp_config = json!({
        "mcpServers": {
            "rax_exec": {
                "type": "http",
                "url": format!("{tunnel_url}/mcp/rax_exec"),
                "headers": {
                    "Authorization": format!("Bearer {tunnel_token}")
                }
            }
        }
    });
    write_private_file(
        &mcp_config_path,
        serde_json::to_string_pretty(&mcp_config)?.as_bytes(),
    )?;

    let mut command = Vec::new();
    if cfg!(windows)
        && (claude_bin.to_ascii_lowercase().ends_with(".cmd")
            || claude_bin.to_ascii_lowercase().ends_with(".bat"))
    {
        command.push("cmd.exe".to_string());
        command.push("/c".to_string());
    }
    command.push(claude_bin);
    command.push("--mcp-config".to_string());
    command.push(mcp_config_path.to_string_lossy().to_string());
    command.push("--strict-mcp-config".to_string());
    command.push("--disallowedTools".to_string());
    for t in CLAUDE_DISALLOWED_BUILTIN_TOOLS {
        command.push((*t).to_string());
    }
    command.push("--append-system-prompt".to_string());
    command.push(build_claude_system_prompt(workspace));
    command.extend(user_args.iter().cloned());

    Ok(AgentLaunchSpec {
        command,
        cwd: session_dir.clone(),
        env_set: vec![],
        env_remove: vec![
            "CLAUDECODE".to_string(),
            "CLAUDE_CODE_ENTRYPOINT".to_string(),
        ],
        session_dir,
    })
}
