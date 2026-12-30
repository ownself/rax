use std::path::PathBuf;

use anyhow::Result;

use crate::host::daemon::which_binary;
use crate::host::launchers::{AgentLaunchSpec, create_session_temp_dir, write_private_file};
use crate::protocol::messages::WorkspaceMeta;

pub const PI_RAX_BRIDGE_SOURCE: &str =
    include_str!("../../../../../extensions/pi-rax-bridge/index.ts");

fn resolve_pi_command() -> Vec<String> {
    let pi_bin = which_binary("pi")
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "pi".to_string());

    if cfg!(windows)
        && (pi_bin.to_ascii_lowercase().ends_with(".cmd")
            || pi_bin.to_ascii_lowercase().ends_with(".bat"))
    {
        let bin_path = PathBuf::from(&pi_bin);
        if let Some(dir) = bin_path.parent() {
            let cli_candidate = dir
                .join("node_modules")
                .join("@earendil-works")
                .join("pi-coding-agent")
                .join("dist")
                .join("bundle")
                .join("cli.js");
            let alt_candidate = dir
                .join("node_modules")
                .join("@mariozechner")
                .join("pi-coding-agent")
                .join("dist")
                .join("cli.js");
            let node_bin = which_binary("node")
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "node".to_string());
            if cli_candidate.exists() {
                return vec![node_bin, cli_candidate.to_string_lossy().to_string()];
            }
            if alt_candidate.exists() {
                return vec![node_bin, alt_candidate.to_string_lossy().to_string()];
            }
        }
        return vec!["cmd.exe".to_string(), "/c".to_string(), pi_bin];
    }

    vec![pi_bin]
}

fn build_pi_system_prompt(workspace: &WorkspaceMeta) -> String {
    [
        "You are running remotely via rax (Remote Agent eXec).".to_string(),
        "The user project lives on another computer, NOT on the computer where this Pi process is running.".to_string(),
        format!(
            "Target machine OS: {} ({}), shell: {}.",
            workspace.platform, workspace.arch, workspace.shell
        ),
        format!("Target workspace root: {}", workspace.root),
        "All provided tools (`read`, `write`, `edit`, `ls`, `find`, `grep`, `bash`) execute on the target local computer.".to_string(),
        "Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.".to_string(),
    ]
    .join("\n")
}

pub fn prepare_pi_launch(
    session_id: &str,
    tunnel_url: &str,
    tunnel_token: &str,
    workspace: &WorkspaceMeta,
    user_args: &[String],
) -> Result<AgentLaunchSpec> {
    let session_dir = create_session_temp_dir("rax-pi", session_id)?;
    let bridge_dest = session_dir.join("pi-rax-bridge.ts");
    write_private_file(&bridge_dest, PI_RAX_BRIDGE_SOURCE.as_bytes())?;

    let mut command = resolve_pi_command();
    command.extend([
        "--no-builtin-tools".to_string(),
        "--no-extensions".to_string(),
        "--no-mcp".to_string(),
        "--no-context-files".to_string(),
        "-e".to_string(),
        bridge_dest.to_string_lossy().to_string(),
        "--append-system-prompt".to_string(),
        build_pi_system_prompt(workspace),
    ]);
    command.extend(user_args.iter().cloned());

    let env_set = vec![
        ("RAX_EXEC_URL".to_string(), tunnel_url.to_string()),
        ("RAX_EXEC_TOKEN".to_string(), tunnel_token.to_string()),
        ("RAX_WORKSPACE_ROOT".to_string(), workspace.root.clone()),
        (
            "RAX_WORKSPACE_PLATFORM".to_string(),
            workspace.platform.clone(),
        ),
        ("RAX_WORKSPACE_ARCH".to_string(), workspace.arch.clone()),
        ("RAX_WORKSPACE_SHELL".to_string(), workspace.shell.clone()),
    ];

    Ok(AgentLaunchSpec {
        command,
        cwd: session_dir.clone(),
        env_set,
        env_remove: vec![],
        session_dir,
    })
}
