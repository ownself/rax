use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct RaxPaths {
    pub home: PathBuf,
    pub identity_file: PathBuf,
    pub hosts_file: PathBuf,
    pub authorized_peers_file: PathBuf,
    pub pairing_tickets_file: PathBuf,
    pub host_state_file: PathBuf,
}

pub fn resolve_rax_paths(home_override: Option<&Path>) -> RaxPaths {
    let home = if let Some(p) = home_override {
        p.to_path_buf()
    } else if let Ok(env_home) = std::env::var("RAX_HOME") {
        if !env_home.trim().is_empty() {
            PathBuf::from(env_home)
        } else {
            default_rax_home()
        }
    } else {
        default_rax_home()
    };

    RaxPaths {
        identity_file: home.join("identity.json"),
        hosts_file: home.join("hosts.json"),
        authorized_peers_file: home.join("authorized_peers.json"),
        pairing_tickets_file: home.join("pairing_tickets.json"),
        host_state_file: home.join("host_state.json"),
        home,
    }
}

fn default_rax_home() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".rax")
}
