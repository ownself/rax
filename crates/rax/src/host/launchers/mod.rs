pub mod agy;
pub mod claude;
pub mod codex;
pub mod pi;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::config::store::{encode_b64url, random_bytes_vec};

#[derive(Debug)]
pub struct AgentLaunchSpec {
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub env_set: Vec<(String, String)>,
    pub env_remove: Vec<String>,
    pub session_dir: PathBuf,
}

impl AgentLaunchSpec {
    pub fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.session_dir);
    }
}

pub fn create_session_temp_dir(prefix: &str, session_id: &str) -> Result<PathBuf> {
    let short_id = &session_id[..session_id.len().min(8)];
    let rand_suffix = encode_b64url(&random_bytes_vec(6));
    let dir = std::env::temp_dir().join(format!("{prefix}-{short_id}-{rand_suffix}"));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

pub fn write_private_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
