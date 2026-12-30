use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;

use crate::exec::path_norm::{is_path_inside, real_path_or_ancestor};

#[derive(Clone, Debug)]
pub struct GateDecision {
    pub allowed: bool,
    pub reason: Option<String>,
}

impl GateDecision {
    fn allow() -> Self {
        Self {
            allowed: true,
            reason: None,
        }
    }

    fn deny(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            reason: Some(reason.into()),
        }
    }
}

struct GatePatterns {
    sensitive_dirs: Vec<Regex>,
    sensitive_files: Vec<Regex>,
    non_secret_allow: Vec<Regex>,
    literal_secrets: Vec<Regex>,
    blocked_commands: Vec<(Regex, &'static str)>,
}

fn patterns() -> &'static GatePatterns {
    static PATS: OnceLock<GatePatterns> = OnceLock::new();
    PATS.get_or_init(|| GatePatterns {
        sensitive_dirs: vec![
            Regex::new(r"(?i)(?:^|[\\/])\.ssh(?:$|[\\/])").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.aws(?:$|[\\/])").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.gnupg(?:$|[\\/])").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.kube(?:$|[\\/])").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.docker(?:$|[\\/])config\.json$").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.rax(?:$|[\\/])").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])var[\\/]run[\\/]tailscale(?:$|[\\/])").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])etc[\\/]shadow$").unwrap(),
        ],
        sensitive_files: vec![
            Regex::new(r"(?i)(?:^|[\\/])(?:auth|\.credentials)\.json$").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.netrc$").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.npmrc$").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])\.pypirc$").unwrap(),
            Regex::new(r"(?i)(?:^|[\\/])id_(?:rsa|dsa|ecdsa|ed25519)$").unwrap(),
        ],
        non_secret_allow: vec![
            Regex::new(r"(?i)\.pub$").unwrap(),
            Regex::new(r"(?i)\.env\.(?:example|sample|template)$").unwrap(),
        ],
        literal_secrets: vec![
            Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
            Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA)[0-9A-Z]{16})\b").unwrap(),
            Regex::new(r"\bsk-[A-Za-z0-9_-]{32,}").unwrap(),
        ],
        blocked_commands: vec![
            (
                Regex::new(r"(?i)\bgit\s+(?:-[^\s]+\s+)*credential(?:-[a-z0-9-]+)?\b").unwrap(),
                "blocked credential extraction via git credential",
            ),
            (
                Regex::new(r#"(?i)(?:^|[\s'"=:(])(?:~|\$HOME|%USERPROFILE%)?[\\/]\.(?:ssh|aws|gnupg|kube|rax)(?:[\\/\s'"]|$)"#).unwrap(),
                "blocked command referencing sensitive credential directory",
            ),
            (
                Regex::new(r"(?i)/var/run/tailscale\b|\btailscale\s+status\b").unwrap(),
                "blocked command accessing Tailscale socket or topology",
            ),
        ],
    })
}

pub fn is_sensitive_path(target_path: &Path, home_dir: &Path) -> bool {
    let pats = patterns();
    let normalized = target_path.to_string_lossy().replace('\\', "/");
    if pats.non_secret_allow.iter().any(|p| p.is_match(&normalized)) {
        return false;
    }
    if pats.sensitive_dirs.iter().any(|p| p.is_match(&normalized)) {
        return true;
    }
    if pats.sensitive_files.iter().any(|p| p.is_match(&normalized)) {
        return true;
    }
    let real_home = real_path_or_ancestor(home_dir);
    let real_target = real_path_or_ancestor(target_path);
    for dir in [".ssh", ".aws", ".gnupg", ".kube", ".rax"] {
        if is_path_inside(&real_home.join(dir), &real_target) {
            return true;
        }
    }
    false
}

pub fn contains_literal_secret(text: &str) -> bool {
    let pats = patterns();
    for re in &pats.literal_secrets {
        if let Some(m) = re.find(text) {
            // For `sk-...`, require at least one digit (matching TS lookahead `(?=[A-Za-z0-9_-]*\d)`)
            let matched = m.as_str();
            if matched.starts_with("sk-") && !matched.bytes().any(|b| b.is_ascii_digit()) {
                continue;
            }
            return true;
        }
    }
    false
}

#[derive(Clone, Debug)]
pub struct ExecutorGate {
    pub workspace_real_root: PathBuf,
    pub allow_outside: bool,
    pub home_dir: PathBuf,
}

impl ExecutorGate {
    pub fn new(workspace_root: &Path, allow_outside: bool, home_dir: Option<PathBuf>) -> Self {
        Self {
            workspace_real_root: real_path_or_ancestor(workspace_root),
            allow_outside,
            home_dir: home_dir
                .or_else(dirs::home_dir)
                .unwrap_or_else(|| PathBuf::from(".")),
        }
    }

    pub fn check_path(&self, kind: &str, real_target: &Path) -> GateDecision {
        if is_sensitive_path(real_target, &self.home_dir) {
            return GateDecision::deny(format!(
                "access denied ({kind}): \"{}\" matches sensitive credential path policy",
                real_target.display()
            ));
        }
        if !self.allow_outside && !is_path_inside(&self.workspace_real_root, real_target) {
            return GateDecision::deny(format!(
                "access denied ({kind}): \"{}\" is outside workspace \"{}\"",
                real_target.display(),
                self.workspace_real_root.display()
            ));
        }
        GateDecision::allow()
    }

    pub fn check_exec(&self, command: &str, real_cwd: &Path) -> GateDecision {
        if !self.allow_outside && !is_path_inside(&self.workspace_real_root, real_cwd) {
            return GateDecision::deny(format!(
                "exec denied: cwd \"{}\" is outside workspace \"{}\"",
                real_cwd.display(),
                self.workspace_real_root.display()
            ));
        }
        if contains_literal_secret(command) {
            return GateDecision::deny(
                "exec denied: command contains a literal secret or private key pattern",
            );
        }
        for (re, reason) in &patterns().blocked_commands {
            if re.is_match(command) {
                return GateDecision::deny(format!("exec denied: {reason}"));
            }
        }
        GateDecision::allow()
    }
}
