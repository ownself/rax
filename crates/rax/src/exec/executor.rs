use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::exec::gate::ExecutorGate;
use crate::exec::path_norm::{
    DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_READ_LINES, DEFAULT_MAX_SHELL_BYTES,
    real_path_or_ancestor, resolve_workspace_path, to_display_path, truncate_output,
};
use crate::host::daemon::which_binary;

const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_BASH_TIMEOUT_MS: u64 = 120_000;
const MAX_BASH_TIMEOUT_MS: u64 = 600_000;
const MAX_SUBPROCESS_CAPTURE: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum McpContentItem {
    Text { text: String },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallResult {
    pub content: Vec<McpContentItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl ToolCallResult {
    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            content: vec![McpContentItem::Text { text: text.into() }],
            is_error: None,
        }
    }

    pub fn err_text(msg: impl Into<String>) -> Self {
        Self {
            content: vec![McpContentItem::Text { text: msg.into() }],
            is_error: Some(true),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutorToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub tool: String,
    pub allowed: bool,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct ShellInfo {
    pub cmd: PathBuf,
    pub flag: String,
    pub label: String,
}

impl ShellInfo {
    pub fn build_args(&self, command: &str) -> Vec<String> {
        if self.label == "powershell" {
            vec![
                "-NoProfile".to_string(),
                "-Command".to_string(),
                command.to_string(),
            ]
        } else {
            vec![self.flag.clone(), command.to_string()]
        }
    }
}

pub fn detect_local_shell() -> ShellInfo {
    if cfg!(windows) {
        if let Some(bash) = which_binary("bash") {
            return ShellInfo {
                cmd: bash,
                flag: "-c".to_string(),
                label: "bash".to_string(),
            };
        }
        let pwsh = which_binary("pwsh")
            .or_else(|| which_binary("powershell"))
            .unwrap_or_else(|| PathBuf::from("powershell.exe"));
        return ShellInfo {
            cmd: pwsh,
            flag: "-Command".to_string(),
            label: "powershell".to_string(),
        };
    }
    if let Some(bash) = which_binary("bash") {
        return ShellInfo {
            cmd: bash,
            flag: "-lc".to_string(),
            label: "bash".to_string(),
        };
    }
    ShellInfo {
        cmd: PathBuf::from("/bin/sh"),
        flag: "-c".to_string(),
        label: "sh".to_string(),
    }
}

pub fn kill_process_tree(pid: u32) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    #[cfg(unix)]
    {
        let neg = format!("-{pid}");
        let ok = std::process::Command::new("kill")
            .args(["-KILL", &neg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn detect_image_mime(path: &Path, head: &[u8]) -> Option<&'static str> {
    if head.len() >= 8 && &head[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("image/png");
    }
    if head.len() >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff {
        return Some("image/jpeg");
    }
    if head.len() >= 6 && head[..6].starts_with(b"GIF8") {
        return Some("image/gif");
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => Some("image/png"),
        Some("jpg" | "jpeg") => Some("image/jpeg"),
        Some("webp") => Some("image/webp"),
        Some("gif") => Some("image/gif"),
        _ => None,
    }
}

fn is_probably_binary(buf: &[u8]) -> bool {
    let sample = &buf[..buf.len().min(4096)];
    sample.contains(&0)
}

pub struct LocalExecutorOptions {
    pub workspace_root: PathBuf,
    pub allow_outside: bool,
    pub home_dir: Option<PathBuf>,
    pub rg_path: Option<PathBuf>,
    pub shell: Option<PathBuf>,
    pub on_audit: Option<Arc<dyn Fn(AuditEvent) + Send + Sync>>,
}

#[derive(Clone)]
pub struct LocalExecutor {
    pub workspace_root: PathBuf,
    pub gate: ExecutorGate,
    pub shell_info: ShellInfo,
    rg_path: Option<PathBuf>,
    on_audit: Option<Arc<dyn Fn(AuditEvent) + Send + Sync>>,
}

impl LocalExecutor {
    pub fn new(opts: LocalExecutorOptions) -> Self {
        let workspace_root = real_path_or_ancestor(&opts.workspace_root);
        let gate = ExecutorGate::new(&workspace_root, opts.allow_outside, opts.home_dir);
        let shell_info = match opts.shell {
            Some(cmd) => {
                let label = cmd
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sh")
                    .to_string();
                ShellInfo {
                    cmd,
                    flag: "-c".to_string(),
                    label,
                }
            }
            None => detect_local_shell(),
        };
        let rg_path = opts.rg_path.or_else(|| which_binary("rg"));
        Self {
            workspace_root,
            gate,
            shell_info,
            rg_path,
            on_audit: opts.on_audit,
        }
    }

    fn audit(&self, tool: &str, allowed: bool, detail: impl Into<String>) {
        if let Some(cb) = &self.on_audit {
            cb(AuditEvent {
                tool: tool.to_string(),
                allowed,
                detail: detail.into(),
            });
        }
    }

    pub fn tool_definitions(&self) -> Vec<ExecutorToolDefinition> {
        vec![
            ExecutorToolDefinition {
                name: "Read".to_string(),
                description: "Read a file from the local workspace (supports line offset/limit and image files). Paths may be relative to the workspace root or absolute.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "file_path": { "type": "string", "description": "Path to the file to read." },
                        "offset": { "type": "integer", "description": "1-based starting line number (optional)." },
                        "limit": { "type": "integer", "description": "Maximum number of lines to read (optional)." }
                    },
                    "required": ["file_path"]
                }),
            },
            ExecutorToolDefinition {
                name: "Write".to_string(),
                description: "Create or overwrite a file in the local workspace with the provided full content.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "file_path": { "type": "string", "description": "Path to the file to write." },
                        "content": { "type": "string", "description": "Full UTF-8 text content to write." }
                    },
                    "required": ["file_path", "content"]
                }),
            },
            ExecutorToolDefinition {
                name: "Edit".to_string(),
                description: "Replace exact text in an existing local file. Fails if old_string is not found or matches multiple times unless replace_all is true.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "file_path": { "type": "string", "description": "Path to the file to edit." },
                        "old_string": { "type": "string", "description": "Exact text to replace." },
                        "new_string": { "type": "string", "description": "Replacement text." },
                        "replace_all": { "type": "boolean", "description": "Replace all occurrences (default false)." }
                    },
                    "required": ["file_path", "old_string", "new_string"]
                }),
            },
            ExecutorToolDefinition {
                name: "ReadDir".to_string(),
                description: "List files and subdirectories in a local workspace directory.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path (defaults to workspace root)." }
                    }
                }),
            },
            ExecutorToolDefinition {
                name: "Glob".to_string(),
                description: "Find files in the local workspace matching a glob pattern (uses ripgrep --files).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string", "description": "Glob pattern (e.g. \"**/*.ts\"). Optional." },
                        "path": { "type": "string", "description": "Subdirectory to search (defaults to workspace root)." },
                        "limit": { "type": "integer", "description": "Maximum files to return (default 200)." }
                    }
                }),
            },
            ExecutorToolDefinition {
                name: "Grep".to_string(),
                description: "Search file contents in the local workspace using ripgrep regex.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string", "description": "Regex pattern to search for." },
                        "path": { "type": "string", "description": "Subdirectory or file to search (defaults to workspace root)." },
                        "glob": { "type": "string", "description": "Optional glob filter (e.g. \"*.ts\")." },
                        "case_insensitive": { "type": "boolean", "description": "Case-insensitive search." },
                        "limit": { "type": "integer", "description": "Maximum matching lines (default 200)." }
                    },
                    "required": ["pattern"]
                }),
            },
            ExecutorToolDefinition {
                name: "Bash".to_string(),
                description: format!(
                    "Execute a shell command in the local workspace ({}, shell: {}).",
                    std::env::consts::OS,
                    self.shell_info.label
                ),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "command": { "type": "string", "description": "Shell command to execute." },
                        "cwd": { "type": "string", "description": "Working directory (defaults to workspace root)." },
                        "timeout_ms": { "type": "integer", "description": "Timeout in milliseconds (default 120000, max 600000)." }
                    },
                    "required": ["command"]
                }),
            },
        ]
    }

    pub async fn call_tool(
        &self,
        name: &str,
        args: Value,
        cancel: CancellationToken,
    ) -> ToolCallResult {
        let obj = match args.as_object() {
            Some(m) => m,
            None => return ToolCallResult::err_text("tool arguments must be an object"),
        };
        match name {
            "Read" => self.tool_read(obj),
            "Write" => self.tool_write(obj),
            "Edit" => self.tool_edit(obj),
            "ReadDir" => self.tool_readdir(obj),
            "Glob" => self.tool_glob(obj, cancel).await,
            "Grep" => self.tool_grep(obj, cancel).await,
            "Bash" => self.tool_bash(obj, cancel).await,
            _ => ToolCallResult::err_text(format!("Unknown tool: {name}")),
        }
    }

    fn tool_read(&self, args: &serde_json::Map<String, Value>) -> ToolCallResult {
        let raw_path = args
            .get("file_path")
            .or_else(|| args.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if raw_path.trim().is_empty() {
            return ToolCallResult::err_text("file_path is required");
        }
        let (_, real) = resolve_workspace_path(&self.workspace_root, raw_path, &self.gate.home_dir);
        let decision = self.gate.check_path("read", &real);
        self.audit("Read", decision.allowed, real.display().to_string());
        if !decision.allowed {
            return ToolCallResult::err_text(decision.reason.unwrap_or_else(|| "access denied".into()));
        }

        let meta = match fs::metadata(&real) {
            Ok(m) => m,
            Err(e) => return ToolCallResult::err_text(format!("Failed to read {}: {e}", real.display())),
        };
        if meta.is_dir() {
            return ToolCallResult::err_text(format!("{} is a directory; use ReadDir instead", real.display()));
        }

        let bytes = match fs::read(&real) {
            Ok(b) => b,
            Err(e) => return ToolCallResult::err_text(format!("Failed to read {}: {e}", real.display())),
        };

        if let Some(mime) = detect_image_mime(&real, &bytes) {
            if bytes.len() > MAX_IMAGE_BYTES {
                return ToolCallResult::err_text(format!(
                    "Image file exceeds max size ({} bytes > {MAX_IMAGE_BYTES})",
                    bytes.len()
                ));
            }
            return ToolCallResult {
                content: vec![McpContentItem::Image {
                    data: BASE64_STD.encode(&bytes),
                    mime_type: mime.to_string(),
                }],
                is_error: None,
            };
        }

        if is_probably_binary(&bytes) {
            return ToolCallResult::err_text(format!(
                "Binary file ({} bytes) cannot be displayed as text",
                bytes.len()
            ));
        }

        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let offset = args
            .get("offset")
            .and_then(|v| v.as_u64())
            .map(|n| n.max(1) as usize)
            .unwrap_or(1);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n.max(1) as usize)
            .unwrap_or(DEFAULT_MAX_READ_LINES);

        let start = offset.saturating_sub(1).min(total);
        let end = (start + limit).min(total);

        let mut out = String::new();
        for (idx, line) in lines[start..end].iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&format!("{}\t{line}", start + idx + 1));
        }
        let (mut final_text, _) = truncate_output(&out, DEFAULT_MAX_READ_BYTES);
        if end < total {
            final_text.push_str(&format!(
                "\n\n[Showing lines {}-{} of {total}; pass offset={} to read more]",
                start + 1,
                end,
                end + 1
            ));
        }
        ToolCallResult::ok_text(final_text)
    }

    fn tool_write(&self, args: &serde_json::Map<String, Value>) -> ToolCallResult {
        let raw_path = args
            .get("file_path")
            .or_else(|| args.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if raw_path.trim().is_empty() {
            return ToolCallResult::err_text("file_path is required");
        }
        let Some(content) = args.get("content").and_then(|v| v.as_str()) else {
            return ToolCallResult::err_text("content string is required");
        };
        let (_, real) = resolve_workspace_path(&self.workspace_root, raw_path, &self.gate.home_dir);
        let decision = self.gate.check_path("write", &real);
        self.audit("Write", decision.allowed, real.display().to_string());
        if !decision.allowed {
            return ToolCallResult::err_text(decision.reason.unwrap_or_else(|| "access denied".into()));
        }

        if let Some(parent) = real.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return ToolCallResult::err_text(format!("Failed to create parent dirs: {e}"));
            }
        }
        if let Err(e) = fs::write(&real, content) {
            return ToolCallResult::err_text(format!("Failed to write {}: {e}", real.display()));
        }
        ToolCallResult::ok_text(format!(
            "Wrote {} bytes to {}",
            content.len(),
            to_display_path(&self.workspace_root, &real)
        ))
    }

    fn tool_edit(&self, args: &serde_json::Map<String, Value>) -> ToolCallResult {
        let raw_path = args
            .get("file_path")
            .or_else(|| args.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if raw_path.trim().is_empty() {
            return ToolCallResult::err_text("file_path is required");
        }
        let Some(old_string) = args.get("old_string").and_then(|v| v.as_str()) else {
            return ToolCallResult::err_text("old_string and new_string are required");
        };
        let Some(new_string) = args.get("new_string").and_then(|v| v.as_str()) else {
            return ToolCallResult::err_text("old_string and new_string are required");
        };
        if old_string.is_empty() {
            return ToolCallResult::err_text("old_string cannot be empty");
        }
        let replace_all = args
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let (_, real) = resolve_workspace_path(&self.workspace_root, raw_path, &self.gate.home_dir);
        let decision = self.gate.check_path("write", &real);
        self.audit("Edit", decision.allowed, real.display().to_string());
        if !decision.allowed {
            return ToolCallResult::err_text(decision.reason.unwrap_or_else(|| "access denied".into()));
        }

        let current = match fs::read_to_string(&real) {
            Ok(s) => s,
            Err(e) => return ToolCallResult::err_text(format!("Failed to read {}: {e}", real.display())),
        };
        let count = current.matches(old_string).count();
        if count == 0 {
            return ToolCallResult::err_text("old_string not found in file");
        }
        if count > 1 && !replace_all {
            return ToolCallResult::err_text(format!(
                "old_string matched {count} times; provide more surrounding context or set replace_all=true"
            ));
        }

        let updated = if replace_all {
            current.replace(old_string, new_string)
        } else {
            current.replacen(old_string, new_string, 1)
        };
        if let Err(e) = fs::write(&real, &updated) {
            return ToolCallResult::err_text(format!("Failed to write {}: {e}", real.display()));
        }
        ToolCallResult::ok_text(format!(
            "Replaced {} occurrence(s) in {}",
            if replace_all { count } else { 1 },
            to_display_path(&self.workspace_root, &real)
        ))
    }

    fn tool_readdir(&self, args: &serde_json::Map<String, Value>) -> ToolCallResult {
        let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let (_, real) = resolve_workspace_path(&self.workspace_root, raw_path, &self.gate.home_dir);
        let decision = self.gate.check_path("read", &real);
        self.audit("ReadDir", decision.allowed, real.display().to_string());
        if !decision.allowed {
            return ToolCallResult::err_text(decision.reason.unwrap_or_else(|| "access denied".into()));
        }

        let entries = match fs::read_dir(&real) {
            Ok(rd) => rd,
            Err(e) => return ToolCallResult::err_text(format!("Failed to read dir {}: {e}", real.display())),
        };
        let mut names = Vec::new();
        for item in entries.flatten() {
            let mut label = item.file_name().to_string_lossy().to_string();
            if item.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                label.push('/');
            }
            names.push(label);
        }
        names.sort();
        if names.is_empty() {
            ToolCallResult::ok_text("(empty directory)")
        } else {
            ToolCallResult::ok_text(names.join("\n"))
        }
    }

    async fn tool_glob(
        &self,
        args: &serde_json::Map<String, Value>,
        cancel: CancellationToken,
    ) -> ToolCallResult {
        let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n.clamp(1, 2000) as usize)
            .unwrap_or(200);

        let (_, real) = resolve_workspace_path(&self.workspace_root, raw_path, &self.gate.home_dir);
        let decision = self.gate.check_path("read", &real);
        self.audit("Glob", decision.allowed, format!("{} {}", real.display(), pattern));
        if !decision.allowed {
            return ToolCallResult::err_text(decision.reason.unwrap_or_else(|| "access denied".into()));
        }

        let Some(rg) = &self.rg_path else {
            return ToolCallResult::err_text("ripgrep (rg) is not installed on the local machine");
        };

        let mut rg_args = vec!["--files".to_string()];
        if !pattern.trim().is_empty() {
            rg_args.push("-g".to_string());
            rg_args.push(pattern.trim().to_string());
        }
        let res = self.run_subprocess(rg, &rg_args, &real, 30_000, cancel).await;
        if res.aborted {
            return ToolCallResult::err_text("[Glob aborted]");
        }
        if res.exit_code == Some(1) {
            return ToolCallResult::ok_text("(no files matched)");
        }
        if res.exit_code != Some(0) {
            return ToolCallResult::err_text(format!(
                "rg --files failed (exit {:?}): {}",
                res.exit_code,
                if !res.stderr.is_empty() { res.stderr } else { res.stdout }
            ));
        }

        let files: Vec<String> = res
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.replace('\\', "/"))
            .collect();
        if files.is_empty() {
            return ToolCallResult::ok_text("(no files matched)");
        }
        let mut out = files[..files.len().min(limit)].join("\n");
        if files.len() > limit {
            out.push_str(&format!("\n\n[Showing first {limit} of {} files]", files.len()));
        }
        ToolCallResult::ok_text(out)
    }

    async fn tool_grep(
        &self,
        args: &serde_json::Map<String, Value>,
        cancel: CancellationToken,
    ) -> ToolCallResult {
        let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
        if pattern.is_empty() {
            return ToolCallResult::err_text("pattern is required");
        }
        let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let glob = args.get("glob").and_then(|v| v.as_str());
        let case_insensitive = args
            .get("case_insensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n.clamp(1, 2000) as usize)
            .unwrap_or(200);

        let (_, real) = resolve_workspace_path(&self.workspace_root, raw_path, &self.gate.home_dir);
        let decision = self.gate.check_path("read", &real);
        self.audit("Grep", decision.allowed, format!("{} /{pattern}/", real.display()));
        if !decision.allowed {
            return ToolCallResult::err_text(decision.reason.unwrap_or_else(|| "access denied".into()));
        }

        let Some(rg) = &self.rg_path else {
            return ToolCallResult::err_text("ripgrep (rg) is not installed on the local machine");
        };

        let meta = match fs::metadata(&real) {
            Ok(m) => m,
            Err(e) => return ToolCallResult::err_text(format!("Failed to stat {}: {e}", real.display())),
        };

        let mut rg_args = vec![
            "--line-number".to_string(),
            "--no-heading".to_string(),
            "--color=never".to_string(),
        ];
        if case_insensitive {
            rg_args.push("-i".to_string());
        }
        if let Some(g) = glob.filter(|s| !s.trim().is_empty()) {
            rg_args.push("-g".to_string());
            rg_args.push(g.trim().to_string());
        }
        rg_args.push("--".to_string());
        rg_args.push(pattern.to_string());

        let cwd = if meta.is_dir() {
            rg_args.push(".".to_string());
            real.clone()
        } else {
            let fname = real
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| ".".to_string());
            rg_args.push(fname);
            real.parent().unwrap_or(&self.workspace_root).to_path_buf()
        };

        let res = self.run_subprocess(rg, &rg_args, &cwd, 30_000, cancel).await;
        if res.aborted {
            return ToolCallResult::err_text("[Grep aborted]");
        }
        if res.exit_code == Some(1) {
            return ToolCallResult::ok_text("(no matches)");
        }
        if res.exit_code != Some(0) {
            return ToolCallResult::err_text(format!(
                "rg failed (exit {:?}): {}",
                res.exit_code,
                if !res.stderr.is_empty() { res.stderr } else { res.stdout }
            ));
        }
        let lines: Vec<&str> = res.stdout.lines().filter(|l| !l.is_empty()).collect();
        let joined = lines[..lines.len().min(limit)].join("\n");
        let (mut out, _) = truncate_output(&joined, DEFAULT_MAX_SHELL_BYTES);
        if lines.len() > limit {
            out.push_str(&format!("\n\n[Showing first {limit} of {} matches]", lines.len()));
        }
        ToolCallResult::ok_text(out)
    }

    async fn tool_bash(
        &self,
        args: &serde_json::Map<String, Value>,
        cancel: CancellationToken,
    ) -> ToolCallResult {
        let command = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
        if command.trim().is_empty() {
            return ToolCallResult::err_text("command is required");
        }
        let cwd_arg = args.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
        let (_, real_cwd) = resolve_workspace_path(&self.workspace_root, cwd_arg, &self.gate.home_dir);

        let decision = self.gate.check_exec(command, &real_cwd);
        self.audit("Bash", decision.allowed, command);
        if !decision.allowed {
            return ToolCallResult::err_text(decision.reason.unwrap_or_else(|| "command denied".into()));
        }

        let raw_timeout = args
            .get("timeout_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_BASH_TIMEOUT_MS);
        let timeout_ms = raw_timeout.clamp(1_000, MAX_BASH_TIMEOUT_MS);

        let shell_args = self.shell_info.build_args(command);
        let res = self
            .run_subprocess(&self.shell_info.cmd, &shell_args, &real_cwd, timeout_ms, cancel)
            .await;

        let mut parts = Vec::new();
        if !res.stdout.is_empty() {
            parts.push(res.stdout.clone());
        }
        if !res.stderr.is_empty() {
            if !res.stdout.is_empty() {
                parts.push(format!("[stderr]\n{}", res.stderr));
            } else {
                parts.push(res.stderr.clone());
            }
        }
        let (combined, _) = truncate_output(&parts.join("\n"), DEFAULT_MAX_SHELL_BYTES);

        if res.aborted {
            return ToolCallResult::err_text(format!("{combined}\n\n[Command aborted]").trim());
        }
        if res.timed_out {
            return ToolCallResult::err_text(
                format!("{combined}\n\n[Command timed out after {timeout_ms}ms]").trim(),
            );
        }
        if res.exit_code != Some(0) {
            let code_str = res
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            return ToolCallResult::err_text(
                format!("{combined}\n\n[Exit code {code_str}]").trim(),
            );
        }
        if combined.is_empty() {
            ToolCallResult::ok_text("(no output)")
        } else {
            ToolCallResult::ok_text(combined)
        }
    }

    async fn run_subprocess(
        &self,
        cmd: &Path,
        args: &[String],
        cwd: &Path,
        timeout_ms: u64,
        cancel: CancellationToken,
    ) -> SubprocessResult {
        if cancel.is_cancelled() {
            return SubprocessResult {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: None,
                timed_out: false,
                aborted: true,
            };
        }

        let mut command = Command::new(cmd);
        command
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            command.process_group(0);
        }

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => {
                return SubprocessResult {
                    stdout: String::new(),
                    stderr: e.to_string(),
                    exit_code: Some(1),
                    timed_out: false,
                    aborted: false,
                };
            }
        };

        let pid = child.id();
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();

        let out_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut p) = stdout_pipe {
                let mut tmp = [0u8; 8192];
                while let Ok(n) = p.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    if buf.len() < MAX_SUBPROCESS_CAPTURE {
                        let take = n.min(MAX_SUBPROCESS_CAPTURE - buf.len());
                        buf.extend_from_slice(&tmp[..take]);
                    }
                }
            }
            buf
        });

        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut p) = stderr_pipe {
                let mut tmp = [0u8; 8192];
                while let Ok(n) = p.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    if buf.len() < MAX_SUBPROCESS_CAPTURE {
                        let take = n.min(MAX_SUBPROCESS_CAPTURE - buf.len());
                        buf.extend_from_slice(&tmp[..take]);
                    }
                }
            }
            buf
        });

        let mut timed_out = false;
        let mut aborted = false;
        let exit_code = tokio::select! {
            status = child.wait() => status.ok().and_then(|s| s.code()),
            _ = cancel.cancelled() => {
                aborted = true;
                if let Some(p) = pid {
                    kill_process_tree(p);
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                None
            }
            _ = tokio::time::sleep(Duration::from_millis(timeout_ms)) => {
                timed_out = true;
                if let Some(p) = pid {
                    kill_process_tree(p);
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                None
            }
        };

        let out_bytes = tokio::time::timeout(Duration::from_millis(500), out_task)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let err_bytes = tokio::time::timeout(Duration::from_millis(500), err_task)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();

        SubprocessResult {
            stdout: String::from_utf8_lossy(&out_bytes).to_string(),
            stderr: String::from_utf8_lossy(&err_bytes).to_string(),
            exit_code,
            timed_out,
            aborted,
        }
    }
}

struct SubprocessResult {
    stdout: String,
    stderr: String,
    exit_code: Option<i32>,
    timed_out: bool,
    aborted: bool,
}
