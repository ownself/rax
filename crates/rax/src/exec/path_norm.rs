use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_MAX_READ_LINES: usize = 500;
pub const DEFAULT_MAX_READ_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_SHELL_BYTES: usize = 64 * 1024;

pub fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

pub fn normalize_separators(input: &str) -> String {
    if cfg!(windows) {
        input.to_string()
    } else {
        input.replace('\\', "/")
    }
}

pub fn expand_tilde(input: &str, home_dir: &Path) -> PathBuf {
    if input == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = input.strip_prefix("~/").or_else(|| input.strip_prefix("~\\")) {
        return home_dir.join(rest);
    }
    PathBuf::from(input)
}

fn lexically_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            _ => out.push(comp.as_os_str()),
        }
    }
    out
}

pub fn resolve_abs(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    lexically_clean(&abs)
}

/// Resolves symlinks for an existing path, or for the deepest existing ancestor
/// combined with the remaining non-existent path segments.
pub fn real_path_or_ancestor(target: &Path) -> PathBuf {
    let resolved = resolve_abs(target);
    let mut missing: Vec<OsString> = Vec::new();
    let mut cursor = resolved.as_path();

    loop {
        match fs::canonicalize(cursor) {
            Ok(real) => {
                let mut out = strip_verbatim_prefix(real);
                for seg in missing.into_iter().rev() {
                    out.push(seg);
                }
                return out;
            }
            Err(_) => {
                let Some(parent) = cursor.parent() else {
                    return resolved;
                };
                if parent == cursor {
                    return resolved;
                }
                if let Some(name) = cursor.file_name() {
                    missing.push(name.to_os_string());
                }
                cursor = parent;
            }
        }
    }
}

pub fn is_path_inside(root_real: &Path, target_real: &Path) -> bool {
    let root_str = root_real.to_string_lossy().replace('\\', "/");
    let target_str = target_real.to_string_lossy().replace('\\', "/");

    let (r, t) = if cfg!(windows) {
        (root_str.to_lowercase(), target_str.to_lowercase())
    } else {
        (root_str, target_str)
    };

    let r_trimmed = r.trim_end_matches('/');
    let t_trimmed = t.trim_end_matches('/');

    if t_trimmed == r_trimmed {
        return true;
    }
    if r_trimmed.is_empty() {
        return t_trimmed.starts_with('/');
    }
    t_trimmed
        .strip_prefix(r_trimmed)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

pub fn resolve_workspace_path(workspace_root: &Path, input_path: &str, home_dir: &Path) -> (PathBuf, PathBuf) {
    let trimmed = input_path.trim();
    if trimmed.is_empty() {
        let real_root = real_path_or_ancestor(workspace_root);
        return (real_root.clone(), real_root);
    }
    let normalized = normalize_separators(trimmed);
    let expanded = expand_tilde(&normalized, home_dir);
    let candidate = if expanded.is_absolute() {
        lexically_clean(&expanded)
    } else {
        lexically_clean(&workspace_root.join(expanded))
    };
    let real = real_path_or_ancestor(&candidate);
    (candidate, real)
}

pub fn to_display_path(workspace_root: &Path, abs_path: &Path) -> String {
    if let Ok(rel) = abs_path.strip_prefix(workspace_root) {
        let s = rel.to_string_lossy().replace('\\', "/");
        if !s.is_empty() {
            return s;
        }
    }
    abs_path.to_string_lossy().replace('\\', "/")
}

pub fn truncate_output(text: &str, max_bytes: usize) -> (String, bool) {
    let bytes = text.as_bytes();
    if bytes.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut head_end = (max_bytes * 7) / 10;
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let tail_budget = max_bytes.saturating_sub(head_end);
    let mut tail_start = bytes.len().saturating_sub(tail_budget);
    while tail_start < bytes.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let omitted = bytes.len().saturating_sub(max_bytes);
    let combined = format!(
        "{}\n\n... [output truncated: {omitted} bytes omitted] ...\n\n{}",
        &text[..head_end],
        &text[tail_start..]
    );
    (combined, true)
}
