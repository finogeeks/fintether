//! Short MCP-safe labels for configured workspace roots (no username leak).
use std::path::{Path, PathBuf};

const MAX_LABEL_LEN: usize = 64;

pub fn workspace_root_label(path: &Path) -> String {
    let display = path.to_string_lossy();
    if is_home_directory_path(&display) {
        return sanitize_root_label("home");
    }
    let canonical = fs_canonical(path);
    if let Some(home) = user_home_dir() {
        if let Ok(home_canon) = std::fs::canonicalize(&home) {
            if canonical == home_canon {
                return sanitize_root_label("home");
            }
        }
    }
    sanitize_root_label(final_path_component(&display))
}

fn fs_canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).or_else(|| {
        #[cfg(windows)]
        {
            std::env::var_os("USERPROFILE").map(PathBuf::from)
        }
        #[cfg(not(windows))]
        {
            None
        }
    })
}

/// Gateway-side equivalent when device labels are absent.
pub fn is_home_directory_path(path: &str) -> bool {
    let trimmed = path.trim_end_matches(['/', '\\']);
    let s = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .replace('\\', "/");
    if regex_home_unix(&s) {
        return true;
    }
    // `C:/Users/alice` form after normalizing backslashes
    if s.len() >= 3 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'/' {
        let tail = &s[3..];
        return regex_home_windows_drive(tail);
    }
    regex_home_windows_drive(&s)
}

fn regex_home_unix(s: &str) -> bool {
    let bytes = s.as_bytes();
    let prefix = if bytes.starts_with(b"/home/") {
        "/home/"
    } else if bytes.starts_with(b"/Users/") {
        "/Users/"
    } else {
        return false;
    };
    let rest = &s[prefix.len()..];
    let user = rest.trim_end_matches('/');
    !user.is_empty() && !user.contains('/')
}

fn regex_home_windows_drive(s: &str) -> bool {
    let s = s.trim_start_matches('/');
    if let Some(rest) = s
        .strip_prefix("Users/")
        .or_else(|| s.strip_prefix("users/"))
    {
        let user = rest.trim_end_matches('/');
        return !user.is_empty() && !user.contains('/');
    }
    false
}

fn final_path_component(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['/', '\\']);
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("root")
}

pub fn sanitize_root_label(label: &str) -> String {
    let clean: String = label
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_LEN)
        .collect();
    if clean.is_empty() {
        "root".into()
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_paths_use_generic_home_label() {
        for path in [
            "/home/alice",
            "/home/alice/",
            "/Users/alice",
            "/Users/alice/",
            r"C:\Users\alice",
            r"C:\Users\alice\",
            r"\\?\C:\Users\alice",
            r"\\?\C:\Users\alice\",
        ] {
            assert_eq!(workspace_root_label(Path::new(path)), "home", "path {path}");
        }
    }

    #[test]
    fn nested_home_project_uses_final_component() {
        assert_eq!(
            workspace_root_label(Path::new("/home/alice/project/read")),
            "read"
        );
    }
}
