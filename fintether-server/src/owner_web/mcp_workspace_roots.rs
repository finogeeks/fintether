//! MCP-facing workspace root identity: stable ids and short labels only.
//!
//! Absolute host paths stay in `DeviceWorkspaceRoots` for owner UI and device
//! sessions; MCP clients receive `McpWorkspaceRoots` instead.
use fintether_protocol::DeviceWorkspaceRoots;
use serde::Serialize;
use serde_json::Value;

const MAX_LABEL_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct McpWorkspaceRoots {
    pub read_root_id: String,
    pub read_root_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_root_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_root_label: Option<String>,
}

fn sanitize_root_label(label: &str) -> String {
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

/// True when `path` names a user home directory (not a subdirectory under it).
pub(crate) fn is_home_directory_path(path: &str) -> bool {
    let trimmed = path.trim_end_matches(['/', '\\']);
    let s = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .replace('\\', "/");
    if home_unix_exact(&s) {
        return true;
    }
    if s.len() >= 3 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'/' {
        return home_windows_tail(&s[3..]);
    }
    home_windows_tail(&s)
}

fn home_unix_exact(s: &str) -> bool {
    let rest = if let Some(tail) = s.strip_prefix("/home/") {
        tail
    } else if let Some(tail) = s.strip_prefix("/Users/") {
        tail
    } else {
        return false;
    };
    let user = rest.trim_end_matches('/');
    !user.is_empty() && !user.contains('/')
}

fn home_windows_tail(s: &str) -> bool {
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

/// Final path component for display; must not reveal parent directories or usernames.
pub(crate) fn root_label_from_host_path(path: &str) -> String {
    if is_home_directory_path(path) {
        return sanitize_root_label("home");
    }
    let trimmed = path.trim_end_matches(['/', '\\']);
    let component = trimmed
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("root");
    sanitize_root_label(component)
}

fn label_from_device_or_path(device_label: Option<String>, host_path: &str) -> String {
    device_label
        .map(|l| sanitize_root_label(&l))
        .unwrap_or_else(|| root_label_from_host_path(host_path))
}

pub(crate) fn mcp_workspace_roots_for_grant(
    roots: DeviceWorkspaceRoots,
    grant_includes_fs_write: bool,
) -> McpWorkspaceRoots {
    McpWorkspaceRoots {
        read_root_id: roots.read_root_id,
        read_root_label: label_from_device_or_path(roots.read_root_label, &roots.read_root),
        write_root_id: if grant_includes_fs_write {
            roots.write_root_id
        } else {
            None
        },
        write_root_label: if grant_includes_fs_write {
            roots
                .write_root
                .as_deref()
                .map(|p| label_from_device_or_path(roots.write_root_label.clone(), p))
        } else {
            None
        },
    }
}

pub(crate) fn mcp_workspace_roots_json(roots: McpWorkspaceRoots) -> Value {
    serde_json::to_value(roots).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_directory_paths_use_home_label() {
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
            assert_eq!(root_label_from_host_path(path), "home", "path {path}");
        }
    }

    #[test]
    fn label_is_final_component_only() {
        assert_eq!(
            root_label_from_host_path("/home/leak-user-59/project/read"),
            "read"
        );
        assert_eq!(
            root_label_from_host_path(r"C:\Users\leak-user-59\write"),
            "write"
        );
        assert_eq!(root_label_from_host_path("/fixture/read/"), "read");
    }

    #[test]
    fn read_only_grant_omits_write_fields() {
        let internal = DeviceWorkspaceRoots {
            read_root: "/secret/abs/read".into(),
            read_root_id: "id-read".into(),
            read_root_label: None,
            write_root: Some("/secret/abs/write".into()),
            write_root_id: Some("id-write".into()),
            write_root_label: None,
        };
        let mcp = mcp_workspace_roots_for_grant(internal, false);
        assert_eq!(mcp.read_root_label, "read");
        assert!(mcp.write_root_id.is_none());
        assert!(mcp.write_root_label.is_none());
        let v = mcp_workspace_roots_json(mcp);
        assert!(v.get("write_root").is_none());
        assert!(v.get("write_root_id").is_none());
        assert!(v.get("read_root").is_none());
    }

    #[test]
    fn prefers_device_supplied_label() {
        let internal = DeviceWorkspaceRoots {
            read_root: "/home/alice".into(),
            read_root_id: "id".into(),
            read_root_label: Some("home".into()),
            write_root: None,
            write_root_id: None,
            write_root_label: None,
        };
        assert_eq!(
            mcp_workspace_roots_for_grant(internal, false).read_root_label,
            "home"
        );
    }
}
