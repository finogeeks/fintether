//! MCP-facing workspace root identity: stable ids and short labels only.
//!
//! Absolute host paths stay in `DeviceWorkspaceRoots` for owner UI and device
//! sessions; MCP clients receive `McpWorkspaceRoots` instead.
use fintether_protocol::DeviceWorkspaceRoots;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct McpWorkspaceRoots {
    pub read_root_id: String,
    pub read_root_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_root_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_root_label: Option<String>,
}

/// Final path component for display; must not reveal parent directories or usernames.
pub(crate) fn root_label_from_host_path(path: &str) -> String {
    let trimmed = path.trim_end_matches(['/', '\\']);
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("root")
        .to_string()
}

pub(crate) fn mcp_workspace_roots_for_grant(
    roots: DeviceWorkspaceRoots,
    grant_includes_fs_write: bool,
) -> McpWorkspaceRoots {
    McpWorkspaceRoots {
        read_root_id: roots.read_root_id,
        read_root_label: root_label_from_host_path(&roots.read_root),
        write_root_id: if grant_includes_fs_write {
            roots.write_root_id
        } else {
            None
        },
        write_root_label: if grant_includes_fs_write {
            roots.write_root.as_deref().map(root_label_from_host_path)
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
            write_root: Some("/secret/abs/write".into()),
            write_root_id: Some("id-write".into()),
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
}
