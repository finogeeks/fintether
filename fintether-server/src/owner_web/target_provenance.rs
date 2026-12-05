//! Live device directory identity and file-result provenance for MCP clients.
use super::OwnerApp;
use crate::pairing_store::PairedDevice;
use fintether_protocol::{DeviceWorkspaceRoots, Principal};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub(crate) type LiveDeviceContexts = Arc<Mutex<HashMap<String, DeviceWorkspaceRoots>>>;

pub(crate) fn grant_includes_fs_write(scopes: &[String]) -> bool {
    scopes.iter().any(|s| s == "fs_write")
}

fn live_grant_scopes(app: &OwnerApp, owner: &Principal, grant_id: &str) -> Vec<String> {
    app.pairing_store
        .lock()
        .live_grant_scopes(owner, grant_id)
        .unwrap_or_default()
}

fn workspace_roots_for_grant(
    roots: DeviceWorkspaceRoots,
    scopes: &[String],
) -> DeviceWorkspaceRoots {
    if grant_includes_fs_write(scopes) {
        roots
    } else {
        DeviceWorkspaceRoots {
            read_root: roots.read_root,
            read_root_id: roots.read_root_id,
            write_root: None,
            write_root_id: None,
        }
    }
}

fn live_workspace_roots(
    app: &OwnerApp,
    device_id: &str,
    owner: &Principal,
    grant_id: &str,
) -> Option<DeviceWorkspaceRoots> {
    let scopes = live_grant_scopes(app, owner, grant_id);
    app.live_device_context
        .lock()
        .get(device_id)
        .cloned()
        .map(|r| workspace_roots_for_grant(r, &scopes))
}

pub(crate) fn enrich_list_device(
    app: &OwnerApp,
    device: &PairedDevice,
    owner: &Principal,
    grant_id: &str,
) -> Value {
    let online = app.live_devices.lock().contains(&device.device_id);
    let workspace_roots = live_workspace_roots(app, &device.device_id, owner, grant_id);
    json!({
        "device_id": device.device_id,
        "display_name": device.display_name,
        "platform": device.platform,
        "online": online,
        "callable": app.read_channels.lock().contains_key(&device.device_id)
            || app.environment_channels.lock().contains_key(&device.device_id),
        "environment_preparation_available": app
            .environment_channels
            .lock()
            .contains_key(&device.device_id),
        "enrolled_at_ms": device.enrolled_at,
        "workspace_roots": workspace_roots,
        "target_prelude": {
            "enforcement": "advisory",
            "device_id": device.device_id,
            "display_name": device.display_name,
            "workspace_roots": workspace_roots,
        },
    })
}

/// Poll and get results that carry artifact or log digests get the same
/// device target and content-version note as synchronous file tools.
/// Advisory only: nothing here blocks a later read.
pub(crate) fn enrich_async_delivery(
    app: &OwnerApp,
    device: &PairedDevice,
    owner: &Principal,
    grant_id: &str,
    mut body: Value,
) -> Value {
    let delivers = body.as_object().is_some_and(|obj| {
        ["stdout", "stderr", "artifacts", "logs"]
            .iter()
            .any(|key| obj.get(*key).is_some_and(|v| !v.is_null()))
    });
    if !delivers {
        return body;
    }
    let workspace_id = body.get("workspace_id").cloned();
    let roots = live_workspace_roots(app, &device.device_id, owner, grant_id);
    let Some(obj) = body.as_object_mut() else {
        return body;
    };
    obj.insert(
        "target".into(),
        json!({
            "device_id": device.device_id,
            "display_name": device.display_name,
            "workspace_id": workspace_id,
            "workspace_roots": roots,
        }),
    );
    obj.insert(
        "data_provenance".into(),
        json!({
            "read_from_device_at_request_time": false,
            "content_version_field": "sha256",
            "mtime_unix_ms_is_metadata_only": true,
            "reaches_cloud_model": "Poll and get results are returned to the MCP client and may be included in the agent conversation sent to its model provider.",
        }),
    );
    body
}

pub(crate) fn enrich_tool_result(
    app: &OwnerApp,
    device: &PairedDevice,
    owner: &Principal,
    grant_id: &str,
    tool: &str,
    mut body: Value,
) -> Value {
    let Some(obj) = body.as_object_mut() else {
        return body;
    };
    if matches!(tool, "fs_read" | "fs_write" | "fs_list") {
        if let Some(target) = target_block(app, device, tool, owner, grant_id) {
            obj.insert("target".into(), target);
        }
        obj.insert(
            "data_provenance".into(),
            json!({
                "read_from_device_at_request_time": tool == "fs_read",
                "content_version_field": if tool == "fs_read" { Some("content_sha256") } else { None::<&str> },
                "mtime_unix_ms_is_metadata_only": true,
                "reaches_cloud_model": "Successful tool results are returned to the MCP client and may be included in the agent conversation sent to its model provider.",
            }),
        );
    }
    body
}

fn target_block(
    app: &OwnerApp,
    device: &PairedDevice,
    tool: &str,
    owner: &Principal,
    grant_id: &str,
) -> Option<Value> {
    let roots = live_workspace_roots(app, &device.device_id, owner, grant_id)?;
    Some(json!({
        "device_id": device.device_id,
        "display_name": device.display_name,
        "workspace_roots": roots,
        "tool_root": match tool {
            "fs_read" | "fs_list" => "read_root",
            "fs_write" | "fs_delete" => "write_root",
            _ => "read_root",
        },
    }))
}
