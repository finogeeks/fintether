use serde::{Deserialize, Serialize};

use crate::tool::ToolDescriptor;

/// Owner-configured directory roots for the current `fintetherd connect` session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceWorkspaceRoots {
    pub read_root: String,
    /// Stable directory identity for the read root (for example `unix-devino:…`).
    pub read_root_id: String,
    /// MCP-safe display label from the device (for example `home` or a directory name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_root_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_root_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_root_label: Option<String>,
}

/// WebSocket close code when the gateway rejects a device due to copied/replayed key material.
pub const WS_CLOSE_KEY_COPIED: u16 = 4403;

/// Public application-key metadata. Current-only receivers reject unsupported transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GatewayKey {
    pub signing_key_id: String,
    pub public_key: String,
    pub tenant_id: String,
    pub algorithm: String,
    pub not_before: i64,
    pub not_after: Option<i64>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeviceHello {
    pub v: u32,
    pub device_id: String,
    pub public_key: String,
    pub connection_count: u64,
    pub token: String,
    pub tools: Vec<ToolDescriptor>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paused_request_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_roots: Option<DeviceWorkspaceRoots>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeviceWelcome {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_keys: Vec<GatewayKey>,
    pub v: u32,
    pub device_id: String,
    pub gateway_public_key: String,
    pub heartbeat_interval_secs: u32,
    pub server_time_unix_ms: i64,
    pub session_nonce: String,
    #[serde(default)]
    pub enrolled_user_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GatewayHello {
    pub v: u32,
    pub gateway_public_key: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GatewayWelcome {
    pub v: u32,
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
}
