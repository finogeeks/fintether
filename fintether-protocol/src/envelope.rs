use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_VERSION: u32 = 1;
pub const TIMESTAMP_SLOP_MS: i64 = 60_000;

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Envelope {
    pub v: u32,
    pub device_id: String,
    pub seq: u64,
    pub ts_unix_ms: i64,
    pub call_id: String,
    #[serde(default)]
    pub sig: Option<String>,
    pub payload: EnvelopePayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvelopePayload {
    Hello(crate::hello::DeviceHello),
    AuthChallenge(crate::auth::DeviceAuthChallenge),
    AuthProof(crate::auth::DeviceAuthProof),
    Welcome(crate::hello::DeviceWelcome),
    Heartbeat {
        seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        display_name: Option<String>,
    },
    Mcp(McpFrame),
    TaskProgress(crate::task::TaskProgress),
    TaskResult(crate::task::TaskResult),
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpFrame {
    // JSON-RPC 2.0 subset
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<McpError>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct McpError {
    pub code: i32,
    pub message: String,
    #[serde(default)]
    pub data: Option<Value>,
}

pub trait SignablePayload {
    fn signable_bytes(&self) -> Result<Vec<u8>, serde_json::Error>;
}

impl SignablePayload for Envelope {
    fn signable_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        #[derive(Serialize)]
        struct Unsigned<'a> {
            v: u32,
            device_id: &'a str,
            seq: u64,
            ts_unix_ms: i64,
            call_id: &'a str,
            payload: &'a EnvelopePayload,
        }
        let u = Unsigned {
            v: self.v,
            device_id: &self.device_id,
            seq: self.seq,
            ts_unix_ms: self.ts_unix_ms,
            call_id: &self.call_id,
            payload: &self.payload,
        };
        serde_json::to_vec(&u)
    }
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub fn validate_timestamp(ts_ms: i64, now_ms: i64) -> bool {
    (ts_ms - now_ms).abs() <= TIMESTAMP_SLOP_MS
}
