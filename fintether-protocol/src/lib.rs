//! FinTether protocol: transport-agnostic signed envelopes and MCP-shaped payloads.

pub mod auth;
pub mod device_name;
pub mod enroll;
pub mod envelope;
pub mod error;
pub mod hello;
pub mod keys;
pub mod pairing;
pub mod principal;
pub mod schema;
pub mod session_policy;
pub mod task;
pub mod tool;

pub use auth::{
    hello_proof_signable_bytes, DeviceAuthChallenge, DeviceAuthProof, AUTH_CHALLENGE_TTL_MS,
};
pub use enroll::{DeviceListEntry, DeviceRenameRequest, EnrollRequest, EnrollResponse};
pub use envelope::{Envelope, SignablePayload, PROTOCOL_VERSION};
pub use error::{ErrorCode, ProtocolError};
pub use hello::{
    DeviceHello, DeviceWelcome, DeviceWorkspaceRoots, GatewayHello, GatewayWelcome,
    WS_CLOSE_KEY_COPIED,
};
pub use keys::{device_id_from_public, fingerprint_public_key, verify_signature};
pub use session_policy::{
    WS_CLOSE_DAEMON_VERSION_UNSUPPORTED, WS_CLOSE_DEVICE_REVOKED, WS_CLOSE_DEVICE_UNPAIRED,
    WS_CLOSE_DUPLICATE_SESSION, WS_CLOSE_LIVE_SESSION_ENDED, WS_FRAME_CHANNEL_CAP,
};
pub use task::{DelegateTaskParams, TaskProgress, TaskResult, TaskScope, TaskStatus};
pub use tool::{ToolCallRequest, ToolCallResponse, ToolDescriptor, ToolIntent};

pub use device_surface::{
    DevicePosture, HardwareDeviceKey, SealedToolPayload, HARDWARE_KEY_UNAVAILABLE,
    PAYLOAD_ENCRYPTION_ALGORITHM, TOOL_ARGUMENTS_ARE_PLAINTEXT,
};
pub use principal::Principal;

pub mod daemon_version;

pub mod device_surface;

pub mod owner_frame;

pub mod owner_read;

pub mod environment;
pub mod workspace;
