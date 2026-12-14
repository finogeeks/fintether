//! Device posture, the hardware-backed device key, and the reserved tool seal.
//!
//! The single-owner pilot keeps the device key in a file. Hardware backing is
//! reported and is not available. Tool arguments and results stay plaintext
//! on the gateway until a later release accepts [`SealedToolPayload`] on the
//! live tool path. Nothing in this module decrypts a payload.

use serde::{Deserialize, Serialize};

/// Shown wherever a person could think the gateway cannot read a tool call.
pub const TOOL_ARGUMENTS_ARE_PLAINTEXT: &str = "Tool arguments and results pass through the gateway in plaintext. The gateway can read them until encrypted payloads ship.";

/// HPKE suite reserved for [`SealedToolPayload`]. Not used on the live path.
pub const PAYLOAD_ENCRYPTION_ALGORITHM: &str = "hpke-x25519-hkdf-sha256-chacha20poly1305";

/// `reason` on [`HardwareDeviceKey`] while no hardware module is enrolled.
pub const HARDWARE_KEY_UNAVAILABLE: &str = "hardware_backend_not_enrolled";

/// What this device can prove about its key and about payload confidentiality.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevicePosture {
    pub device_id: Option<String>,
    /// `file` when `device.key` is the live key. `absent` when that file is missing.
    pub key_backing: String,
    pub public_key: Option<String>,
    pub hardware_key_available: bool,
    pub owner_grant_signer: Option<String>,
    /// False until [`SealedToolPayload`] is accepted on a live tool call.
    pub payload_encryption: bool,
    pub plaintext_tool_payloads: bool,
    pub plaintext_disclosure: String,
    pub measured_at: i64,
}

impl DevicePosture {
    /// Gateway view: it does not hold the device key, and payloads are plaintext.
    pub fn gateway(measured_at: i64) -> Self {
        Self {
            device_id: None,
            key_backing: "file".into(),
            public_key: None,
            hardware_key_available: false,
            owner_grant_signer: None,
            payload_encryption: false,
            plaintext_tool_payloads: true,
            plaintext_disclosure: TOOL_ARGUMENTS_ARE_PLAINTEXT.into(),
            measured_at,
        }
    }
}

/// Hardware-backed device key. `available` is false until a module is enrolled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HardwareDeviceKey {
    pub available: bool,
    pub algorithm: String,
    pub backing: String,
    pub public_key: Option<String>,
    pub reason: Option<String>,
    /// `file` while the live device key remains `device.key`.
    pub live_device_key: String,
}

impl HardwareDeviceKey {
    pub fn unavailable() -> Self {
        Self {
            available: false,
            algorithm: "ed25519".into(),
            backing: "hardware".into(),
            public_key: None,
            reason: Some(HARDWARE_KEY_UNAVAILABLE.into()),
            live_device_key: "file".into(),
        }
    }
}

/// Reserved seal for one tool-argument or tool-result blob.
///
/// Live `ReadCall` and MCP `call_device_tool` do not carry this object.
/// Arguments and results on those paths are plaintext the gateway can read.
/// A later release encrypts to the device key and the owner key with
/// [`PAYLOAD_ENCRYPTION_ALGORITHM`], binds the ciphertext to the call with
/// `aad_digest`, and only then may set [`DevicePosture::payload_encryption`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedToolPayload {
    pub version: u32,
    pub algorithm: String,
    /// `device` or `owner`.
    pub recipient: String,
    /// Base64 HPKE encapsulated key.
    pub encapsulated_key: String,
    /// Base64 ciphertext and tag.
    pub ciphertext: String,
    /// `sha256:` of the call binding (`request_id`, `device_id`, `args_digest`).
    pub aad_digest: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_key_and_gateway_posture_state_the_pilot_limits() {
        let key = HardwareDeviceKey::unavailable();
        assert!(!key.available);
        assert_eq!(key.reason.as_deref(), Some(HARDWARE_KEY_UNAVAILABLE));
        assert_eq!(key.live_device_key, "file");
        assert!(key.public_key.is_none());
        let posture = DevicePosture::gateway(1);
        assert!(!posture.payload_encryption);
        assert!(posture.plaintext_tool_payloads);
        assert_eq!(posture.plaintext_disclosure, TOOL_ARGUMENTS_ARE_PLAINTEXT);
        assert!(!TOOL_ARGUMENTS_ARE_PLAINTEXT.is_empty());
        let unknown = serde_json::json!({"available": false, "extra": true});
        assert!(serde_json::from_value::<HardwareDeviceKey>(unknown).is_err());
    }

    #[test]
    fn sealed_payload_is_not_a_live_tool_argument() {
        let args = crate::owner_read::ReadArguments::default();
        let value = serde_json::to_value(args).unwrap();
        assert!(value.get("ciphertext").is_none());
        assert!(value.get("encapsulated_key").is_none());
        let sealed = SealedToolPayload {
            version: 1,
            algorithm: PAYLOAD_ENCRYPTION_ALGORITHM.into(),
            recipient: "device".into(),
            encapsulated_key: "aGVsbG8".into(),
            ciphertext: "aGVsbG8".into(),
            aad_digest: "sha256:ab".into(),
        };
        let parsed: SealedToolPayload =
            serde_json::from_str(&serde_json::to_string(&sealed).unwrap()).unwrap();
        assert_eq!(parsed, sealed);
    }
}
