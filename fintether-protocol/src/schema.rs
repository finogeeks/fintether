use schemars::schema::RootSchema;

use crate::{
    enroll::{DeviceListEntry, DeviceRenameRequest, EnrollRequest, EnrollResponse},
    envelope::Envelope,
    hello::{DeviceHello, DeviceWelcome},
    task::{DelegateTaskParams, TaskResult},
    tool::ToolCallRequest,
};

pub fn root_schemas() -> Vec<(&'static str, RootSchema)> {
    vec![
        (
            "workspace_operation",
            schemars::schema_for!(crate::workspace::Operation),
        ),
        (
            "workspace_run",
            schemars::schema_for!(crate::workspace::Run),
        ),
        (
            "environment_call",
            schemars::schema_for!(crate::environment::Call),
        ),
        (
            "environment_reply",
            schemars::schema_for!(crate::environment::Reply),
        ),
        (
            "environment_lease",
            schemars::schema_for!(crate::environment::Lease),
        ),
        ("envelope", schemars::schema_for!(Envelope)),
        (
            "key_proof_payload",
            schemars::schema_for!(crate::pairing::KeyProofPayload),
        ),
        (
            "pair_enroll_request",
            schemars::schema_for!(crate::pairing::PairEnrollRequest),
        ),
        (
            "pair_confirm_request",
            schemars::schema_for!(crate::pairing::PairConfirmRequest),
        ),
        ("device_hello", schemars::schema_for!(DeviceHello)),
        ("device_welcome", schemars::schema_for!(DeviceWelcome)),
        ("tool_call_request", schemars::schema_for!(ToolCallRequest)),
        ("delegate_task", schemars::schema_for!(DelegateTaskParams)),
        ("task_result", schemars::schema_for!(TaskResult)),
        ("enroll_request", schemars::schema_for!(EnrollRequest)),
        ("enroll_response", schemars::schema_for!(EnrollResponse)),
        (
            "device_rename_request",
            schemars::schema_for!(DeviceRenameRequest),
        ),
        ("device_list_entry", schemars::schema_for!(DeviceListEntry)),
        (
            "needs_approval",
            schemars::schema_for!(crate::owner_read::NeedsApproval),
        ),
        (
            "approval_decision",
            schemars::schema_for!(crate::owner_read::ApprovalDecision),
        ),
        (
            "read_call",
            schemars::schema_for!(crate::owner_read::ReadCall),
        ),
        (
            "device_posture",
            schemars::schema_for!(crate::device_surface::DevicePosture),
        ),
        (
            "hardware_device_key",
            schemars::schema_for!(crate::device_surface::HardwareDeviceKey),
        ),
        (
            "sealed_tool_payload",
            schemars::schema_for!(crate::device_surface::SealedToolPayload),
        ),
    ]
}

pub fn export_schemas_json() -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (name, schema) in root_schemas() {
        map.insert(
            name.to_string(),
            serde_json::to_value(schema).expect("schema"),
        );
    }
    serde_json::Value::Object(map)
}

/// Fixed test vectors for cross-language conformance (checksums only, no secrets).
pub fn test_vectors() -> serde_json::Value {
    serde_json::json!({
        "protocol_version": crate::envelope::PROTOCOL_VERSION,
        "timestamp_slop_ms": crate::envelope::TIMESTAMP_SLOP_MS,
        "sample_call_id": "01JABCDEFGHJKMNPQRSTVWXYZ0",
        "error_codes": [
            "device_offline", "needs_approval", "approval_denied", "timed_out",
            "call_id_replay", "task_expired", "out_of_allowlist",
            "destructive_requires_confirm", "key_copied", "invalid_signature"
        ],
        "tool_intents": ["read", "write", "destructive", "human"],
        "delegate_task_tool": "delegate_task",
        "heartbeat_interval_secs": 30,
        "presence_ttl_secs": 90,
        "device_token_ttl_secs": 600,
    })
}

#[cfg(test)]
mod tests {
    /// AC-13: the exported message list is exactly this set (new approval messages included).
    #[test]
    fn exported_schema_message_list_is_exact() {
        let exported = super::export_schemas_json();
        let mut names: Vec<&str> = exported
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        let mut expected = vec![
            "workspace_operation",
            "workspace_run",
            "environment_call",
            "environment_reply",
            "environment_lease",
            "approval_decision",
            "delegate_task",
            "device_hello",
            "device_list_entry",
            "device_posture",
            "device_rename_request",
            "device_welcome",
            "hardware_device_key",
            "enroll_request",
            "enroll_response",
            "envelope",
            "key_proof_payload",
            "needs_approval",
            "pair_confirm_request",
            "pair_enroll_request",
            "read_call",
            "sealed_tool_payload",
            "task_result",
            "tool_call_request",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected);
    }
}
