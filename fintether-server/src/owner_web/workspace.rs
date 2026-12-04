//! Additive workspace MCP descriptions; device resolves all native paths.
use fintether_protocol::workspace::{self as api, Operation};
use serde_json::{json, Value};

pub(super) fn tools() -> Vec<Value> {
    let id = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
    let integer = json!({"type":"integer","minimum":0,"maximum":api::MAX_CONTENT_BYTES});
    let file = api::file_schema();
    let run = api::run_schema();
    [
        ("inspect_device_workspace","Inspect the current revision, registered native profiles, explicit execution authorizations and limits.",vec![("workspace_id",id.clone())]),
        ("put_workspace_content","Upload at most 1024 raw bytes per base64 chunk, with total size, SHA-256 and an exact resumable offset. Requires workspace:write.",vec![("workspace_id",id.clone()),("sha256",id.clone()),("size",integer.clone()),("offset",integer.clone()),("data_base64",json!({"type":"string","maxLength":1368}))]),
        ("publish_workspace_revision","Atomically publish a complete immutable source manifest against base_revision (null for first publication). Requires workspace:write; edits never change an admitted execution.",vec![("workspace_id",id.clone()),("base_revision",json!({"anyOf":[id.clone(),{"type":"null"}]})),("files",json!({"type":"array","minItems":1,"maxItems":64,"items":file}))]),
        ("read_workspace_content","Retrieve source, complete bounded execution logs or binary artifacts by SHA-256 in 1024-byte base64 chunks. Verify the final digest; retrieving an artifact is required for delivery.",vec![("workspace_id",id.clone()),("sha256",id.clone()),("offset",integer.clone())]),
        ("run_workspace_action","Start an asynchronous action against an immutable revision and exact environment. Requires workspace:execute plus local owner workspace/environment/expiry authorization. Never installs packages or retries effects automatically. Repeating the exact request with the same idempotency_key returns the original execution (idempotent_replay: true); a rerun needs a new key.",vec![("request",run)]),
        ("get_workspace_execution","Poll this binding's execution: device, timestamps, state, reason, liveness and external_effects. Program failures preserve exit code and stdout/stderr content IDs; retrieve logs with read_workspace_content. If the device is unreachable the gateway returns state unknown, not a failure.",vec![("workspace_id",id.clone()),("execution_id",id.clone())]),
        ("cancel_workspace_execution","Cancel this binding's execution and owned process tree; effects are not rolled back.",vec![("workspace_id",id.clone()),("execution_id",id.clone())]),
        ("list_workspace_artifacts","Page the execution's collected artifacts (at most eight) with paths, media types, bytes and hashes. Only files under artifacts/ are collected.",vec![("workspace_id",id.clone()),("execution_id",id.clone()),("offset",integer)]),
    ].into_iter().map(|(name,description,properties)|{
        let mut props=serde_json::Map::new();props.insert("device_id".into(),json!({"type":"string"}));let mut required=vec!["device_id"];
        for (name,schema) in properties{props.insert(name.into(),schema);required.push(name);}
        json!({"name":name,"description":description,"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false}})
    }).collect()
}
pub(super) fn parse(
    name: &str,
    mut args: serde_json::Map<String, Value>,
) -> Result<Operation, &'static str> {
    if args.contains_key("action") {
        return Err("invalid_workspace_arguments");
    }
    args.insert(
        "action".into(),
        json!(match name {
            "inspect_device_workspace" => "inspect",
            "put_workspace_content" => "put_content",
            "publish_workspace_revision" => "publish",
            "read_workspace_content" => "read_content",
            "run_workspace_action" => "run",
            "get_workspace_execution" => "get_execution",
            "cancel_workspace_execution" => "cancel_execution",
            "list_workspace_artifacts" => "list_artifacts",
            _ => return Err("unsupported_tool"),
        }),
    );
    serde_json::from_value(Value::Object(args)).map_err(|_| "invalid_workspace_arguments")
}
