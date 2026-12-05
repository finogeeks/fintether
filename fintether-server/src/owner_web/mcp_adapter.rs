//! Bounded stateless JSON-RPC adapter. Never touches the legacy Authority.
//! Signed rooted file operations and own-pending cancellation; no delegated tasks.
use super::*;
use crate::pairing_store::McpAuthorization;
use serde::Deserialize;
use serde_json::{json, Value};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rpc {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    name: String,
    arguments: Value,
    /// MCP reserves `_meta` (e.g. `progressToken`) on every request's params.
    /// Accepted and ignored; it never reaches tool arguments.
    #[serde(default)]
    _meta: Option<serde_json::Map<String, Value>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetaOnly {
    #[serde(default)]
    _meta: Option<serde_json::Map<String, Value>>,
}
/// Wire revisions implemented by this Standard stateless HTTP adapter (newest first).
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

fn supported_protocol_version(v: &str) -> bool {
    SUPPORTED_PROTOCOL_VERSIONS.contains(&v)
}

fn latest_protocol_version() -> &'static str {
    SUPPORTED_PROTOCOL_VERSIONS[0]
}

/// Picks the wire revision echoed in `initialize`: exact match, else server latest.
fn negotiate_initialize_version(client_requested: Option<&str>) -> Option<&str> {
    match client_requested {
        Some(v) if supported_protocol_version(v) => Some(v),
        Some(_) => Some(latest_protocol_version()),
        None => None,
    }
}

fn bad_mcp_protocol_header_response() -> Response<String> {
    response(
        StatusCode::BAD_REQUEST,
        r#"{"error":"invalid_mcp_protocol_header"}"#,
        "application/json",
    )
}

fn rpc_error(id: Value, code: i64, message: &str) -> Response<String> {
    response(
        StatusCode::OK,
        &json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}).to_string(),
        "application/json",
    )
}

fn initialize_result(protocol_version: &str) -> Value {
    json!({"protocolVersion":protocol_version,"capabilities":{"tools":{}},"serverInfo":{"name":"fintether-standard","version":env!("CARGO_PKG_VERSION")},"instructions":"Rooted file operations on signed devices. Use list_devices before file work for device_id, display_name, online state, and workspace_roots metadata (read_root_id/read_root_label and optional write_root_id/write_root_label — labels are gateway-derived; those fields never carry absolute host paths; tool output and file bodies may still contain paths as data). File paths in tool args are relative to the granted read or write root. fs_read returns content_sha256 as the content-version guarantee; mtime_unix_ms is metadata only. fs_write may include expected_content_sha256 to refuse stale overwrites. Tool results are returned to the MCP client and may reach the agent model. Offline or wrong device_id calls fail; the gateway never switches devices. list_devices.target_prelude.enforcement is advisory: show device_id, display_name, and workspace_roots before the first fs_read or fs_write. File tools are not blocked for a missing acknowledgement. Denied call_device_tool results include error_code and denial {layer, reason}. Environment preparation requires environment:prepare scope and environment:read. workspace:read/write/execute support revisions and task execution with separate owner consent. Prompt policy returns a durable owner approval link. configured fs_write requires explicit scope and single-use owner approval; cancel_task cancels only its own live pending approval."})
}
pub(super) async fn respond(
    app: &OwnerApp,
    context: McpAuthorization,
    request: &Request<String>,
    access: &str,
    request_id: &str,
) -> Response<String> {
    let r: Rpc = match serde_json::from_str(request.body()) {
        Ok(r) => r,
        Err(_) => return rpc_error(Value::Null, -32600, "invalid_request"),
    };
    let id = r.id.clone().unwrap_or(Value::Null);
    if r.jsonrpc != "2.0"
        || r.method.len() > 64
        || !(id.is_null()
            || id.as_str().is_some_and(|v| v.len() <= 128)
            || id
                .as_i64()
                .is_some_and(|v| v.unsigned_abs() <= 9_007_199_254_740_991))
    {
        return rpc_error(Value::Null, -32600, "invalid_request");
    }
    let mut header_values = request.headers().get_all("mcp-protocol-version").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return bad_mcp_protocol_header_response();
        }
        match first.to_str() {
            Ok(header_version) if supported_protocol_version(header_version) => {}
            Ok(_) => return rpc_error(id, -32602, "unsupported_protocol_version"),
            Err(_) => return bad_mcp_protocol_header_response(),
        }
    }
    if r.id.is_none() {
        return if r.method == "notifications/initialized" && empty(&r.params) {
            response(StatusCode::ACCEPTED, "", "application/json")
        } else {
            rpc_error(Value::Null, -32600, "unsupported_notification")
        };
    }
    let result = match r.method.as_str() {
        "initialize" => {
            let negotiated = match negotiate_initialize_version(
                r.params.get("protocolVersion").and_then(Value::as_str),
            ) {
                Some(v) => v,
                None => return rpc_error(id, -32602, "unsupported_protocol_version"),
            };
            initialize_result(negotiated)
        }
        "tools/list" if empty(&r.params) => {
            let mut existing = json!({"tools":[{"name":"cancel_task","description":"Cancel only this OAuth client/grant pending approval; executing, expired and terminal work are refused. No rollback.","inputSchema":{"type":"object","properties":{"request_id":{"type":"string","minLength":26,"maxLength":26}},"required":["request_id"],"additionalProperties":false}},{"name":"get_task","description":"Poll own durable approval and signed read result; approved alone never means executed.","inputSchema":{"type":"object","properties":{"request_id":{"type":"string"}},"required":["request_id"],"additionalProperties":false}},{"name":"list_devices","description":"List devices in this live OAuth grant; callable requires an authenticated configured device service.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},{"name":"call_device_tool","description":"Rooted fs_read, granted fs_write, or a declared command in this grant; writes and prompting declared tools require exact owner approval. Long-running declared tools return accepted and complete via get_task.","inputSchema":{"type":"object","properties":{"call_id":{"type":"string","format":"uuid","minLength":36,"maxLength":36,"description":"Optional stable operation identity for exact scoped redelivery; omit for new work. Not JSON-RPC response correlation."},"device_id":{"type":"string"},"tool":{"type":"string","minLength":1,"maxLength":128},"args":{"type":"object"},"intent":{"enum":["read","write","destructive"]}},"required":["device_id","tool","args"],"additionalProperties":false}}]});
            existing["tools"]
                .as_array_mut()
                .unwrap()
                .extend(super::environments::tools());
            existing
        }
        "tools/call" => {
            let call: Call = match serde_json::from_value(r.params) {
                Ok(v) => v,
                Err(_) => return rpc_error(id, -32602, "invalid_tool_arguments"),
            };
            if super::environments::is_tool(&call.name) {
                let value = super::environments::dispatch(
                    app,
                    &context,
                    access,
                    request_id,
                    &call.name,
                    call.arguments,
                )
                .await;
                let body = match value {
                    Ok(v) => {
                        json!({"content":[{"type":"text","text":v.to_string()}],"isError":v.get("error_code").is_some_and(|e|!e.is_null())})
                    }
                    Err(code) => tool_error(code),
                };
                return response(
                    StatusCode::OK,
                    &json!({"jsonrpc":"2.0","id":id,"result":body}).to_string(),
                    "application/json",
                );
            }
            if call.name == "call_device_tool" {
                let a: super::signed_read::Target = match serde_json::from_value(call.arguments) {
                    Ok(v) => v,
                    Err(_) => return rpc_error(id, -32602, "invalid_tool_arguments"),
                };
                if !matches!(
                    (a.tool.as_str(), a.intent),
                    ("fs_read", fintether_protocol::tool::ToolIntent::Read)
                        | ("fs_write", fintether_protocol::tool::ToolIntent::Write)
                ) {
                    let name_ok = (1..=128).contains(&a.tool.len())
                        && a.tool
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                        && !matches!(
                            a.tool.as_str(),
                            "fs_read" | "fs_write" | "fs_list" | "fs_delete" | "surface_info"
                        );
                    if !name_ok {
                        return rpc_error(id, -32602, "unsupported_tool_intent");
                    }
                }
                if a.device_id != context.device().device_id {
                    let body = file_tool_error("grant_denied", Some(("binding_mismatch", &a.tool)));
                    return response(
                        StatusCode::OK,
                        &json!({"jsonrpc":"2.0","id":id,"result":body}).to_string(),
                        "application/json",
                    );
                }
                let tool_name = a.tool.clone();
                let result =
                    super::signed_read::dispatch(app, &context, access, request_id, a).await;
                let device = context.device();
                let body = match result {
                    Ok(r) if r.approval.is_some() => {
                        let a = r.approval.unwrap();
                        tool_approval(&app.origin, &a)
                    }
                    Ok(r) => match r.result {
                        Some(v) => {
                            let text = super::target_provenance::enrich_tool_result(
                                app,
                                device,
                                context.owner(),
                                context.grant_id(),
                                &tool_name,
                                v,
                            )
                            .to_string();
                            json!({"content":[{"type":"text","text":text}],"isError":false})
                        }
                        None => file_tool_error(
                            r.error_code.as_deref().unwrap_or("read_refused"),
                            scope_hint(r.error_code.as_deref(), &tool_name),
                        ),
                    },
                    Err(code) => file_tool_error(code, scope_hint(Some(code), &tool_name)),
                };
                return response(
                    StatusCode::OK,
                    &json!({"jsonrpc":"2.0","id":id,"result":body}).to_string(),
                    "application/json",
                );
            }
            if call.name == "get_task" || call.name == "cancel_task" {
                let cancelling = call.name == "cancel_task";
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Poll {
                    request_id: String,
                }
                let q: Poll = match serde_json::from_value(call.arguments) {
                    Ok(v) => v,
                    Err(_) => return rpc_error(id, -32602, "invalid_tool_arguments"),
                };
                let grant = context.grant_id().to_owned();
                let access = access.to_owned();
                let retry_access = access.clone();
                let retry_grant = grant.clone();
                let retry_id = q.request_id.clone();
                let mut record = app
                    .pairing_work(None, move |s, owner, now| {
                        if cancelling {
                            s.cancel_approval(&owner, &access, &q.request_id, now)
                        } else {
                            s.authorize_mcp(&owner, &access, now)?;
                            s.poll_approval(&owner, &grant, &q.request_id, now)
                        }
                    })
                    .await;
                if cancelling {
                    if let Ok(r) = &record {
                        if app.owner_audit.approval(r).is_err() {
                            return response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "cancellation audit unavailable",
                                "application/json",
                            );
                        }
                    }
                }
                if let Ok(r) = &record {
                    if !cancelling && matches!(r.state.as_str(), "executing" | "deciding") {
                        let _ = super::signed_read::recover_approval(app, r).await;
                        record = app
                            .pairing_work(None, move |s, o, n| {
                                s.authorize_mcp(&o, &retry_access, n)?;
                                s.poll_approval(&o, &retry_grant, &retry_id, n)
                            })
                            .await;
                    }
                }
                let body = match record {
                    Ok(r) => {
                        let pending = r.state == "pending";
                        let accepted = r.needs.long_running
                            && matches!(r.state.as_str(), "approved" | "executing")
                            && r.result.is_none();
                        let state = if pending {
                            "pending_approval"
                        } else if accepted {
                            "accepted"
                        } else {
                            r.state.as_str()
                        };
                        let progress = if pending {
                            Some(
                                serde_json::json!({"call_id":r.call.call_id,"seq":1,"phase":"awaiting_approval"}),
                            )
                        } else if accepted {
                            Some(
                                serde_json::json!({"call_id":r.call.call_id,"seq":2,"phase":"accepted"}),
                            )
                        } else {
                            None
                        };
                        let mut poll_result = r.result;
                        if let Some(read_result) = poll_result.as_mut() {
                            if let Some(inner) = read_result.result.take() {
                                read_result.result =
                                    Some(super::target_provenance::enrich_tool_result(
                                        app,
                                        context.device(),
                                        context.owner(),
                                        context.grant_id(),
                                        &r.call.tool,
                                        inner,
                                    ));
                            }
                        }
                        serde_json::json!({"request_id":r.needs.request_id,"state":state,"execution_available":poll_result.is_some(),"result":poll_result,"progress":progress})
                    }
                    Err(StatusCode::GONE) => json!({"error_code":"timed_out","state":"expired"}),
                    Err(_) => json!({"error_code":"not_found"}),
                };
                return response(StatusCode::OK,&json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":body.to_string()}],"isError":body.get("error_code").is_some()}}).to_string(),"application/json");
            }
            if call.name != "list_devices" {
                return rpc_error(id, -32602, "unsupported_tool");
            }
            if serde_json::from_value::<Empty>(call.arguments).is_err() {
                return rpc_error(id, -32602, "invalid_tool_arguments");
            }
            let device = context.device();
            let devices = json!([super::target_provenance::enrich_list_device(
                app,
                device,
                context.owner(),
                context.grant_id(),
            )]);
            json!({"content":[{"type":"text","text":devices.to_string()}],"isError":false})
        }
        "tools/list" => return rpc_error(id, -32602, "invalid_params"),
        _ => return rpc_error(id, -32601, "unsupported_method"),
    };
    response(
        StatusCode::OK,
        &json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
        "application/json",
    )
}
/// Params with no fields other than the MCP-reserved `_meta` object.
fn empty(value: &Value) -> bool {
    value.is_null() || serde_json::from_value::<MetaOnly>(value.clone()).is_ok()
}

fn scope_hint<'a>(code: Option<&str>, tool: &'a str) -> Option<(&'static str, &'a str)> {
    match code {
        Some("grant_denied") => Some(("missing_scope", tool)),
        _ => None,
    }
}

fn tool_error(code: &str) -> Value {
    file_tool_error(code, None)
}

fn file_tool_error(code: &str, gateway: Option<(&str, &str)>) -> Value {
    let mut body = json!({"ok": false, "error_code": code});
    if let Some(denial) = super::environments::denial(code, gateway) {
        body["denial"] = denial;
    }
    json!({"content":[{"type":"text","text":body.to_string()}],"isError":true})
}

fn tool_approval(origin: &str, a: &fintether_protocol::owner_read::NeedsApproval) -> Value {
    json!({"content":[{"type":"text","text":json!({"error_code":"needs_approval","request_id":a.request_id,"call_id":a.call_id,"device_id":a.device_id,"tool":a.tool,"intent":a.intent,"args_digest":a.args_digest,"expires_at":a.expires_at,"approval_url":format!("{origin}/approvals/{}",a.request_id)}).to_string()}],"isError":true})
}
