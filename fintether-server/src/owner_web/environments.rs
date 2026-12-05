//! Short signed RPCs for device-owned asynchronous environment jobs.
use super::*;
use fintether_protocol::{
    envelope::{EnvelopePayload, McpFrame},
    environment::{self as wire, Call, Operation, Reply},
};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

pub(super) struct Pending {
    pub call: Call,
    pub access: String,
    pub reply: oneshot::Sender<Result<Reply, &'static str>>,
    pub deadline: tokio::time::Instant,
    pub _permit: tokio::sync::OwnedSemaphorePermit,
}
pub(super) type Channels = Arc<Mutex<HashMap<String, mpsc::Sender<Pending>>>>;
pub(super) struct Active {
    pub call: Call,
    pub access: String,
    pub preparation_id: String,
    pub plan_digest: String,
    pub until: i64,
}
pub(super) async fn admitted(app: &OwnerApp, access: &str, call: &Call) -> Result<(), StatusCode> {
    let access = access.to_owned();
    let call = call.clone();
    app.pairing_work(None, move |s, o, n| {
        let c = s.authorize_mcp(&o, &access, n)?;
        if !c.authorizes_environment(&call) {
            return Err(crate::pairing_store::PairingError::Denied);
        }
        Ok(())
    })
    .await
}
pub(super) fn tools() -> Vec<Value> {
    let hex = json!({"type":"string","pattern":"^[a-f0-9]{64}$"});
    let key = json!({"type":"string","format":"uuid"});
    [
        ("get_device_environments","Discover authorized prepared environments and installable frozen providers.",vec![]),
        ("create_device_workspace","Create an owner/client/grant-bound workspace for managed environments.",vec![("idempotency_key",key.clone())]),
        ("plan_workspace_environment","Create a frozen device-native runtime and project dependency plan. Performs no package hooks.",vec![("workspace_id",hex.clone()),("recipe_id",json!({"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9_.-]+$","description":"Recipe ID returned by get_device_environments"}))]),
        ("prepare_workspace_environment","Prepare the exact authorized plan asynchronously; includes runtime, locked dependencies and real probes. Requires environment:prepare and matching local device policy.",vec![("plan_id",hex.clone()),("plan_digest",hex.clone()),("idempotency_key",key)]),
        ("get_environment_preparation","Poll this grant's preparation progress, bounded logs, errors and verified environment result.",vec![("preparation_id",hex.clone())]),
        ("cancel_environment_preparation","Cancel this grant's preparation and owned process tree. Does not roll back already completed effects.",vec![("preparation_id",hex)]),
    ].into_iter().map(|(name,description,extra)|{
        let mut props=serde_json::Map::new();props.insert("device_id".into(),json!({"type":"string"}));let mut required=vec!["device_id"];
        for (k,v) in extra{props.insert(k.into(),v);required.push(k);}
        json!({"name":name,"description":description,"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false}})
    }).chain(super::workspace::tools()).collect()
}
pub(super) fn is_tool(name: &str) -> bool {
    fintether_protocol::workspace::TOOL_NAMES.contains(&name)
        || matches!(
            name,
            "get_device_environments"
                | "create_device_workspace"
                | "plan_workspace_environment"
                | "prepare_workspace_environment"
                | "get_environment_preparation"
                | "cancel_environment_preparation"
        )
}
pub(super) async fn dispatch(
    app: &OwnerApp,
    context: &crate::pairing_store::McpAuthorization,
    access: &str,
    request_id: &str,
    name: &str,
    args: Value,
) -> Result<Value, &'static str> {
    let poll = (name == "get_workspace_execution").then(|| args.clone());
    let result = forward(app, context, access, request_id, name, args).await;
    match (poll, result) {
        (Some(args), Err(code)) => unknown_execution(&args, code, app.clock.now_ms()),
        (_, result) => result,
    }
}
/// Device records are the only source of execution progress. These codes are
/// produced only after grant and live-authority admission, when the gateway
/// cannot obtain a device observation; report that gap rather than a failure.
fn unknown_execution(args: &Value, code: &'static str, now: i64) -> Result<Value, &'static str> {
    if !matches!(
        code,
        "environment_device_unavailable" | "device_unavailable" | "device_busy" | "timed_out"
    ) {
        return Err(code);
    }
    Ok(json!({
        "execution_id": args["execution_id"],
        "workspace_id": args["workspace_id"],
        "device_id": args["device_id"],
        "state": "unknown",
        "reason": code,
        "liveness": "unknown",
        "observed_at": now,
        "observed_by": "gateway",
        "external_effects": "uncertain",
        "automatic_retry": false,
        "diagnostic": "The gateway has no current device observation. Device disconnection requests cancellation of active work. Poll this execution again after the device reconnects; do not start new work to recover it."
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unreachable_device_poll_reports_unknown_state_not_failure() {
        let args = json!({"device_id":"d","workspace_id":"w","execution_id":"e"});
        for code in [
            "environment_device_unavailable",
            "device_unavailable",
            "device_busy",
            "timed_out",
        ] {
            let v = unknown_execution(&args, code, 7).unwrap();
            assert_eq!(v["state"], "unknown");
            assert_eq!(v["reason"], code);
            assert_eq!(v["execution_id"], "e");
            assert_eq!(v["observed_by"], "gateway");
            assert_eq!(v["automatic_retry"], false);
            assert!(v.get("error_code").is_none());
        }
        for code in [
            "grant_denied",
            "authorization_ended",
            "invalid_environment_arguments",
        ] {
            assert_eq!(unknown_execution(&args, code, 7), Err(code));
        }
    }
}
async fn forward(
    app: &OwnerApp,
    context: &crate::pairing_store::McpAuthorization,
    access: &str,
    request_id: &str,
    name: &str,
    args: Value,
) -> Result<Value, &'static str> {
    let mut args = args
        .as_object()
        .cloned()
        .ok_or("invalid_environment_arguments")?;
    let device = args
        .remove("device_id")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or("invalid_environment_arguments")?;
    if args.contains_key("operation") {
        return Err("invalid_environment_arguments");
    }
    let operation = if fintether_protocol::workspace::TOOL_NAMES.contains(&name) {
        Operation::Workspace {
            request: super::workspace::parse(name, args)?,
        }
    } else {
        args.insert(
            "operation".into(),
            json!(match name {
                "get_device_environments" => "discover",
                "create_device_workspace" => "create_workspace",
                "plan_workspace_environment" => "plan",
                "prepare_workspace_environment" => "prepare",
                "get_environment_preparation" => "get",
                "cancel_environment_preparation" => "cancel",
                _ => return Err("unsupported_tool"),
            }),
        );
        serde_json::from_value::<Operation>(Value::Object(args))
            .map_err(|_| "invalid_environment_arguments")?
    };
    let call = Call {
        request_id: request_id.into(),
        binding: wire::Binding {
            owner: context.owner().clone(),
            device_id: device,
            client_id: context.client_id().into(),
            grant_id: context.grant_id().into(),
        },
        operation,
        expires_at: app.clock.now_ms() + 10_000,
    };
    if !call.valid(app.clock.now_ms()) {
        return Err("invalid_environment_arguments");
    }
    if !context.authorizes_environment(&call) {
        app.owner_audit
            .environment(&call, "grant_denied")
            .map_err(|_| "audit_unavailable")?;
        let reason = if call.binding.device_id != context.device().device_id {
            "binding_mismatch"
        } else {
            "missing_scope"
        };
        return Ok(denied(
            "grant_denied",
            Some((reason, call.operation.scope())),
        ));
    }
    if admitted(app, access, &call).await.is_err() {
        app.owner_audit
            .environment(&call, "authorization_ended")
            .map_err(|_| "audit_unavailable")?;
        return Ok(denied("authorization_ended", None));
    }
    let permit = app
        .environment_jobs
        .clone()
        .try_acquire_owned()
        .map_err(|_| "environment_limit")?;
    let channel = app
        .environment_channels
        .lock()
        .get(&call.binding.device_id)
        .cloned()
        .ok_or("environment_device_unavailable")?;
    app.owner_audit
        .environment(&call, "dispatch")
        .map_err(|_| "audit_unavailable")?;
    let (tx, rx) = oneshot::channel();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    channel
        .try_send(Pending {
            call: call.clone(),
            access: access.into(),
            reply: tx,
            deadline,
            _permit: permit,
        })
        .map_err(|_| "device_busy")?;
    let reply = tokio::time::timeout_at(deadline, rx)
        .await
        .map_err(|_| "timed_out")?
        .map_err(|_| "device_unavailable")??;
    if admitted(app, access, &call).await.is_err() {
        app.owner_audit
            .environment(&call, "authorization_ended")
            .map_err(|_| "audit_unavailable")?;
        return Ok(denied("authorization_ended", None));
    }
    if !reply.matches(&call) {
        return Err("environment_result_mismatch");
    }
    if let Some(code) = reply.error_code {
        return Ok(denied(&code, None));
    }
    let mut value = reply.value.unwrap();
    if matches!(
        name,
        "get_workspace_execution" | "get_environment_preparation" | "list_workspace_artifacts"
    ) {
        value = super::target_provenance::enrich_async_delivery(
            app,
            context.device(),
            context.owner(),
            context.grant_id(),
            value,
        );
    }
    if let Some(view) = value
        .get_mut("effective_access")
        .and_then(Value::as_object_mut)
    {
        // Shown only after the post-reply grant recheck above succeeded.
        view.insert(
            "gateway_grant".into(),
            json!({
                "state": "active",
                "checked_at": app.clock.now_ms(),
                "owner_subject": context.owner().subject,
                "client_id": context.client_id(),
                "grant_id": context.grant_id(),
                "device_id": context.device().device_id,
                "scopes": context.scopes(),
                "access_token_exp": context.token_exp(),
            }),
        );
    }
    Ok(value)
}

/// Which authorization layer produced an enforced refusal. A pure function of
/// the enforcing layer's own code, so the explanation cannot differ from the
/// outcome. It names the caller's missing requirement and never another
/// principal's policy.
pub(super) fn denial(code: &str, gateway: Option<(&str, &str)>) -> Option<Value> {
    use self::consent as c;
    let (layer, reason) = match (code, gateway) {
        ("grant_denied", Some(("binding_mismatch", _))) => ("gateway_grant", "binding_mismatch"),
        ("grant_denied", Some((_, scope))) => {
            return Some(
                json!({"layer":"gateway_grant","reason":"missing_scope","required_scope":scope}),
            )
        }
        ("grant_denied", None) => ("gateway_grant", "grant_denied"),
        ("authorization_ended", _) => ("gateway_grant", "grant_revoked_or_expired"),
        ("device_unavailable" | "environment_device_unavailable", _) => {
            ("device_session", "device_unavailable")
        }
        ("device_busy", _) => ("device_session", "device_busy"),
        ("timed_out", _) => ("device_session", "timed_out"),
        ("content_stale", _) => ("device_policy", "content_stale"),
        ("environment_policy_denied", _) => ("device_policy", "local_policy_unavailable"),
        // One device code covers a recipe that is not allowed and a saved plan
        // that does not match this workspace or binding. Do not claim which.
        ("environment_denied", _) => ("device_policy", "recipe_or_plan_rejected"),
        // Missing records and a foreign binding share one device code so a
        // caller cannot probe whether another principal's resource exists.
        ("workspace_denied" | "execution_denied" | "preparation_denied", _) => {
            ("device_binding", "not_found_or_binding_mismatch")
        }
        (c::MISSING, _) => ("device_task_consent", "task_consent_missing"),
        (c::EXPIRED, _) => ("device_task_consent", "task_consent_expired"),
        (c::BINDING_MISMATCH, _) => ("device_task_consent", "binding_mismatch"),
        (c::ENVIRONMENT, _) => ("device_task_consent", "environment_not_consented"),
        (c::TIMEOUT, _) => ("device_task_consent", "timeout_exceeds_consent"),
        _ => return None,
    };
    Some(json!({"layer":layer,"reason":reason}))
}
/// Device task-consent refusal codes (see `fintetherd` workspace admission).
pub(super) mod consent {
    pub const MISSING: &str = "workspace_execution_approval_required";
    pub const EXPIRED: &str = "workspace_execution_consent_expired";
    pub const BINDING_MISMATCH: &str = "workspace_execution_consent_binding_mismatch";
    pub const ENVIRONMENT: &str = "workspace_execution_environment_not_consented";
    pub const TIMEOUT: &str = "workspace_execution_timeout_exceeds_consent";
}
fn denied(code: &str, gateway: Option<(&str, &str)>) -> Value {
    let mut body = json!({"error_code": code});
    if let Some(d) = denial(code, gateway) {
        body["denial"] = d;
    }
    body
}

pub(super) fn payload(call: &Call) -> EnvelopePayload {
    EnvelopePayload::Mcp(McpFrame {
        jsonrpc: "2.0".into(),
        id: Some(json!(call.request_id)),
        method: Some("owner/environment_call".into()),
        params: Some(serde_json::to_value(call).expect("environment call")),
        result: None,
        error: None,
    })
}

#[cfg(test)]
mod denial_tests {
    use super::*;
    #[test]
    fn every_enforced_refusal_names_one_layer_and_unknown_codes_name_none() {
        let layer = |code, g| denial(code, g).map(|d| (d["layer"].clone(), d["reason"].clone()));
        assert_eq!(
            denial("grant_denied", Some(("missing_scope", "workspace:execute"))).unwrap(),
            json!({"layer":"gateway_grant","reason":"missing_scope","required_scope":"workspace:execute"})
        );
        for (code, g, expected_layer, expected_reason) in [
            (
                "grant_denied",
                Some(("binding_mismatch", "workspace:read")),
                "gateway_grant",
                "binding_mismatch",
            ),
            (
                "authorization_ended",
                None,
                "gateway_grant",
                "grant_revoked_or_expired",
            ),
            (
                "device_unavailable",
                None,
                "device_session",
                "device_unavailable",
            ),
            (
                "environment_device_unavailable",
                None,
                "device_session",
                "device_unavailable",
            ),
            ("device_busy", None, "device_session", "device_busy"),
            ("timed_out", None, "device_session", "timed_out"),
            ("content_stale", None, "device_policy", "content_stale"),
            (
                "environment_denied",
                None,
                "device_policy",
                "recipe_or_plan_rejected",
            ),
            (
                "environment_policy_denied",
                None,
                "device_policy",
                "local_policy_unavailable",
            ),
            (
                "workspace_denied",
                None,
                "device_binding",
                "not_found_or_binding_mismatch",
            ),
            (
                "execution_denied",
                None,
                "device_binding",
                "not_found_or_binding_mismatch",
            ),
            (
                "preparation_denied",
                None,
                "device_binding",
                "not_found_or_binding_mismatch",
            ),
            (
                consent::MISSING,
                None,
                "device_task_consent",
                "task_consent_missing",
            ),
            (
                consent::EXPIRED,
                None,
                "device_task_consent",
                "task_consent_expired",
            ),
            (
                consent::BINDING_MISMATCH,
                None,
                "device_task_consent",
                "binding_mismatch",
            ),
            (
                consent::ENVIRONMENT,
                None,
                "device_task_consent",
                "environment_not_consented",
            ),
            (
                consent::TIMEOUT,
                None,
                "device_task_consent",
                "timeout_exceeds_consent",
            ),
        ] {
            assert_eq!(
                layer(code, g),
                Some((json!(expected_layer), json!(expected_reason))),
                "{code}"
            );
        }
        for code in [
            "workspace_revision_conflict",
            "content_missing",
            "device_execution_busy",
        ] {
            assert!(denial(code, None).is_none(), "{code}");
            assert_eq!(denied(code, None), json!({"error_code": code}));
        }
    }
}
