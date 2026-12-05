//! Connection/authentication diagnostics for devices and MCP clients (I02).

use super::OwnerApp;
use crate::pairing_store::{DeviceCredentialState, McpAccessState, PairingStore};
use fintether_diagnostics::{ComponentInfo, DiagnosticCheck, DiagnosticReport};
use fintether_protocol::Principal;
use hyper::{Request, Response, StatusCode};
use serde::Deserialize;

pub(super) async fn device_route(
    app: &OwnerApp,
    req: Request<String>,
) -> Result<Response<String>, StatusCode> {
    if req.method() != "POST" {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if req.headers().contains_key("cookie") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let token = super::one_header(&req, "authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        device_id: String,
        device_public_key: String,
        owner: Principal,
    }
    let body: Body = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let now = app.clock.now_ms();
    let live = app.live_devices.clone();
    let report = app
        .pairing_work(None, {
            let device_id = body.device_id.clone();
            let key = body.device_public_key.clone();
            let token = token.to_string();
            let expected_owner = body.owner.clone();
            move |store: &mut PairingStore, gateway_owner, now_store| {
                if gateway_owner != expected_owner {
                    return Err(crate::pairing_store::PairingError::Denied);
                }
                let checks = device_checks(
                    store,
                    &live,
                    &device_id,
                    &key,
                    &token,
                    &expected_owner,
                    now_store,
                );
                Ok(report_from_checks(
                    ComponentInfo {
                        name: "fintether-gateway".into(),
                        version: env!("CARGO_PKG_VERSION").into(),
                        build_id: None,
                    },
                    now,
                    checks,
                ))
            }
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    super::pairing::json_response(&report.to_support_export())
}

pub(super) async fn owner_page(
    app: &OwnerApp,
    session_id: String,
) -> Result<Response<String>, StatusCode> {
    let devices = app
        .pairing_work(
            Some(super::pairing::OwnerGuard {
                id: session_id,
                csrf: None,
                fresh: false,
            }),
            |store, owner, _now| store.list(&owner),
        )
        .await?;
    let live = app.live_devices.lock().clone();
    let mut checks = Vec::new();
    if devices.is_empty() {
        checks.push(DiagnosticCheck::skip(
            "device_enrollment",
            "device_not_paired",
            "No devices are paired on this gateway.",
        ));
    }
    for device in &devices {
        if live.contains(&device.device_id) {
            checks.push(DiagnosticCheck::ok(
                "device_session",
                "device_session_online",
                format!(
                    "{} ({}) has an owner-authenticated session.",
                    device.display_name, device.device_id
                ),
            ));
        } else {
            checks.push(DiagnosticCheck::fail(
                "device_session",
                "device_session_offline",
                format!(
                    "{} ({}) is paired but not connected. Start fintetherd connect.",
                    device.display_name, device.device_id
                ),
            ));
        }
    }
    let report = report_from_checks(
        ComponentInfo {
            name: "fintether-gateway".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            build_id: None,
        },
        app.clock.now_ms(),
        checks,
    );
    let export = report.to_support_export().to_string();
    let mut body = format!(
        "<h1>Connection diagnostics</h1><p>Read-only view of paired devices. Credential checks stay on <code>fintetherd diagnose</code> and <code>GET /v1/diagnostics/connection</code>. This page does not show tokens or keys.</p><p>Schema {} · correlation {} · {} {}</p><ul>",
        super::escape(report.schema.as_str()),
        super::escape(&report.correlation_id),
        super::escape(&report.component.name),
        super::escape(&report.component.version),
    );
    for check in &report.checks {
        body.push_str(&format!(
            "<li><code>{}</code> · {} · {} · {} · {}</li>",
            super::escape(&check.code),
            super::escape(&check.layer),
            super::escape(&format!("{:?}", check.status).to_lowercase()),
            super::escape(&check.summary),
            super::escape(&check.remediation),
        ));
    }
    body.push_str(&format!(
        "</ul><h2>Support export</h2><textarea readonly rows=\"12\" cols=\"80\">{}</textarea><p><a href=\"/owner\">Account</a> · <a href=\"/owner/devices\">Devices</a></p>",
        super::escape(&export)
    ));
    Ok(super::html(200, &body))
}

pub(super) async fn mcp_route(
    app: &OwnerApp,
    req: Request<String>,
) -> Result<Response<String>, StatusCode> {
    if req.method() != "GET" {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if req.headers().contains_key("cookie") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let token = super::one_header(&req, "authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let now = app.clock.now_ms();
    let live = app.live_devices.clone();
    let report = app
        .pairing_work(None, {
            let access = token.to_string();
            move |store: &mut PairingStore, _, now_store| {
                let checks = mcp_checks(store, &live, &access, now_store);
                Ok(report_from_checks(
                    ComponentInfo {
                        name: "fintether-gateway".into(),
                        version: env!("CARGO_PKG_VERSION").into(),
                        build_id: None,
                    },
                    now,
                    checks,
                ))
            }
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    super::pairing::json_response(&report.to_support_export())
}

fn report_from_checks(
    component: ComponentInfo,
    generated_at_ms: i64,
    checks: Vec<DiagnosticCheck>,
) -> DiagnosticReport {
    DiagnosticReport::new(component, generated_at_ms, checks)
}

fn device_checks(
    store: &PairingStore,
    live_devices: &parking_lot::Mutex<std::collections::HashSet<String>>,
    device_id: &str,
    public_key: &str,
    token: &str,
    owner: &Principal,
    now_ms: i64,
) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();
    let state = store.inspect_device_credential(device_id, public_key, token, owner, now_ms);
    let enrolled_like = matches!(
        state,
        DeviceCredentialState::Enrolled { .. } | DeviceCredentialState::LeaseExpired { .. }
    );
    match &state {
        DeviceCredentialState::Enrolled { enrolled_at_ms } => {
            checks.push(DiagnosticCheck::ok(
                "device_enrollment",
                "device_enrollment_valid",
                format!("Device enrolled at {enrolled_at_ms}."),
            ));
        }
        DeviceCredentialState::LeaseExpired { .. } => {
            checks.push(DiagnosticCheck::fail(
                "device_enrollment",
                "device_credential_expired",
                "Device token lease expired. Start fintetherd connect to renew; do not pair again.",
            ));
        }
        DeviceCredentialState::Unpaired => {
            checks.push(DiagnosticCheck::fail(
                "device_enrollment",
                "device_unpaired",
                "Enrollment ended for this device id.",
            ));
        }
        DeviceCredentialState::Revoked => {
            checks.push(DiagnosticCheck::fail(
                "device_enrollment",
                "device_revoked",
                "Device key was revoked on the gateway.",
            ));
        }
        DeviceCredentialState::CredentialMismatch => {
            checks.push(DiagnosticCheck::fail(
                "device_enrollment",
                "device_credential_invalid",
                "Device id, public key, owner, or token does not match stored enrollment.",
            ));
        }
        DeviceCredentialState::UnknownDevice => {
            checks.push(DiagnosticCheck::fail(
                "device_enrollment",
                "device_not_paired",
                "No enrollment record for this device id.",
            ));
        }
    }
    let online = live_devices.lock().contains(device_id);
    if online {
        checks.push(DiagnosticCheck::ok(
            "device_session",
            "device_session_online",
            "Device has an owner-authenticated WSS session.",
        ));
    } else if enrolled_like {
        checks.push(DiagnosticCheck::fail(
            "device_session",
            "device_session_offline",
            "Device is enrolled but not connected. Start fintetherd connect.",
        ));
    } else {
        checks.push(DiagnosticCheck::skip(
            "device_session",
            "device_session_offline",
            "Session check skipped because enrollment failed.",
        ));
    }
    checks
}

fn mcp_checks(
    store: &PairingStore,
    live_devices: &parking_lot::Mutex<std::collections::HashSet<String>>,
    access: &str,
    now_ms: i64,
) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();
    match store.inspect_mcp_access(access, now_ms) {
        McpAccessState::Valid {
            grant_id,
            device_id,
            client_id,
        } => {
            checks.push(DiagnosticCheck::ok(
                "oauth_access",
                "oauth_access_valid",
                format!("Access token valid for grant {grant_id} and client {client_id}."),
            ));
            if live_devices.lock().contains(&device_id) {
                checks.push(DiagnosticCheck::ok(
                    "device_session",
                    "device_session_online",
                    format!("Granted device {device_id} is connected."),
                ));
            } else {
                checks.push(DiagnosticCheck::fail(
                    "device_session",
                    "mcp_device_offline",
                    format!("Granted device {device_id} is not connected."),
                ));
            }
        }
        McpAccessState::AccessExpired => {
            checks.push(DiagnosticCheck::fail(
                "oauth_access",
                "oauth_access_expired",
                "OAuth access token or claims are expired.",
            ));
        }
        McpAccessState::AccessUnknown => {
            checks.push(DiagnosticCheck::fail(
                "oauth_access",
                "oauth_access_unknown",
                "Access token is not recognized.",
            ));
        }
        McpAccessState::GrantRevoked => {
            checks.push(DiagnosticCheck::fail(
                "oauth_grant",
                "oauth_grant_revoked",
                "Owner revoked the agent grant backing this token.",
            ));
        }
        McpAccessState::FamilyRevoked => {
            checks.push(DiagnosticCheck::fail(
                "oauth_grant",
                "oauth_family_revoked",
                "OAuth token family was revoked (often refresh reuse).",
            ));
        }
        McpAccessState::ResourceMismatch => {
            checks.push(DiagnosticCheck::fail(
                "client_transport",
                "oauth_resource_mismatch",
                "Token audience or issuer does not match this gateway origin.",
            ));
        }
        McpAccessState::PolicyDenied => {
            checks.push(DiagnosticCheck::fail(
                "oauth_grant",
                "policy_denied",
                "Grant scope, client, or default binding no longer matches the token.",
            ));
        }
    }
    checks
}

#[cfg(test)]
mod tests {
    use fintether_diagnostics::redact_json;

    #[test]
    fn mcp_export_redacts_bearer_material() {
        let secret = "c".repeat(64);
        let raw = serde_json::json!({
            "checks": [{"summary": format!("token {secret}")}],
            "access_token": secret
        });
        let out = redact_json(&raw);
        assert!(!out.to_string().contains(&secret));
    }
}
