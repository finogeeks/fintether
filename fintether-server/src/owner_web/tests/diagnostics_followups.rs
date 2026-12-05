//! Follow-ups for issues #38, #39, #40, #41, #44, #45, and #46.
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::*;
use fintether_protocol::owner_read::ReadResult;
use hyper::Request;
use std::net::SocketAddr;

const WORKSPACE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn rpc(access: &str, params: serde_json::Value) -> Request<String> {
    let mut r = req("POST", "/mcp", ORIGIN, "", &[]);
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    r.headers_mut()
        .insert("authorization", format!("Bearer {access}").parse().unwrap());
    *r.body_mut() = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "follow-up",
        "method": "tools/call",
        "params": params
    })
    .to_string();
    r
}

fn tool_text(response: &hyper::Response<String>) -> serde_json::Value {
    let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    serde_json::from_str(body["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn peer_at(octet: u8) -> SocketAddr {
    format!("127.0.0.{octet}:43210").parse().unwrap()
}

fn bearer(method: &str, path: &str, token: &str, body: &str) -> Request<String> {
    let mut r = req(method, path, ORIGIN, "", &[]);
    r.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    if method == "POST" {
        r.headers_mut()
            .insert("content-type", "application/json".parse().unwrap());
    }
    *r.body_mut() = body.to_string();
    r
}

fn issue_token(app: &OwnerApp, device_id: &str, scopes: &[&str]) -> String {
    let owner = app.state.lock().owner.clone().unwrap();
    let mut store = app.pairing_store.lock();
    register_reference(&mut store, &owner);
    let pending = store
        .begin_oauth(
            &owner,
            "fixture-owner-session",
            super::pairing::oauth_request(),
            1_000_000,
        )
        .unwrap();
    let location = store
        .consent_oauth(
            &owner,
            crate::pairing_store::ConsentDecision {
                session_id: "fixture-owner-session".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: device_id.into(),
                scope: scopes.iter().map(|s| (*s).to_string()).collect(),
            },
            1_000_000,
        )
        .unwrap();
    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    store
        .token_oauth(&owner, exchange_request(&code), 1_000_000)
        .unwrap()
        .access_token
}

#[tokio::test]
async fn call_device_tool_denials_name_scope_offline_and_foreign_device() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 151);
    let y = grant_device(&app, 152);
    let access = issue_token(&app, &x.device.device_id, &["fs_read"]);
    let offline = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "call_device_tool",
                    "arguments": {
                        "device_id": x.device.device_id,
                        "tool": "fs_read",
                        "args": {"path": "hello.txt"},
                        "intent": "read"
                    }
                }),
            ),
        )
        .await,
    );
    assert_eq!(offline["error_code"], "device_unavailable");
    assert_eq!(offline["denial"]["layer"], "device_session");
    assert_eq!(offline["denial"]["reason"], "device_unavailable");
    let missing = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "call_device_tool",
                    "arguments": {
                        "device_id": x.device.device_id,
                        "tool": "fs_write",
                        "args": {"path": "hello.txt", "content": "n"},
                        "intent": "write"
                    }
                }),
            ),
        )
        .await,
    );
    assert_eq!(missing["error_code"], "grant_denied");
    assert_eq!(missing["denial"]["reason"], "missing_scope");
    assert_eq!(missing["denial"]["required_scope"], "fs_write");
    let foreign = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "call_device_tool",
                    "arguments": {
                        "device_id": y.device.device_id,
                        "tool": "fs_read",
                        "args": {"path": "hello.txt"},
                        "intent": "read"
                    }
                }),
            ),
        )
        .await,
    );
    assert_eq!(foreign["denial"]["layer"], "gateway_grant");
    assert_eq!(foreign["denial"]["reason"], "binding_mismatch");
}

#[tokio::test]
async fn list_devices_prelude_is_advisory_and_stub_preserves_hash_and_stale_write() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 153);
    let y = grant_device(&app, 154);
    let access = issue_token(&app, &x.device.device_id, &["fs_read", "fs_write"]);
    app.live_devices.lock().insert(x.device.device_id.clone());
    app.live_device_context.lock().insert(
        x.device.device_id.clone(),
        fintether_protocol::DeviceWorkspaceRoots {
            read_root: "/fixture/read".into(),
            read_root_id: "unix-devino:1:2".into(),
            read_root_label: Some("read".into()),
            write_root: Some("/fixture/write".into()),
            write_root_id: Some("unix-devino:1:3".into()),
            write_root_label: Some("write".into()),
        },
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    app.read_channels
        .lock()
        .insert(x.device.device_id.clone(), tx);
    tokio::spawn(async move {
        let mut reads = 0u8;
        while let Some(job) = rx.recv().await {
            let hash = if reads == 0 { HASH_A } else { HASH_B };
            reads += 1;
            let (result, error_code) = if job.call.tool == "fs_write" {
                (None, Some("content_stale".into()))
            } else {
                (
                    Some(serde_json::json!({
                        "path": "note.txt",
                        "content": if hash == HASH_A { "version-a" } else { "version-b" },
                        "content_sha256": hash
                    })),
                    None,
                )
            };
            let _ = job.reply.send(Ok(ReadResult {
                call_id: job.call.call_id.clone(),
                request_digest: job.call.digest().unwrap(),
                result,
                error_code,
                approval: None,
            }));
        }
    });
    let listed = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({"name": "list_devices", "arguments": {}}),
            ),
        )
        .await,
    );
    let devices = listed.as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["device_id"], x.device.device_id);
    assert_ne!(devices[0]["device_id"], y.device.device_id);
    assert_eq!(devices[0]["target_prelude"]["enforcement"], "advisory");
    assert_eq!(
        devices[0]["target_prelude"]["workspace_roots"]["read_root_label"],
        "read"
    );
    assert!(devices[0]["target_prelude"]["workspace_roots"]
        .get("read_root")
        .is_none());
    let first = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "call_device_tool",
                    "arguments": {
                        "device_id": x.device.device_id,
                        "tool": "fs_read",
                        "args": {"path": "note.txt"},
                        "intent": "read"
                    }
                }),
            ),
        )
        .await,
    );
    let second = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "call_device_tool",
                    "arguments": {
                        "device_id": x.device.device_id,
                        "tool": "fs_read",
                        "args": {"path": "note.txt"},
                        "intent": "read"
                    }
                }),
            ),
        )
        .await,
    );
    assert_eq!(first["content_sha256"], HASH_A);
    assert_eq!(second["content_sha256"], HASH_B);
    assert_eq!(second["target"]["device_id"], x.device.device_id);
    assert!(second.get("denial").is_none());
    let stale = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "call_device_tool",
                    "arguments": {
                        "device_id": x.device.device_id,
                        "tool": "fs_write",
                        "args": {
                            "path": "note.txt",
                            "content": "next",
                            "expected_content_sha256": HASH_A
                        },
                        "intent": "write"
                    }
                }),
            ),
        )
        .await,
    );
    assert_eq!(stale["error_code"], "content_stale");
    assert_eq!(stale["denial"]["layer"], "device_policy");
    assert_eq!(stale["denial"]["reason"], "content_stale");
}

#[tokio::test]
async fn execution_poll_attaches_provenance_and_revoke_hides_consent() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 155);
    let owner = app.state.lock().owner.clone().unwrap();
    let access = issue_token(
        &app,
        &x.device.device_id,
        &["workspace:read", "workspace:execute"],
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    app.environment_channels
        .lock()
        .insert(x.device.device_id.clone(), tx);
    let device_id = x.device.device_id.clone();
    tokio::spawn(async move {
        let mut polls = 0u8;
        while let Some(job) = rx.recv().await {
            polls += 1;
            let value = if polls == 1 {
                serde_json::json!({
                    "workspace_id": WORKSPACE,
                    "effective_access": {"task_consent": {"state": "active"}}
                })
            } else {
                serde_json::json!({
                    "execution_id": WORKSPACE,
                    "workspace_id": WORKSPACE,
                    "device_id": device_id,
                    "state": "succeeded",
                    "stdout": {"sha256": HASH_B, "size": 9}
                })
            };
            let _ = job.reply.send(Ok(fintether_protocol::environment::Reply {
                request_id: job.call.request_id.clone(),
                request_digest: fintether_protocol::environment::digest(&job.call),
                value: Some(value),
                error_code: None,
            }));
        }
    });
    let inspect = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "inspect_device_workspace",
                    "arguments": {"device_id": x.device.device_id, "workspace_id": WORKSPACE}
                }),
            ),
        )
        .await,
    );
    assert_eq!(
        inspect["effective_access"]["task_consent"]["state"],
        "active"
    );
    assert_eq!(
        inspect["effective_access"]["gateway_grant"]["state"],
        "active"
    );
    let poll = tool_text(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &access,
                serde_json::json!({
                    "name": "get_workspace_execution",
                    "arguments": {
                        "device_id": x.device.device_id,
                        "workspace_id": WORKSPACE,
                        "execution_id": WORKSPACE
                    }
                }),
            ),
        )
        .await,
    );
    assert_eq!(poll["stdout"]["sha256"], HASH_B);
    assert_eq!(poll["target"]["device_id"], x.device.device_id);
    assert_eq!(poll["data_provenance"]["content_version_field"], "sha256");
    let grant = app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .into_iter()
        .find(|g| g.grant_id.len() > 0)
        .unwrap();
    app.pairing_store
        .lock()
        .revoke_grant(&owner, &grant.grant_id, 1_000_001)
        .unwrap();
    for name in ["inspect_device_workspace", "run_workspace_action"] {
        let response = app
            .route(
                Context::PublicTls,
                peer(),
                rpc(
                    &access,
                    serde_json::json!({"name": name, "arguments": {"device_id": x.device.device_id}}),
                ),
            )
            .await;
        assert_eq!(response.status(), 401, "{name}");
        assert!(!response.body().contains("task_consent"));
    }
}

#[tokio::test]
async fn diagnostics_routes_cover_access_grant_and_device_states() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 156);
    let owner = app.state.lock().owner.clone().unwrap();
    let access = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let unknown = app
        .route(
            Context::PublicTls,
            peer(),
            bearer("GET", "/v1/diagnostics/connection", "not-a-token", ""),
        )
        .await;
    let unknown: serde_json::Value = serde_json::from_str(unknown.body()).unwrap();
    assert_eq!(unknown["checks"][0]["code"], "oauth_access_unknown");
    assert!(!unknown.to_string().contains("not-a-token"));
    app.live_devices
        .lock()
        .insert(device.device.device_id.clone());
    let online = app
        .route(
            Context::PublicTls,
            peer(),
            bearer("GET", "/v1/diagnostics/connection", &access, ""),
        )
        .await;
    let online: serde_json::Value = serde_json::from_str(online.body()).unwrap();
    assert!(online["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "oauth_access_valid"));
    assert!(online["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "device_session_online"));
    app.live_devices.lock().clear();
    let offline = app
        .route(
            Context::PublicTls,
            peer(),
            bearer("GET", "/v1/diagnostics/connection", &access, ""),
        )
        .await;
    let offline: serde_json::Value = serde_json::from_str(offline.body()).unwrap();
    assert!(offline["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "mcp_device_offline"));
    clock.0.store(40_000, std::sync::atomic::Ordering::SeqCst);
    let expired = app
        .route(
            Context::PublicTls,
            peer(),
            bearer("GET", "/v1/diagnostics/connection", &access, ""),
        )
        .await;
    let expired: serde_json::Value = serde_json::from_str(expired.body()).unwrap();
    assert_eq!(expired["checks"][0]["code"], "oauth_access_expired");
    clock.0.store(1000, std::sync::atomic::Ordering::SeqCst);
    let grant = app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .remove(0);
    app.pairing_store
        .lock()
        .revoke_grant(&owner, &grant.grant_id, 1_000_001)
        .unwrap();
    let revoked = app
        .route(
            Context::PublicTls,
            peer(),
            bearer("GET", "/v1/diagnostics/connection", &access, ""),
        )
        .await;
    let revoked: serde_json::Value = serde_json::from_str(revoked.body()).unwrap();
    assert_eq!(revoked["checks"][0]["code"], "oauth_grant_revoked");
    let enrolled = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner.clone()
    });
    let session = app
        .route(
            Context::PublicTls,
            peer(),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &device.device_token,
                &enrolled.to_string(),
            ),
        )
        .await;
    let session: serde_json::Value = serde_json::from_str(session.body()).unwrap();
    assert!(session["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "device_enrollment_valid"));
    assert!(session["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "device_session_offline"));
    assert!(!session.to_string().contains(&device.device_token));
    clock.0.store(20_000, std::sync::atomic::Ordering::SeqCst);
    let lease = app
        .route(
            Context::PublicTls,
            peer(),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &device.device_token,
                &enrolled.to_string(),
            ),
        )
        .await;
    let lease: serde_json::Value = serde_json::from_str(lease.body()).unwrap();
    assert!(lease["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "device_credential_expired"));
    clock.0.store(1000, std::sync::atomic::Ordering::SeqCst);
    app.pairing_store
        .lock()
        .revoke(&owner, &device.device.device_id, 1_000_000)
        .unwrap();
    let gone = app
        .route(
            Context::PublicTls,
            peer(),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &device.device_token,
                &enrolled.to_string(),
            ),
        )
        .await;
    let gone: serde_json::Value = serde_json::from_str(gone.body()).unwrap();
    assert!(gone["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["code"] == "device_revoked" || c["code"] == "device_credential_invalid"));
}

#[tokio::test]
async fn owner_diagnostics_page_shows_offline_device_without_secrets() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 157);
    let (cookie, _) = login(&app).await;
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/diagnostics", ORIGIN, &cookie, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    let body = page.body();
    assert!(body.contains("device_session_offline"));
    assert!(body.contains("correlation"));
    assert!(body.contains(&device.device.device_id));
    assert!(!body.contains(&device.device_token));
    assert!(!body.contains(&device.device.public_key_hex));
}

#[tokio::test]
async fn device_diagnostics_credential_failures_are_byte_identical() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 160);
    let owner = app.state.lock().owner.clone().unwrap();
    let enrolled = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner.clone()
    });
    let unknown_id = fintether_protocol::device_id_from_public(
        &ed25519_dalek::SigningKey::from_bytes(&[99; 32]).verifying_key(),
    );
    let unknown = serde_json::json!({
        "device_id": unknown_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner.clone()
    });
    let wrong_owner = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": {
            "tenant_id": "other",
            "issuer": owner.issuer,
            "subject": owner.subject
        }
    });
    let wrong_key = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": HASH_B,
        "owner": owner.clone()
    });
    let mut at = 10_000i64;
    let mut bump = || {
        at += 950;
        at
    };
    clock.0.store(bump(), std::sync::atomic::Ordering::SeqCst);
    let wrong_token = app
        .route(
            Context::PublicTls,
            peer_at(40),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &"f".repeat(64),
                &enrolled.to_string(),
            ),
        )
        .await;
    clock.0.store(bump(), std::sync::atomic::Ordering::SeqCst);
    let unknown_device = app
        .route(
            Context::PublicTls,
            peer_at(41),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &device.device_token,
                &unknown.to_string(),
            ),
        )
        .await;
    clock.0.store(bump(), std::sync::atomic::Ordering::SeqCst);
    let owner_mismatch = app
        .route(
            Context::PublicTls,
            peer_at(42),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &device.device_token,
                &wrong_owner.to_string(),
            ),
        )
        .await;
    clock.0.store(bump(), std::sync::atomic::Ordering::SeqCst);
    let wrong_public_key = app
        .route(
            Context::PublicTls,
            peer_at(43),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &device.device_token,
                &wrong_key.to_string(),
            ),
        )
        .await;
    clock.0.store(bump(), std::sync::atomic::Ordering::SeqCst);
    let empty_token = app
        .route(
            Context::PublicTls,
            peer_at(44),
            bearer("POST", "/v1/diagnostics/device", "", &enrolled.to_string()),
        )
        .await;
    for (label, response) in [
        ("wrong_token", &wrong_token),
        ("unknown_device", &unknown_device),
        ("owner_mismatch", &owner_mismatch),
        ("wrong_public_key", &wrong_public_key),
        ("empty_token", &empty_token),
    ] {
        assert_eq!(response.status(), 200, "{label}: {}", response.body());
    }
    let expected = wrong_token.body();
    for (label, response) in [
        ("unknown_device", &unknown_device),
        ("owner_mismatch", &owner_mismatch),
        ("wrong_public_key", &wrong_public_key),
        ("empty_token", &empty_token),
    ] {
        assert_eq!(response.body(), expected, "{label}");
    }
    let parsed: serde_json::Value = serde_json::from_str(expected).unwrap();
    assert_eq!(parsed["checks"][0]["code"], "device_credential_invalid");
    assert_eq!(parsed["schema"], fintether_diagnostics::SCHEMA);
}

async fn owner_login_status(app: &OwnerApp, source: SocketAddr, password: &str) -> u16 {
    let page = app
        .route(
            Context::PublicTls,
            source,
            req("GET", "/owner/login", ORIGIN, "", &[]),
        )
        .await;
    let pre = cookie(&page, LOGIN_COOKIE);
    let csrf = hidden(page.body(), "csrf");
    app.route(
        Context::PublicTls,
        source,
        req(
            "POST",
            "/owner/login",
            ORIGIN,
            &pre,
            &[("csrf", &csrf), ("password", password)],
        ),
    )
    .await
    .status()
    .as_u16()
}

#[tokio::test]
async fn device_diagnostics_throttle_does_not_block_owner_sign_in() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 162);
    let owner = app.state.lock().owner.clone().unwrap();
    let enrolled = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner
    })
    .to_string();
    let bad = bearer("POST", "/v1/diagnostics/device", &"x".repeat(64), &enrolled);
    let source = peer_at(50);
    clock.0.store(20_000, std::sync::atomic::Ordering::SeqCst);
    for step in 0..5i64 {
        clock
            .0
            .store(20_000 + step * 10, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            app.route(Context::PublicTls, source, bad.clone())
                .await
                .status(),
            200
        );
    }
    clock.0.store(20_050, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        app.route(Context::PublicTls, source, bad.clone())
            .await
            .status(),
        429
    );
    clock.0.store(20_100, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        owner_login_status(&app, source, PASSWORD).await,
        303,
        "owner sign-in must stay available when only diagnostics throttle tripped"
    );
    assert_eq!(app.state.lock().limits.source_failures(source.ip()), 0);
}

#[tokio::test]
async fn device_diagnostics_success_does_not_reset_sign_in_throttle() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 163);
    let owner = app.state.lock().owner.clone().unwrap();
    let good_body = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner
    })
    .to_string();
    let good = bearer(
        "POST",
        "/v1/diagnostics/device",
        &device.device_token,
        &good_body,
    );
    let source = peer_at(51);
    const WRONG: &str = "wrong password value for sign-in throttle test";
    for at in [30_000, 30_001, 30_003, 30_007] {
        clock.0.store(at, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(owner_login_status(&app, source, WRONG).await, 401);
    }
    assert_eq!(app.state.lock().limits.source_failures(source.ip()), 4);
    clock.0.store(30_010, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        app.route(Context::PublicTls, source, good.clone())
            .await
            .status(),
        200
    );
    assert_eq!(app.state.lock().limits.source_failures(source.ip()), 4);
    clock.0.store(30_011, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        owner_login_status(&app, source, WRONG).await,
        429,
        "sign-in limiter must not reset after a successful diagnostics check"
    );
}

#[tokio::test]
async fn device_diagnostics_unprovisioned_owner_returns_unverified_export() {
    let (_dir, app, clock) = make();
    let owner = fintether_protocol::Principal {
        tenant_id: "default".into(),
        issuer: "https://test.invalid/identity/local".into(),
        subject: "nobody".into(),
    };
    let body = serde_json::json!({
        "device_id": "device-unprovisioned",
        "device_public_key": HASH_A,
        "owner": owner
    })
    .to_string();
    clock.0.store(50_000, std::sync::atomic::Ordering::SeqCst);
    let unprovisioned = app
        .route(
            Context::PublicTls,
            peer_at(60),
            bearer("POST", "/v1/diagnostics/device", &"z".repeat(64), &body),
        )
        .await;
    assert_eq!(unprovisioned.status(), 200, "{}", unprovisioned.body());
    provision(&app).await;
    let device = grant_device(&app, 164);
    let owner = app.state.lock().owner.clone().unwrap();
    let enrolled = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner
    });
    clock.0.store(50_950, std::sync::atomic::Ordering::SeqCst);
    let provisioned_bad = app
        .route(
            Context::PublicTls,
            peer_at(61),
            bearer(
                "POST",
                "/v1/diagnostics/device",
                &"z".repeat(64),
                &enrolled.to_string(),
            ),
        )
        .await;
    assert_eq!(provisioned_bad.status(), 200);
    assert_eq!(provisioned_bad.body(), unprovisioned.body());
}

#[tokio::test]
async fn device_diagnostics_cookie_rejection_runs_after_throttle() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 165);
    let owner = app.state.lock().owner.clone().unwrap();
    let body = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner
    })
    .to_string();
    let mut with_cookie = bearer(
        "POST",
        "/v1/diagnostics/device",
        &device.device_token,
        &body,
    );
    with_cookie
        .headers_mut()
        .insert("cookie", "fin=evil".parse().unwrap());
    let source = peer_at(62);
    clock.0.store(60_000, std::sync::atomic::Ordering::SeqCst);
    for step in 0..5i64 {
        clock
            .0
            .store(60_000 + step * 10, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            app.route(Context::PublicTls, source, with_cookie.clone())
                .await
                .status(),
            401,
            "step {step}"
        );
    }
    clock.0.store(60_050, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        app.route(Context::PublicTls, source, with_cookie.clone())
            .await
            .status(),
        429
    );
}

#[tokio::test]
async fn device_diagnostics_throttle_and_worker_isolation() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 161);
    let owner = app.state.lock().owner.clone().unwrap();
    let body = serde_json::json!({
        "device_id": device.device.device_id,
        "device_public_key": device.device.public_key_hex,
        "owner": owner
    })
    .to_string();
    let bad = bearer("POST", "/v1/diagnostics/device", &"a".repeat(64), &body);
    let source = peer_at(41);
    clock.0.store(10_000, std::sync::atomic::Ordering::SeqCst);
    for step in 0..5i64 {
        clock
            .0
            .store(10_000 + step * 10, std::sync::atomic::Ordering::SeqCst);
        let response = app.route(Context::PublicTls, source, bad.clone()).await;
        assert_eq!(response.status(), 200, "step {step}: {}", response.body());
    }
    clock.0.store(10_050, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        app.route(Context::PublicTls, source, bad.clone())
            .await
            .status(),
        429
    );
    clock.0.store(19_000, std::sync::atomic::Ordering::SeqCst);
    let (cookie, csrf) = login(&app).await;
    let held = app
        .diagnostics_jobs
        .clone()
        .acquire_many_owned(2)
        .await
        .unwrap();
    assert_eq!(
        app.route(Context::PublicTls, source, bad.clone())
            .await
            .status(),
        503
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/v1/enroll/mint",
                ORIGIN,
                &cookie,
                &[("csrf", &csrf)]
            ),
        )
        .await
        .status(),
        200
    );
    drop(held);
}
