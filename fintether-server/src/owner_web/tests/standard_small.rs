//! Small author-side Standard acceptance cases (P-2, P-3, P-6, O-1, B-2, B-4, A-3, A-7, A-13, U-5).
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::*;
use base64::Engine;
use ed25519_dalek::SigningKey;
use fintether_protocol::owner_read::{ApprovalTarget, NeedsApproval, ReadArguments, ReadCall};
use fintether_protocol::pairing::{
    pairing_code_hash, sign_key_proof, KeyProofPayload, KeyProofPurpose, PairConfirmRequest,
    PairEnrollRequest, PairPlatform,
};
use fintether_protocol::Principal;
use std::collections::BTreeMap;
use std::net::SocketAddr;

pub(super) fn json_request(
    path: &str,
    body: serde_json::Value,
    auth: Option<(&str, &str)>,
) -> Request<String> {
    let mut r = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "owner.example:8844")
        .header("content-type", "application/json");
    if let Some((cookie, csrf)) = auth {
        r = r
            .header("cookie", cookie)
            .header("origin", ORIGIN)
            .header("x-csrf-token", csrf);
    }
    r.body(body.to_string()).unwrap()
}

pub(super) fn json_bearer_request(
    path: &str,
    body: serde_json::Value,
    token: &str,
) -> Request<String> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "owner.example:8844")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(body.to_string())
        .unwrap()
}

fn enroll_body(key: &SigningKey, code: &str, now: i64) -> serde_json::Value {
    let payload = KeyProofPayload {
        purpose: KeyProofPurpose::Enroll,
        gateway_origin: ORIGIN.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        binding: BTreeMap::from([("code_hash".into(), pairing_code_hash(code).unwrap())]),
        iat: now,
    };
    serde_json::to_value(PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code.into(),
        public_key_hex: payload.public_key_hex.clone(),
        platform: PairPlatform::Desktop,
        display_name: Some("Test device".into()),
        device_key_proof: sign_key_proof(key, &payload).unwrap(),
    })
    .unwrap()
}

fn confirm_body(key: &SigningKey, id: &str, now: i64) -> serde_json::Value {
    let payload = KeyProofPayload {
        purpose: KeyProofPurpose::EnrollConfirm,
        gateway_origin: ORIGIN.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        binding: BTreeMap::from([("enrollment_id".into(), id.into())]),
        iat: now,
    };
    serde_json::to_value(PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: id.into(),
        device_key_proof: sign_key_proof(key, &payload).unwrap(),
    })
    .unwrap()
}

fn source(host: u8) -> SocketAddr {
    format!("192.0.2.{host}:43210").parse().unwrap()
}

pub(super) async fn mint_code(app: &OwnerApp, auth: &str, csrf: &str) -> String {
    let minted = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll/mint", serde_json::json!({}), Some((auth, csrf))),
        )
        .await;
    assert_eq!(
        minted.status(),
        200,
        "mint failed: {} {}",
        minted.status(),
        minted.body()
    );
    serde_json::from_str::<serde_json::Value>(minted.body()).unwrap()["one_time_code"]
        .as_str()
        .unwrap()
        .to_string()
}

fn cookie_flags(set: &str) {
    assert!(
        set.starts_with("__Host-"),
        "cookie name must use the __Host- prefix: {set}"
    );
    for flag in ["Path=/", "Secure", "HttpOnly"] {
        assert!(set.contains(flag), "missing {flag} in {set}");
    }
    assert!(
        set.contains("SameSite=Strict") || set.contains("SameSite=Lax"),
        "SameSite must be Lax or stricter: {set}"
    );
    assert!(
        !set.contains("Domain="),
        "Host-prefix cookies must omit Domain="
    );
}

fn store_mint(app: &OwnerApp, owner: &Principal, now: i64) -> String {
    app.pairing_store
        .lock()
        .mint(owner, peer().ip(), now)
        .unwrap()
        .one_time_code
}

/// P-2: reused code, expired code, or a body carrying `user_id` → 400; no binding.
#[tokio::test]
async fn p2_redeem_reused_expired_or_userid_is_400_and_does_not_bind() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let key = SigningKey::from_bytes(&[21; 32]);
    let now = clock.now() * 1000;
    let owner = app.state.lock().owner.clone().unwrap();

    let code = store_mint(&app, &owner, now);
    let first = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", enroll_body(&key, &code, now), None),
        )
        .await;
    assert_eq!(first.status(), 200, "first redeem must succeed");
    let reused = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", enroll_body(&key, &code, now), None),
        )
        .await;
    assert_eq!(reused.status(), 400, "reused code must be 400");
    assert!(app.pairing_store.lock().list(&owner).unwrap().is_empty());

    let fresh = store_mint(&app, &owner, now);
    let mut injected = enroll_body(&key, &fresh, now);
    injected["user_id"] = serde_json::json!("owner-from-body");
    let with_user = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", injected, None),
        )
        .await;
    assert_eq!(with_user.status(), 400, "body carrying user_id must be 400");
    assert!(
        app.pairing_store.lock().list(&owner).unwrap().is_empty(),
        "user_id body must not bind a device"
    );

    let expired_code = store_mint(&app, &owner, now);
    clock
        .0
        .store(clock.now() + 901, std::sync::atomic::Ordering::SeqCst);
    let later = clock.now() * 1000;
    let expired = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", enroll_body(&key, &expired_code, later), None),
        )
        .await;
    assert_eq!(expired.status(), 400, "expired code must be 400");
    assert!(app.pairing_store.lock().list(&owner).unwrap().is_empty());
}

/// P-3: failed redeems above the per-IP limit → 429; global-budget alert event emitted.
#[tokio::test]
async fn p3_failed_redeems_above_per_ip_limit_are_429_and_emit_global_budget_alert() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let key = SigningKey::from_bytes(&[22; 32]);
    let now = clock.now() * 1000;
    let bad = enroll_body(&key, "0000000000000000", now);
    for _ in 0..5 {
        assert_eq!(
            app.route(
                Context::PublicTls,
                source(1),
                json_request("/v1/enroll", bad.clone(), None),
            )
            .await
            .status(),
            400
        );
    }
    assert_eq!(
        app.route(
            Context::PublicTls,
            source(1),
            json_request("/v1/enroll", bad.clone(), None),
        )
        .await
        .status(),
        429,
        "sixth failed redeem from one IP must be 429"
    );

    // Exhaust the remaining global failed-redeem budget (100 / 15 min).
    let mut host = 2u8;
    while app.pairing_store.lock().global_alert_count().unwrap() == 0 && host < 40 {
        for _ in 0..6 {
            let _ = app
                .route(
                    Context::PublicTls,
                    source(host),
                    json_request("/v1/enroll", bad.clone(), None),
                )
                .await;
        }
        host += 1;
    }
    assert_eq!(
        app.pairing_store.lock().global_alert_count().unwrap(),
        1,
        "global_failed_redeem_budget event must be emitted"
    );
}

/// P-6: phase 1 succeeds but confirm arrives after 2 minutes → 410; code not reusable.
#[tokio::test]
async fn p6_confirm_after_two_minutes_is_410_and_code_is_not_reusable() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let (auth, csrf) = login(&app).await;
    let key = SigningKey::from_bytes(&[23; 32]);
    let now = clock.now() * 1000;
    let owner = app.state.lock().owner.clone().unwrap();
    let code = mint_code(&app, &auth, &csrf).await;
    let pending = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", enroll_body(&key, &code, now), None),
        )
        .await;
    assert_eq!(pending.status(), 200);
    let id = serde_json::from_str::<serde_json::Value>(pending.body()).unwrap()["enrollment_id"]
        .as_str()
        .unwrap()
        .to_string();
    clock
        .0
        .store(clock.now() + 121, std::sync::atomic::Ordering::SeqCst);
    let later = clock.now() * 1000;
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll/confirm", confirm_body(&key, &id, later), None),
        )
        .await
        .status(),
        410,
        "confirm after two minutes must be 410"
    );
    assert!(app.pairing_store.lock().list(&owner).unwrap().is_empty());
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", enroll_body(&key, &code, later), None),
        )
        .await
        .status(),
        400,
        "consumed pairing code must not be reusable after a late confirm"
    );
}

/// O-1: unauthenticated /mcp is 401 + resource_metadata; PRM at both well-known paths; AS metadata §3.1.
#[tokio::test]
async fn o1_unauthenticated_mcp_prm_paths_and_as_metadata_match_section_3_1() {
    let (_dir, app, _) = make();
    provision(&app).await;
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let r = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", path, ORIGIN, "", &[]),
            )
            .await;
        assert_eq!(r.status(), 200, "{path}");
        let prm: serde_json::Value = serde_json::from_str(r.body()).unwrap();
        assert_eq!(prm["resource"], format!("{ORIGIN}/mcp"));
        assert_eq!(prm["authorization_servers"], serde_json::json!([ORIGIN]));
    }
    let as_meta = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                "/.well-known/oauth-authorization-server",
                ORIGIN,
                "",
                &[],
            ),
        )
        .await;
    assert_eq!(as_meta.status(), 200);
    let metadata: serde_json::Value = serde_json::from_str(as_meta.body()).unwrap();
    assert_eq!(metadata["issuer"], ORIGIN);
    assert_eq!(
        metadata["authorization_endpoint"],
        format!("{ORIGIN}/oauth/authorize")
    );
    assert_eq!(metadata["token_endpoint"], format!("{ORIGIN}/oauth/token"));
    assert_eq!(
        metadata["response_types_supported"],
        serde_json::json!(["code"])
    );
    let grants = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grants.iter().any(|g| g == "authorization_code"));
    assert!(grants.iter().any(|g| g == "refresh_token"));
    assert!(!grants
        .iter()
        .any(|g| g.as_str() == Some("urn:ietf:params:oauth:grant-type:device_code")));
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(metadata["resource_indicators_supported"], true);
    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    assert_eq!(
        metadata["authorization_response_iss_parameter_supported"],
        true
    );
    assert_eq!(
        metadata["registration_endpoint"],
        format!("{ORIGIN}/oauth/register")
    );
    assert!(metadata.get("device_authorization_endpoint").is_none());

    let mcp = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/mcp", ORIGIN, "", &[]),
        )
        .await;
    assert_eq!(mcp.status(), 401);
    let www = mcp.headers()["www-authenticate"].to_str().unwrap();
    assert!(
        www.contains("resource_metadata"),
        "WWW-Authenticate must include resource_metadata: {www}"
    );
}

/// B-2: bootstrap via GET, cookie-only POST, or missing bearer → no enroll, no grant.
#[tokio::test]
async fn b2_bootstrap_get_cookie_only_or_missing_bearer_does_not_enroll_or_grant() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let (cookie, _) = login(&app).await;
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", "/v1/integrations/bootstrap", ORIGIN, "", &[]),
        )
        .await
        .status(),
        405,
        "GET bootstrap must be refused"
    );
    let mut cookie_only = json_request("/v1/integrations/bootstrap", serde_json::json!({}), None);
    cookie_only
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), cookie_only)
            .await
            .status(),
        401,
        "cookie-only bootstrap must be refused"
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request("/v1/integrations/bootstrap", serde_json::json!({}), None),
        )
        .await
        .status(),
        401,
        "missing bearer must be refused"
    );
    assert!(app.pairing_store.lock().list(&owner).unwrap().is_empty());
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .is_empty());
}

/// B-4: proof obtained under owner A's nonce, submitted with owner B's token → rejected.
#[tokio::test]
async fn b4_bootstrap_proof_under_owner_a_nonce_rejected_with_owner_b_token() {
    use super::owner_app::{allowlist, api_req, bootstrap_body, nonce};
    let (dir, old, clock) = make();
    drop(old);
    allowlist(dir.path());
    let app = OwnerApp::open_with_clock(
        dir.path().join("auth/owner.sqlite3"),
        ORIGIN,
        SETUP,
        clock.clone(),
    )
    .unwrap();
    provision(&app).await;
    let (auth, _) = login(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    const CLIENT: &str = "https://owner-app.invalid/owner.json";
    const REDIRECT: &str = "https://owner-app.invalid/callback";
    app.pairing_store.lock().register_oauth_client(&owner, serde_json::from_value(serde_json::json!({"client_id":CLIENT,"client_name":"reference owner","redirect_uris":[REDIRECT]})).unwrap()).unwrap();
    let bearer_a = super::owner_app::access(&app, &auth).await;
    let n = nonce(&app, &bearer_a).await;
    let proof = bootstrap_body(&app, &n, None);
    let owner_a = app.state.lock().owner.clone().unwrap();
    let mut owner_b = owner_a.clone();
    owner_b.subject = "owner-b".into();
    let (session_b, _) = app
        .state
        .lock()
        .sessions
        .issue(owner_b.clone(), clock.now())
        .unwrap();
    app.state.lock().owner = Some(owner_b.clone());
    app.test_put_owner_access(
        "owner-b-access-token",
        session_b,
        owner_b.clone(),
        CLIENT.into(),
        clock.now(),
    );
    let rejected = app
        .route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", "owner-b-access-token", proof),
        )
        .await;
    assert!(
        matches!(rejected.status().as_u16(), 401 | 403),
        "A-nonce + B-token must be rejected, got {}",
        rejected.status()
    );
    assert!(!rejected.body().contains("grant_id"));
    app.state.lock().owner = Some(owner_a.clone());
    assert!(app.pairing_store.lock().list(&owner_a).unwrap().is_empty());
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner_a)
        .unwrap()
        .is_empty());
    assert!(app.pairing_store.lock().list(&owner_b).unwrap().is_empty());
}

pub(super) fn pause_for(
    app: &OwnerApp,
    owner: &Principal,
    token: &str,
    device: &str,
    client_id: &str,
    now: i64,
) -> crate::pairing_store::ApprovalRecord {
    let key_id = app.signer.signing_key_id().to_owned();
    pause_for_key(app, owner, token, device, client_id, &key_id, now)
}

pub(super) fn pause_for_key(
    app: &OwnerApp,
    owner: &Principal,
    token: &str,
    device: &str,
    client_id: &str,
    gateway_signing_key_id: &str,
    now: i64,
) -> crate::pairing_store::ApprovalRecord {
    let args = ReadArguments {
        content: None,
        path: "owned.txt".into(),
        ..Default::default()
    };
    let call = ReadCall {
        call_id: uuid::Uuid::new_v4().to_string(),
        client_id: client_id.into(),
        grant_id: app
            .pairing_store
            .lock()
            .list_grants(owner)
            .unwrap()
            .iter()
            .find(|g| g.client_id == client_id)
            .unwrap()
            .grant_id
            .clone(),
        device_id: device.into(),
        tool: "fs_read".into(),
        args_digest: ReadCall::args_digest(&args).unwrap(),
        arguments: args,
        intent: fintether_protocol::tool::ToolIntent::Read,
        expires_at: now + 10_000,
    };
    let need = NeedsApproval {
        request_id: ulid::Ulid::new().to_string(),
        device_id: device.into(),
        call_id: call.call_id.clone(),
        tool: call.tool.clone(),
        intent: call.intent,
        args_digest: call.args_digest.clone(),
        policy_version: "sha256:fixture-policy:builtin-fs-read-v1".into(),
        summary: "read <owned.txt>".into(),
        target: ApprovalTarget {
            kind: "path".into(),
            value: "owned.txt".into(),
        },
        long_running: false,
        expires_at: now + 600_000,
        nonce: hex::encode(rand::random::<[u8; 16]>()),
    };
    let key = app
        .pairing_store
        .lock()
        .list(owner)
        .unwrap()
        .iter()
        .find(|d| d.device_id == device)
        .unwrap()
        .public_key_hex
        .clone();
    app.pairing_store
        .lock()
        .pause_approval(
            owner,
            token,
            call,
            need,
            crate::pairing_store::ApprovalKeys {
                device_key: key,
                gateway_signing_key_id: gateway_signing_key_id.into(),
            },
            now,
        )
        .unwrap()
}

pub(super) fn mcp_call(token: &str, name: &str, arguments: serde_json::Value) -> Request<String> {
    let mut r = req("POST", "/mcp", ORIGIN, "", &[]);
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    r.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    *r.body_mut() = serde_json::json!({"jsonrpc":"2.0","id":"t","method":"tools/call","params":{"name":name,"arguments":arguments}})
        .to_string();
    r
}

pub(super) fn mcp_text(body: &str) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

/// A-3: decision after expires_at → timed_out, 410, no execution.
#[tokio::test]
async fn a3_decision_after_expires_at_is_timed_out_410_and_does_not_execute() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 31);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let record = pause_for(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        "https://reference.example/client.json",
        1_000_000,
    );
    clock.0.store(1601, std::sync::atomic::Ordering::SeqCst);
    let (cookie, csrf) = login(&app).await;
    let decision = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                &format!("/v1/approvals/{}/decision", record.needs.request_id),
                serde_json::json!({
                    "request_id": record.needs.request_id,
                    "args_digest": record.needs.args_digest,
                    "decision": "approve"
                }),
                Some((&cookie, &csrf)),
            ),
        )
        .await;
    assert_eq!(decision.status(), 410, "late decision must be 410");
    let detail = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/v1/approvals/{}", record.needs.request_id),
                ORIGIN,
                &cookie,
                &[],
            ),
        )
        .await;
    assert_eq!(detail.status(), 200);
    let body: serde_json::Value = serde_json::from_str(detail.body()).unwrap();
    assert_eq!(body["state"], "expired");
    assert!(body.get("result").map(|v| v.is_null()).unwrap_or(true));
    let poll = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_call(
                &token,
                "get_task",
                serde_json::json!({"request_id": record.needs.request_id}),
            ),
        )
        .await;
    assert_eq!(poll.status(), 200);
    let task = mcp_text(poll.body());
    assert!(
        task["state"] == "timed_out"
            || task["error_code"] == "timed_out"
            || task["state"] == "expired",
        "get_task after expiry must report timed_out, got {task}"
    );
}

pub(super) const OWNER_APP: &str = "https://owner-app.invalid/owner.json";
const OWNER_APP_REDIRECT: &str = "https://owner-app.invalid/callback";
const OWNER_APP_MCP: &str = "https://owner-app.invalid/mcp.json";

pub(super) fn session_id(cookie: &str) -> String {
    cookie
        .split_once('=')
        .map(|(_, v)| v.to_string())
        .expect("session cookie")
}

pub(super) fn decision_body(
    record: &crate::pairing_store::ApprovalRecord,
    assertion: Option<String>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "request_id": record.needs.request_id,
        "args_digest": record.needs.args_digest,
        "decision": "approve",
    });
    if let Some(assertion) = assertion {
        body["assertion"] = serde_json::Value::String(assertion);
    }
    body
}

pub(super) fn bind_approver(
    app: &OwnerApp,
    owner: &Principal,
    cookie: &str,
    now: i64,
    keys: &[jsonwebtoken::jwk::Jwk],
) {
    let (identity, _) = super::super::approver_identity::identity_for(keys, &owner.issuer);
    app.test_set_approver(std::sync::Arc::new(identity));
    app.test_register_owner_app(OWNER_APP, OWNER_APP_REDIRECT, OWNER_APP_MCP);
    app.test_put_owner_approve_access(
        "owner-approve-token",
        session_id(cookie),
        owner.clone(),
        OWNER_APP.into(),
        now,
    );
}

/// A-7: integrator assertion with a wrong aud/azp, different sub, missing or
/// stale auth_time, bad signature, or unknown kid is 401/403. A fresh, correctly
/// bound assertion is approved. Session+assertion is refused.
#[tokio::test]
async fn a7_integrator_assertion_with_wrong_aud_azp_sub_or_missing_auth_time_is_rejected() {
    use super::super::approver_identity::{sign, test_ed25519, TestClaims};
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 32);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let record = pause_for(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        "https://reference.example/client.json",
        1_000_000,
    );
    let (cookie, csrf) = login(&app).await;
    let key = test_ed25519("kid-a7");
    let other = test_ed25519("kid-other");
    let spoof = test_ed25519("kid-a7"); // same kid, different key
    bind_approver(&app, &owner, &cookie, 1_000, std::slice::from_ref(&key.jwk));
    let now = 1_000i64;
    let good = TestClaims {
        iss: &owner.issuer,
        sub: &owner.subject,
        aud: OWNER_APP,
        azp: OWNER_APP,
        exp: now + 3_600,
        auth_time: Some(now),
    };
    let path = format!("/v1/approvals/{}/decision", record.needs.request_id);

    let session_with_assertion = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                &path,
                decision_body(&record, Some(sign(&key, &good))),
                Some((&cookie, &csrf)),
            ),
        )
        .await;
    assert!(
        matches!(session_with_assertion.status().as_u16(), 401 | 403),
        "session path must reject an assertion, got {}",
        session_with_assertion.status()
    );

    app.test_put_owner_access(
        "owner-enroll-token",
        session_id(&cookie),
        owner.clone(),
        OWNER_APP.into(),
        now,
    );
    let enroll = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                &path,
                decision_body(&record, Some(sign(&key, &good))),
                "owner-enroll-token",
            ),
        )
        .await;
    assert_eq!(
        enroll.status().as_u16(),
        403,
        "owner.enroll token must not approve, got {}",
        enroll.status()
    );

    let missing = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(&path, decision_body(&record, None), "owner-approve-token"),
        )
        .await;
    assert!(
        matches!(missing.status().as_u16(), 401 | 403),
        "missing assertion must be 401/403, got {}",
        missing.status()
    );

    let mut cases: Vec<(&str, String)> = vec![
        (
            "wrong aud",
            sign(
                &key,
                &TestClaims {
                    iss: &owner.issuer,
                    sub: &owner.subject,
                    aud: "https://other.invalid/owner.json",
                    azp: OWNER_APP,
                    exp: now + 3_600,
                    auth_time: Some(now),
                },
            ),
        ),
        (
            "wrong azp",
            sign(
                &key,
                &TestClaims {
                    iss: &owner.issuer,
                    sub: &owner.subject,
                    aud: OWNER_APP,
                    azp: "https://other.invalid/owner.json",
                    exp: now + 3_600,
                    auth_time: Some(now),
                },
            ),
        ),
        (
            "sub mismatch",
            sign(
                &key,
                &TestClaims {
                    iss: &owner.issuer,
                    sub: "other-subject",
                    aud: OWNER_APP,
                    azp: OWNER_APP,
                    exp: now + 3_600,
                    auth_time: Some(now),
                },
            ),
        ),
        (
            "missing auth_time",
            sign(
                &key,
                &TestClaims {
                    iss: &owner.issuer,
                    sub: &owner.subject,
                    aud: OWNER_APP,
                    azp: OWNER_APP,
                    exp: now + 3_600,
                    auth_time: None,
                },
            ),
        ),
        (
            "stale auth_time",
            sign(
                &key,
                &TestClaims {
                    iss: &owner.issuer,
                    sub: &owner.subject,
                    aud: OWNER_APP,
                    azp: OWNER_APP,
                    exp: now + 3_600,
                    auth_time: Some(now - 901),
                },
            ),
        ),
        ("bad signature", sign(&spoof, &good)),
        (
            "unknown kid",
            sign(&other, &good), // other has kid-other, JWKS only has kid-a7
        ),
    ];
    // HS256 / none: encode with a secret and a kid; must be refused.
    {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let mut hs = Header::new(Algorithm::HS256);
        hs.kid = Some("kid-a7".into());
        cases.push((
            "hs256",
            encode(
                &hs,
                &good,
                &EncodingKey::from_secret(b"not-a-real-secret-at-all!!"),
            )
            .unwrap(),
        ));
    }
    for (label, assertion) in cases {
        let response = app
            .route(
                Context::PublicTls,
                peer(),
                json_bearer_request(
                    &path,
                    decision_body(&record, Some(assertion)),
                    "owner-approve-token",
                ),
            )
            .await;
        assert!(
            matches!(response.status().as_u16(), 401 | 403),
            "{label} must be 401/403, got {} {}",
            response.status(),
            response.body()
        );
    }

    let ok = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                &path,
                decision_body(&record, Some(sign(&key, &good))),
                "owner-approve-token",
            ),
        )
        .await;
    assert_eq!(
        ok.status().as_u16(),
        200,
        "fresh bound assertion must be approved, got {} {}",
        ok.status(),
        ok.body()
    );
    let body: serde_json::Value = serde_json::from_str(ok.body()).unwrap();
    assert_eq!(body["state"], "approved");
}

/// A-7 default: with no integrator issuer configured, any assertion is refused
/// and the local session decision path is unchanged.
#[tokio::test]
async fn a7_assertion_without_configured_issuer_is_rejected_and_session_path_still_works() {
    use super::super::approver_identity::{sign, test_ed25519, TestClaims};
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 35);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let record = pause_for(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        "https://reference.example/client.json",
        1_000_000,
    );
    let (cookie, csrf) = login(&app).await;
    let key = test_ed25519("kid-a7");
    // Register the client and approve token, but do not configure an issuer.
    app.test_register_owner_app(OWNER_APP, OWNER_APP_REDIRECT, OWNER_APP_MCP);
    app.test_put_owner_approve_access(
        "owner-approve-token",
        session_id(&cookie),
        owner.clone(),
        OWNER_APP.into(),
        1_000,
    );
    let assertion = sign(
        &key,
        &TestClaims {
            iss: &owner.issuer,
            sub: &owner.subject,
            aud: OWNER_APP,
            azp: OWNER_APP,
            exp: 4_600,
            auth_time: Some(1_000),
        },
    );
    let path = format!("/v1/approvals/{}/decision", record.needs.request_id);
    let rejected = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                &path,
                decision_body(&record, Some(assertion)),
                "owner-approve-token",
            ),
        )
        .await;
    assert!(
        matches!(rejected.status().as_u16(), 401 | 403),
        "no configured issuer must refuse the assertion, got {}",
        rejected.status()
    );
    let ok = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(&path, decision_body(&record, None), Some((&cookie, &csrf))),
        )
        .await;
    assert_eq!(
        ok.status().as_u16(),
        200,
        "local session path must still work, got {} {}",
        ok.status(),
        ok.body()
    );
}

pub(super) fn register_and_token(
    store: &mut crate::pairing_store::PairingStore,
    owner: &Principal,
    device: &str,
    client_id: &str,
    redirect: &str,
    now: i64,
) -> String {
    use sha2::Digest;
    store
        .register_oauth_client(
            owner,
            crate::pairing_store::ClientRegistration {
                client_id: client_id.into(),
                client_name: "Other client".into(),
                redirect_uris: vec![redirect.into()],
            },
        )
        .unwrap();
    let request = crate::pairing_store::AuthorizeRequest {
        response_type: "code".into(),
        client_id: client_id.into(),
        redirect_uri: redirect.into(),
        resource: format!("{ORIGIN}/mcp"),
        scope: "fintether.device".into(),
        code_challenge: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest("w".repeat(64))),
        code_challenge_method: "S256".into(),
        state: "other-client-state".into(),
    };
    let pending = store
        .begin_oauth(owner, "fixture-owner-session-b", request, now)
        .unwrap();
    let location = store
        .consent_oauth(
            owner,
            crate::pairing_store::ConsentDecision {
                session_id: "fixture-owner-session-b".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: device.into(),
                scope: vec!["fs_read".into()],
            },
            now,
        )
        .unwrap();
    let u = url::Url::parse(&location).unwrap();
    let code = u
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    store
        .token_oauth(
            owner,
            crate::pairing_store::TokenRequest::Code {
                client_id: client_id.into(),
                redirect_uri: redirect.into(),
                resource: format!("{ORIGIN}/mcp"),
                code,
                verifier: "w".repeat(64),
            },
            now,
        )
        .unwrap()
        .access_token
}

/// A-13: client 2 of the same owner polls client 1's task via get_task → not_found.
#[tokio::test]
async fn a13_peer_client_get_task_of_another_clients_call_is_not_found() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let one = grant_device(&app, 33);
    let two = grant_device(&app, 34);
    let owner = app.state.lock().owner.clone().unwrap();
    let token1 = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &one.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let token2 = {
        let mut s = app.pairing_store.lock();
        register_and_token(
            &mut s,
            &owner,
            &two.device.device_id,
            "https://other.example/client.json",
            "http://127.0.0.1:23457/callback",
            1_000_000,
        )
    };
    let record = pause_for(
        &app,
        &owner,
        &token1,
        &one.device.device_id,
        "https://reference.example/client.json",
        1_000_000,
    );
    let poll = app
        .route(
            Context::PublicTls,
            peer(),
            mcp_call(
                &token2,
                "get_task",
                serde_json::json!({"request_id": record.needs.request_id}),
            ),
        )
        .await;
    assert_eq!(poll.status(), 200);
    let task = mcp_text(poll.body());
    assert_eq!(task["error_code"], "not_found", "got {task}");
}

/// U-5: login and owner cookies are __Host-, Secure, HttpOnly, SameSite ≥ Lax.
#[tokio::test]
async fn u5_owner_and_login_cookies_are_host_prefix_secure_httponly_samesite_lax_or_stricter() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/login", ORIGIN, "", &[]),
        )
        .await;
    let login_set = page
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("__Host-ft_login="))
        .expect("login cookie");
    cookie_flags(login_set);
    let (auth, _) = login(&app).await;
    assert!(auth.starts_with("__Host-ft_owner="));
    // Re-login to capture the Set-Cookie that minted the owner session.
    let pre = cookie(&page, LOGIN_COOKIE);
    let csrf = hidden(page.body(), "csrf");
    let posted = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/owner/login",
                ORIGIN,
                &pre,
                &[("csrf", &csrf), ("password", PASSWORD)],
            ),
        )
        .await;
    let owner_set = posted
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("__Host-ft_owner="))
        .expect("owner cookie");
    cookie_flags(owner_set);
}

/// US-AC-3 (design L970): switching the integrator to an external IdP never
/// silently rewrites enrolled owner identity or adopts existing devices.
#[tokio::test]
async fn us_ac3_external_idp_config_does_not_rewrite_owner_or_adopt_devices() {
    use super::super::approver_identity::{sign, test_ed25519, TestClaims};
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 36);
    let owner = app.state.lock().owner.clone().unwrap();
    let device_id = device.device.device_id.clone();
    let before = owner.clone();
    let listed = app.pairing_store.lock().list(&owner).unwrap();
    assert!(
        listed.iter().any(|d| d.device_id == device_id),
        "device must belong to the enrolled owner before the IdP switch"
    );

    const EXTERNAL: &str = "https://external-idp.example";
    let key = test_ed25519("kid-usac3");
    let (identity, _) =
        super::super::approver_identity::identity_for(std::slice::from_ref(&key.jwk), EXTERNAL);
    app.test_set_approver(std::sync::Arc::new(identity));
    app.test_register_owner_app(OWNER_APP, OWNER_APP_REDIRECT, OWNER_APP_MCP);

    let after = app.state.lock().owner.clone().unwrap();
    assert_eq!(
        after, before,
        "configuring an external issuer must not mutate the enrolled owner"
    );
    let listed = app.pairing_store.lock().list(&after).unwrap();
    assert!(
        listed.iter().any(|d| d.device_id == device_id),
        "devices stay bound to the original owner after the issuer config change"
    );
    // A foreign principal must not see or adopt those devices.
    let mut foreign = before.clone();
    foreign.issuer = EXTERNAL.into();
    foreign.subject = "external-subject".into();
    assert!(
        app.pairing_store.lock().list(&foreign).unwrap().is_empty(),
        "an external IdP principal must not adopt existing devices"
    );

    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let record = pause_for(
        &app,
        &owner,
        &token,
        &device_id,
        "https://reference.example/client.json",
        1_000_000,
    );
    let (cookie, _) = login(&app).await;
    app.test_put_owner_approve_access(
        "owner-approve-token",
        session_id(&cookie),
        owner.clone(),
        OWNER_APP.into(),
        1_000,
    );
    let path = format!("/v1/approvals/{}/decision", record.needs.request_id);
    // A correctly-signed assertion from the new issuer, even with the enrolled
    // subject, must not authorize as the local owner or rewrite ownership.
    let assertion = sign(
        &key,
        &TestClaims {
            iss: EXTERNAL,
            sub: &owner.subject,
            aud: OWNER_APP,
            azp: OWNER_APP,
            exp: 4_600,
            auth_time: Some(1_000),
        },
    );
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                &path,
                decision_body(&record, Some(assertion)),
                "owner-approve-token",
            ),
        )
        .await;
    assert!(
        matches!(response.status().as_u16(), 401 | 403),
        "foreign-iss assertion must not approve, got {} {}",
        response.status(),
        response.body()
    );
    let still = app.state.lock().owner.clone().unwrap();
    assert_eq!(
        still, before,
        "a foreign assertion must not rewrite enrolled ownership"
    );
    assert!(app
        .pairing_store
        .lock()
        .list(&still)
        .unwrap()
        .iter()
        .any(|d| d.device_id == device_id));
}
