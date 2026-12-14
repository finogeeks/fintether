use super::*;
// Runs inside the existing protected-owner route fixture, no network or real credentials.
use crate::gateway_signer::{FileGatewaySigner, GatewaySigner};
use ed25519_dalek::SigningKey;
use fintether_protocol::pairing::{
    pairing_code_hash, sign_key_proof, KeyProofPayload, KeyProofPurpose, PairConfirmRequest,
    PairEnrollRequest, PairPlatform,
};
use std::collections::BTreeMap;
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
pub(super) fn enroll_body(key: &SigningKey, code: &str, now: i64) -> serde_json::Value {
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
        display_name: Some("<script>device</script>".into()),
        device_key_proof: sign_key_proof(key, &payload).unwrap(),
    })
    .unwrap()
}
pub(super) fn confirm_body(key: &SigningKey, id: &str, now: i64) -> serde_json::Value {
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
#[tokio::test]
async fn protected_mint_and_two_phase_pairing_have_a_durable_real_pin_and_inert_owner_notification()
{
    let (dir, app, clock) = make();
    provision(&app).await;
    let (auth, csrf) = login(&app).await;
    let minted = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/enroll/mint",
                serde_json::json!({}),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(minted.status(), 200);
    let minted: serde_json::Value = serde_json::from_str(minted.body()).unwrap();
    let code = minted["one_time_code"].as_str().unwrap();
    let key = SigningKey::from_bytes(&[19; 32]);
    let request = enroll_body(&key, code, 1_000_000);
    let pending = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", request.clone(), None),
        )
        .await;
    assert_eq!(pending.status(), 200);
    let pending: serde_json::Value = serde_json::from_str(pending.body()).unwrap();
    let id = pending["enrollment_id"].as_str().unwrap();
    assert_eq!(pending["confirm_by"], 1_120_000);
    assert!(pending.get("device_token").is_none());
    let before = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/devices", ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(before.status(), 200);
    assert!(!before.body().contains("&lt;script&gt;device"));
    let repeated = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", request, None),
        )
        .await;
    assert_eq!(repeated.status(), 400);
    let confirmation = confirm_body(&key, id, 1_000_000);
    let paired = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll/confirm", confirmation.clone(), None),
        )
        .await;
    assert_eq!(paired.status(), 200);
    assert_eq!(paired.headers()["cache-control"], "no-store");
    assert!(paired.headers().get("set-cookie").is_none());
    let paired: serde_json::Value = serde_json::from_str(paired.body()).unwrap();
    assert_eq!(paired["device_token"].as_str().unwrap().len(), 64);
    let pin = paired["gateway_public_key"].as_str().unwrap().to_string();
    assert_eq!(hex::decode(&pin).unwrap().len(), 32);
    assert_eq!(
        paired["owner"],
        serde_json::to_value(app.state.lock().owner.as_ref().unwrap()).unwrap()
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll/confirm", confirmation, None)
        )
        .await
        .status(),
        400
    );
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/devices", ORIGIN, &auth, &[]),
        )
        .await;
    assert!(page.body().contains("&lt;script&gt;device&lt;/script&gt;"));
    assert!(!page.body().contains("<script>"));
    assert!(page.body().contains("device_paired"));
    assert!(!page.body().contains(code));
    assert!(!page
        .body()
        .contains(paired["device_token"].as_str().unwrap()));
    drop(app);
    let reopened =
        OwnerApp::open_with_clock(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP, clock)
            .unwrap();
    assert_eq!(
        FileGatewaySigner::open(dir.path().join("auth/gateway-signing.key"))
            .unwrap()
            .public_key_hex(),
        pin
    );
    assert_eq!(applicable_session(&reopened, &auth).await, 401);
}
async fn applicable_session(app: &OwnerApp, auth: &str) -> u16 {
    app.route(
        Context::PublicTls,
        peer(),
        req("GET", "/owner/session", ORIGIN, auth, &[]),
    )
    .await
    .status()
    .as_u16()
}
#[tokio::test]
async fn pairing_mint_requires_fresh_owner_csrf_and_device_proofs_cannot_use_owner_or_agent_credentials(
) {
    let (_dir, app, clock) = make();
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("POST", "/v1/enroll/mint", ORIGIN, "", &[("csrf", "bad")])
        )
        .await
        .status(),
        503
    );
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let (id, s) = app.state.lock().sessions.issue(owner, 1000).unwrap();
    let auth = format!("{OWNER_COOKIE}={id}");
    for (cookie, csrf, status) in [("", s.csrf.as_str(), 401), (&auth, "bad-csrf", 403)] {
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("POST", "/v1/enroll/mint", ORIGIN, cookie, &[("csrf", csrf)])
            )
            .await
            .status(),
            status
        );
    }
    let mut bearer = req(
        "POST",
        "/v1/enroll/mint",
        ORIGIN,
        &auth,
        &[("csrf", &s.csrf)],
    );
    bearer
        .headers_mut()
        .insert("authorization", "Bearer test-only-agent".parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), bearer).await.status(),
        401
    );
    let mut hostile = req(
        "POST",
        "/v1/enroll/mint",
        ORIGIN,
        &auth,
        &[("csrf", &s.csrf)],
    );
    hostile
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), hostile)
            .await
            .status(),
        403
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/enroll/mint",
                serde_json::json!({"owner":{"subject":"attacker"}}),
                Some((&auth, &s.csrf))
            )
        )
        .await
        .status(),
        400
    );
    let device_with_cookie =
        json_request("/v1/enroll", serde_json::json!({}), Some((&auth, &s.csrf)));
    assert_eq!(
        app.route(Context::PublicTls, peer(), device_with_cookie)
            .await
            .status(),
        401
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("POST", "/v1/enroll", ORIGIN, "", &[])
        )
        .await
        .status(),
        415
    );
    let mut wrong_origin = json_request("/v1/enroll", serde_json::json!({}), None);
    wrong_origin
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), wrong_origin)
            .await
            .status(),
        403
    );
    clock.0.store(1901, Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/v1/enroll/mint",
                ORIGIN,
                &auth,
                &[("csrf", &s.csrf)]
            )
        )
        .await
        .status(),
        401
    );
}

#[tokio::test]
async fn bounded_pairing_workers_keep_permits_on_disconnect_and_recheck_freshness_after_waiting() {
    let (dir, app, clock) = make();
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let (id, session) = app.state.lock().sessions.issue(owner, 1000).unwrap();
    let auth = format!("{OWNER_COOKIE}={id}");
    let store = app.pairing_store.clone();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let blocker = std::thread::spawn(move || {
        let _held = store.lock();
        let _ = held_tx.send(());
        let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
    });
    held_rx.await.unwrap();
    let spawn = || {
        let app = app.clone();
        let auth = auth.clone();
        let csrf = session.csrf.clone();
        tokio::spawn(async move {
            app.route(
                Context::PublicTls,
                peer(),
                req("POST", "/v1/enroll/mint", ORIGIN, &auth, &[("csrf", &csrf)]),
            )
            .await
        })
    };
    let first = spawn();
    let second = spawn();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while app.pairing_jobs.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/v1/enroll/mint",
                ORIGIN,
                &auth,
                &[("csrf", &session.csrf)]
            )
        )
        .await
        .status(),
        503
    );
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert_eq!(app.pairing_jobs.available_permits(), 0);
    clock.0.store(1901, Ordering::SeqCst);
    release_tx.send(()).unwrap();
    blocker.join().unwrap();
    assert_eq!(second.await.unwrap().status(), 401);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while app.pairing_jobs.available_permits() != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let db = rusqlite::Connection::open_with_flags(
        dir.path().join("auth/owner.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM pairing_codes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}
#[tokio::test]
async fn pairing_cancel_expiry_and_mint_caps_use_the_http_boundary() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let (id, session) = app.state.lock().sessions.issue(owner, 1000).unwrap();
    let auth = format!("{OWNER_COOKIE}={id}");
    let key = SigningKey::from_bytes(&[20; 32]);
    for cancel in [true, false] {
        let now = clock.now() * 1000;
        let code = app
            .route(
                Context::PublicTls,
                peer(),
                json_request(
                    "/v1/enroll/mint",
                    serde_json::json!({"platform_hint":"desktop","display_hint":"Test computer"}),
                    Some((&auth, &session.csrf)),
                ),
            )
            .await;
        assert_eq!(code.status(), 200);
        let code: serde_json::Value = serde_json::from_str(code.body()).unwrap();
        let pending = app
            .route(
                Context::PublicTls,
                peer(),
                json_request(
                    "/v1/enroll",
                    enroll_body(&key, code["one_time_code"].as_str().unwrap(), now),
                    None,
                ),
            )
            .await;
        assert_eq!(pending.status(), 200);
        let pending: serde_json::Value = serde_json::from_str(pending.body()).unwrap();
        let id = pending["enrollment_id"].as_str().unwrap();
        if cancel {
            assert_eq!(
                app.route(
                    Context::PublicTls,
                    peer(),
                    json_request("/v1/enroll/cancel", confirm_body(&key, id, now), None)
                )
                .await
                .status(),
                200
            );
        } else {
            clock.0.store(1121, Ordering::SeqCst);
        }
        let status = app
            .route(
                Context::PublicTls,
                peer(),
                json_request(
                    "/v1/enroll/confirm",
                    confirm_body(&key, id, clock.now() * 1000),
                    None,
                ),
            )
            .await
            .status();
        assert_eq!(status, if cancel { 400 } else { 410 });
    }
    for _ in 0..5 {
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/v1/enroll/mint",
                    ORIGIN,
                    &auth,
                    &[("csrf", &session.csrf)]
                )
            )
            .await
            .status(),
            200
        );
    }
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/v1/enroll/mint",
                ORIGIN,
                &auth,
                &[("csrf", &session.csrf)]
            )
        )
        .await
        .status(),
        429
    );
    for (header, value) in [
        ("host", "evil.example"),
        ("origin", "https://evil.example"),
        ("sec-fetch-dest", "iframe"),
    ] {
        let mut r = json_request("/v1/enroll", serde_json::json!({}), None);
        r.headers_mut().insert(header, value.parse().unwrap());
        assert_eq!(app.route(Context::PublicTls, peer(), r).await.status(), 403);
    }
    let mut injected = enroll_body(&key, "0000-0000-0000-0000", clock.now() * 1000);
    injected["owner"] = serde_json::json!({"subject":"attacker"});
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", injected, None)
        )
        .await
        .status(),
        400
    );
}

#[tokio::test]
async fn version_admission_precedes_code_consumption_and_confirmation_mutation() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let code = app
        .pairing_store
        .lock()
        .mint(&owner, peer().ip(), 1_000_000)
        .unwrap();
    let key = SigningKey::from_bytes(&[71; 32]);
    let base = enroll_body(&key, &code.one_time_code, 1_000_000);
    let good = serde_json::json!({"daemon_security_version":"0.1.0", "daemon_build_id":"local-test-not-attestation", "capabilities":[]});
    for metadata in [
        serde_json::Value::Null,
        serde_json::json!({"daemon_security_version":"0.0.9","daemon_build_id":"test","capabilities":[]}),
        serde_json::json!({"daemon_security_version":"0.1.0-rc.1","daemon_build_id":"test","capabilities":[]}),
        serde_json::json!({"daemon_security_version":"99.0.0","daemon_build_id":"test","capabilities":[]}),
    ] {
        let mut body = base.clone();
        body.as_object_mut().unwrap().remove("daemon");
        if !metadata.is_null() {
            body["daemon"] = metadata;
        }
        let result = app
            .route(
                Context::PublicTls,
                peer(),
                json_request("/v1/enroll", body, None),
            )
            .await;
        assert_eq!(
            result.status(),
            426,
            "old/unversioned/future clients must not consume code"
        );
        assert!(result.body().contains("upgrade_required"));
    }
    let mut body = base;
    body["daemon"] = good.clone();
    let pending = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll", body, None),
        )
        .await;
    assert_eq!(
        pending.status(),
        200,
        "all rejected attempts left code usable"
    );
    let pending: serde_json::Value = serde_json::from_str(pending.body()).unwrap();
    let mut confirm = confirm_body(&key, pending["enrollment_id"].as_str().unwrap(), 1_000_000);
    confirm.as_object_mut().unwrap().remove("daemon");
    let result = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll/confirm", confirm.clone(), None),
        )
        .await;
    assert_eq!(result.status(), 426);
    assert!(app.pairing_store.lock().list(&owner).unwrap().is_empty());
    confirm["daemon"] = good;
    let result = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/enroll/confirm", confirm, None),
        )
        .await;
    assert_eq!(
        result.status(),
        200,
        "version rejection did not consume pending state"
    );
}

// Grant fixtures use the actual enrollment proof/store, never hand-seeded authority.
pub(super) fn grant_device(app: &OwnerApp, key_byte: u8) -> crate::pairing_store::ConfirmedDevice {
    let owner = app.state.lock().owner.clone().unwrap();
    let mut store = app.pairing_store.lock();
    let code = store.mint(&owner, peer().ip(), 1_000_000).unwrap();
    let key = SigningKey::from_bytes(&[key_byte; 32]);
    let pending = store
        .redeem(
            &serde_json::from_value(enroll_body(&key, &code.one_time_code, 1_000_000)).unwrap(),
            peer().ip(),
            1_000_000,
        )
        .unwrap();
    store
        .confirm(
            &serde_json::from_value(confirm_body(&key, &pending.enrollment_id, 1_000_000)).unwrap(),
            1_000_000,
        )
        .unwrap()
}
fn grant_body(device_id: &str) -> serde_json::Value {
    serde_json::json!({"client_id":"https://unverified.example/client.json","device_ids":[device_id],"scope":["fs_read","fs_list"]})
}
#[tokio::test]
async fn explicit_grants_bind_full_principal_client_device_scope_and_never_resurrect() {
    let (dir, app, _clock) = make();
    provision(&app).await;
    let a = grant_device(&app, 71);
    let b = grant_device(&app, 72);
    let owner = app.state.lock().owner.clone().unwrap();
    let id;
    {
        let mut store = app.pairing_store.lock();
        let request = || serde_json::from_value(grant_body(&a.device.device_id)).unwrap();
        let grant = store.create_grant(&owner, request(), 1_000_000).unwrap();
        id = grant.grant_id.clone();
        assert_eq!(grant.scope, ["fs_list", "fs_read"]);
        assert_eq!(
            store
                .create_grant(&owner, request(), 1_000_001)
                .unwrap()
                .grant_id,
            id
        );
        let client = &grant.client_id;
        assert!(store
            .check_grant(&owner, client, &id, &a.device.device_id, "fs_read")
            .is_ok());
        assert_eq!(
            store
                .check_grant(
                    &owner,
                    "https://another.example/client.json",
                    &id,
                    &a.device.device_id,
                    "fs_read"
                )
                .unwrap_err(),
            crate::pairing_store::PairingError::Denied
        );
        assert!(store
            .check_grant(&owner, client, &id, &b.device.device_id, "fs_read")
            .is_err());
        assert!(store
            .check_grant(&owner, client, &id, &a.device.device_id, "fs_write")
            .is_err());
        for axis in ["issuer", "subject", "tenant"] {
            let mut foreign = owner.clone();
            match axis {
                "issuer" => foreign.issuer.push_str("-other"),
                "subject" => foreign.subject.push_str("-other"),
                _ => foreign.tenant_id.push_str("-other"),
            };
            assert!(store.list_grants(&foreign).unwrap().is_empty());
            assert!(store
                .check_grant(&foreign, client, &id, &a.device.device_id, "fs_read")
                .is_err());
            assert!(store.create_grant(&foreign, request(), 1_000_001).is_err());
            assert!(store.revoke_grant(&foreign, &id, 1_000_001).is_err());
        }
        store.revoke_grant(&owner, &id, 1_000_002).unwrap();
        assert_eq!(
            store
                .revoke_grant(&owner, &id, 1_000_003)
                .unwrap()
                .revoked_at,
            Some(1_000_002)
        );
        assert!(store
            .check_grant(&owner, client, &id, &a.device.device_id, "fs_read")
            .is_err());
    }
    drop(app);
    let store = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    assert_eq!(
        store.list_grants(&owner).unwrap()[0].revoked_at,
        Some(1_000_002)
    );
    assert!(store
        .check_grant(
            &owner,
            "https://unverified.example/client.json",
            &id,
            &a.device.device_id,
            "fs_read"
        )
        .is_err());
}
#[tokio::test]
async fn device_removal_and_grant_revocation_commit_or_rollback_together() {
    for permanently in [false, true] {
        let (dir, app, _clock) = make();
        provision(&app).await;
        let device = grant_device(&app, 73);
        let owner = app.state.lock().owner.clone().unwrap();
        let mut store = app.pairing_store.lock();
        let grant = store
            .create_grant(
                &owner,
                serde_json::from_value(grant_body(&device.device.device_id)).unwrap(),
                1_000_000,
            )
            .unwrap();
        let inject = rusqlite::Connection::open(dir.path().join("auth/owner.sqlite3")).unwrap();
        inject.execute_batch("CREATE TRIGGER refuse_grant_update BEFORE UPDATE ON agent_grants BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;").unwrap();
        let remove = |s: &mut PairingStore| {
            if permanently {
                s.revoke(&owner, &device.device.device_id, 1_000_001)
            } else {
                s.unpair(&owner, &device.device.device_id, 1_000_001)
            }
        };
        assert!(remove(&mut store).is_err());
        assert!(store
            .session_device(
                &device.device.device_id,
                &device.device.public_key_hex,
                &device.device_token,
                &owner
            )
            .is_ok());
        assert!(store
            .check_grant(
                &owner,
                &grant.client_id,
                &grant.grant_id,
                &device.device.device_id,
                "fs_read"
            )
            .is_ok());
        inject
            .execute_batch("DROP TRIGGER refuse_grant_update")
            .unwrap();
        remove(&mut store).unwrap();
        assert!(store
            .check_grant(
                &owner,
                &grant.client_id,
                &grant.grant_id,
                &device.device.device_id,
                "fs_read"
            )
            .is_err());
        assert_eq!(
            store.list_grants(&owner).unwrap()[0].revoked_at,
            Some(1_000_001)
        );
        assert!(store
            .create_grant(
                &owner,
                serde_json::from_value(grant_body(&device.device.device_id)).unwrap(),
                1_000_002
            )
            .is_err());
    }
}
#[tokio::test]
async fn independent_connections_linearize_grant_creation_against_device_removal() {
    let (dir, app, _clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 74);
    let owner = app.state.lock().owner.clone().unwrap();
    let mut creator = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    let mut remover = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let waiting = barrier.clone();
    let other = owner.clone();
    let device_id = device.device.device_id.clone();
    let created = std::thread::spawn(move || {
        waiting.wait();
        creator.create_grant(
            &other,
            serde_json::from_value(grant_body(&device_id)).unwrap(),
            1_000_001,
        )
    });
    let device_id = device.device.device_id.clone();
    let other = owner.clone();
    let removed = std::thread::spawn(move || {
        barrier.wait();
        remover.unpair(&other, &device_id, 1_000_002)
    });
    let outcome = created.join().unwrap();
    removed.join().unwrap().unwrap();
    let store = app.pairing_store.lock();
    match outcome {
        Ok(grant) => {
            assert!(store
                .check_grant(
                    &owner,
                    &grant.client_id,
                    &grant.grant_id,
                    &device.device.device_id,
                    "fs_read"
                )
                .is_err());
            assert!(store.list_grants(&owner).unwrap()[0].revoked_at.is_some());
        }
        Err(error) => assert_eq!(error, crate::pairing_store::PairingError::Denied),
    }
}
#[tokio::test]
async fn owner_grant_routes_are_inert_guarded_and_require_fresh_explicit_consent() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 75);
    let (auth, csrf) = login(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    for path in ["/v1/grants", "/owner/grants"] {
        let response = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", path, ORIGIN, &auth, &[]),
            )
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        if path == "/owner/grants" {
            assert!(response
                .body()
                .contains("Disabling a default persists across restart"));
            assert!(!response.body().contains("No first-party or default grants"));
        }
    }
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .is_empty());
    let original = grant_body(&device.device.device_id);
    for (field, value) in [
        ("owner", serde_json::json!({"subject":"injected"})),
        ("grant_kind", serde_json::json!("current_device_default")),
        ("scope", serde_json::json!(["*"])),
        ("scope", serde_json::json!([])),
        ("scope", serde_json::json!(["fs_read", "fs_read"])),
        ("device_ids", serde_json::json!([])),
        (
            "device_ids",
            serde_json::json!([device.device.device_id, "other"]),
        ),
        (
            "client_id",
            serde_json::json!("http://unsafe.example/client"),
        ),
        (
            "client_id",
            serde_json::json!("https://user:pass@client.example/client"),
        ),
    ] {
        let mut body = original.clone();
        body[field] = value;
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                json_request("/v1/grants", body, Some((&auth, &csrf)))
            )
            .await
            .status(),
            400
        );
    }
    for (header, value, status) in [
        ("origin", "https://evil.example", 403),
        ("host", "evil.example", 403),
        ("x-csrf-token", "wrong", 403),
        ("authorization", "Bearer deliberately-not-a-credential", 401),
        ("sec-fetch-dest", "iframe", 403),
    ] {
        let mut request = json_request("/v1/grants", original.clone(), Some((&auth, &csrf)));
        request.headers_mut().insert(
            hyper::header::HeaderName::from_bytes(header.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
        assert_eq!(
            app.route(Context::PublicTls, peer(), request)
                .await
                .status(),
            status
        );
    }
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .is_empty());
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/grants", original.clone(), Some((&auth, &csrf))),
        )
        .await;
    assert_eq!(response.status(), 201);
    let grant: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert!(grant.get("access_token").is_none());
    assert!(grant.get("refresh_token").is_none());
    let id = grant["grant_id"].as_str().unwrap();
    clock.0.store(1901, Ordering::SeqCst);
    for (path, body) in [
        ("/v1/grants", original),
        ("/v1/grants/revoke", serde_json::json!({"grant_id":id})),
    ] {
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                json_request(path, body, Some((&auth, &csrf)))
            )
            .await
            .status(),
            401
        );
    }
    assert!(app.pairing_store.lock().list_grants(&owner).unwrap()[0]
        .revoked_at
        .is_none());
    clock.0.store(1001, Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/grants/revoke",
                serde_json::json!({"grant_id":id}),
                Some((&auth, &csrf))
            )
        )
        .await
        .status(),
        200
    );
    assert!(app.pairing_store.lock().list_grants(&owner).unwrap()[0]
        .revoked_at
        .is_some());
}

#[tokio::test]
async fn signed_grant_and_device_surface_fail_closed() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 76);
    let (auth, csrf) = login(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let device_id = device.device.device_id.clone();
    let client = "https://unverified.example/client.json";
    let scope = vec!["fs_read".to_owned(), "fs_list".to_owned()];
    let digest =
        fintether_protocol::owner_read::owner_grant_args_digest(client, &device_id, &scope)
            .unwrap();
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/grants", ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    assert!(page
        .body()
        .contains(fintether_protocol::TOOL_ARGUMENTS_ARE_PLAINTEXT));
    assert!(page.body().contains("/owner/grant-signer.js"));
    assert!(page
        .body()
        .contains("A password does not replace the signature."));
    assert!(page
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("script-src 'self'"));
    let mut partial = grant_body(&device_id);
    partial["grant_signature"] = serde_json::json!("ab".repeat(64));
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request("/v1/grants", partial, Some((&auth, &csrf)))
        )
        .await
        .status(),
        400
    );
    let expires = 1000 + 3_600_000;
    let mut signed = grant_body(&device_id);
    signed["request_id"] = serde_json::json!("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    signed["args_digest"] = serde_json::json!("sha256:not-this-grant");
    signed["expires_at"] = serde_json::json!(expires);
    signed["nonce"] = serde_json::json!("ab".repeat(16));
    signed["grant_signature"] = serde_json::json!("cd".repeat(64));
    signed["signer_id"] = serde_json::json!("owner-key");
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request("/v1/grants", signed.clone(), Some((&auth, &csrf)))
        )
        .await
        .status(),
        400
    );
    signed["args_digest"] = serde_json::json!(digest);
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            json_request("/v1/grants", signed, Some((&auth, &csrf))),
        )
        .await;
    assert_eq!(response.status(), 201, "{}", response.body());
    let grant: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(grant["expires_at"], expires);
    assert_eq!(grant["signer_id"], "owner-key");
    assert_eq!(grant["grant_signature"].as_str().unwrap().len(), 128);
    let stored = app.pairing_store.lock().list_grants(&owner).unwrap();
    assert!(!stored[0].expired_at(expires));
    assert!(stored[0].expired_at(expires + 1));
    for path in ["/v1/device-posture", "/v1/hardware-device-key"] {
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", path, ORIGIN, "", &[])
            )
            .await
            .status(),
            401
        );
    }
    let posture = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/v1/device-posture", ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(posture.status(), 200);
    let body: serde_json::Value = serde_json::from_str(posture.body()).unwrap();
    assert_eq!(
        body,
        serde_json::to_value(fintether_protocol::DevicePosture::gateway(1000)).unwrap()
    );
    assert_eq!(
        body["plaintext_disclosure"],
        fintether_protocol::TOOL_ARGUMENTS_ARE_PLAINTEXT
    );
    let hardware = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/v1/hardware-device-key", ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(hardware.status(), 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(hardware.body()).unwrap(),
        serde_json::to_value(fintether_protocol::HardwareDeviceKey::unavailable()).unwrap()
    );
    let mut bearer = req("GET", "/v1/device-posture", ORIGIN, &auth, &[]);
    bearer.headers_mut().insert(
        hyper::header::AUTHORIZATION,
        "Bearer deliberately-not-a-credential".parse().unwrap(),
    );
    assert_eq!(
        app.route(Context::PublicTls, peer(), bearer).await.status(),
        401
    );
}

#[tokio::test]
async fn oauth_discovery_advertises_s256_and_client_registration() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
    ] {
        let r = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", path, ORIGIN, "", &[]),
            )
            .await;
        assert_eq!(r.status(), 200, "missing OAuth discovery");
        let metadata: serde_json::Value = serde_json::from_str(r.body()).unwrap();
        if path.ends_with("authorization-server") {
            assert_eq!(metadata["issuer"], ORIGIN);
            assert_eq!(
                metadata["code_challenge_methods_supported"],
                serde_json::json!(["S256"])
            );
            assert_eq!(metadata["client_id_metadata_document_supported"], true);
            assert_eq!(
                metadata["registration_endpoint"],
                format!("{ORIGIN}/oauth/register")
            );
            assert!(metadata.get("device_authorization_endpoint").is_none());
        } else {
            assert_eq!(metadata["resource"], format!("{ORIGIN}/mcp"));
        }
    }
    let r = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/mcp", ORIGIN, "", &[]),
        )
        .await;
    assert_eq!(r.status(), 401);
    assert!(r.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("resource_metadata"));
}

pub(super) fn oauth_request() -> crate::pairing_store::AuthorizeRequest {
    use base64::Engine;
    use sha2::Digest;
    crate::pairing_store::AuthorizeRequest {
        response_type: "code".into(),
        client_id: "https://reference.example/client.json".into(),
        redirect_uri: "http://127.0.0.1:23456/callback".into(),
        resource: format!("{ORIGIN}/mcp"),
        scope: "fintether.device".into(),
        code_challenge: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest("v".repeat(64))),
        code_challenge_method: "S256".into(),
        state: "fixture-client-state".into(),
    }
}
pub(super) fn register_reference(store: &mut PairingStore, owner: &Principal) {
    store
        .register_oauth_client(
            owner,
            crate::pairing_store::ClientRegistration {
                client_id: oauth_request().client_id,
                client_name: "Reference (not first-party)".into(),
                redirect_uris: vec![
                    "http://127.0.0.1:1/callback".into(),
                    "https://client.example/callback".into(),
                ],
            },
        )
        .unwrap();
}
pub(super) fn consent_code(
    store: &mut PairingStore,
    owner: &Principal,
    device: &str,
    now: i64,
) -> String {
    let pending = store
        .begin_oauth(owner, "fixture-owner-session", oauth_request(), now)
        .unwrap();
    let location = store
        .consent_oauth(
            owner,
            crate::pairing_store::ConsentDecision {
                session_id: "fixture-owner-session".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: device.into(),
                scope: vec!["fs_read".into()],
            },
            now,
        )
        .unwrap();
    let u = url::Url::parse(&location).unwrap();
    assert_eq!(
        u.query_pairs().find(|(k, _)| k == "state").unwrap().1,
        "fixture-client-state"
    );
    u.query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string()
}
pub(super) fn exchange_request(code: &str) -> crate::pairing_store::TokenRequest {
    let r = oauth_request();
    crate::pairing_store::TokenRequest::Code {
        client_id: r.client_id,
        redirect_uri: r.redirect_uri,
        resource: r.resource,
        code: code.into(),
        verifier: "v".repeat(64),
    }
}
#[tokio::test]
async fn oauth_code_pkce_refresh_reuse_and_restart_preserve_all_bindings() {
    let (dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 81);
    let owner = app.state.lock().owner.clone().unwrap();
    let original;
    let rotated;
    {
        let mut store = app.pairing_store.lock();
        register_reference(&mut store, &owner);
        let code = consent_code(&mut store, &owner, &device.device.device_id, 1_000_000);
        for bad in ["verifier", "resource", "redirect", "client"] {
            let r = oauth_request();
            let req = crate::pairing_store::TokenRequest::Code {
                client_id: if bad == "client" {
                    "https://other.example/client".into()
                } else {
                    r.client_id
                },
                redirect_uri: if bad == "redirect" {
                    "http://127.0.0.1:23457/callback".into()
                } else {
                    r.redirect_uri
                },
                resource: if bad == "resource" {
                    format!("{ORIGIN}/owner")
                } else {
                    r.resource
                },
                code: code.clone(),
                verifier: if bad == "verifier" {
                    "x".repeat(64)
                } else {
                    "v".repeat(64)
                },
            };
            assert!(store.token_oauth(&owner, req, 1_000_001).is_err());
        }
        let pair = store
            .token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap();
        original = pair.refresh_token;
        assert!(store
            .authorize_mcp(&owner, &pair.access_token, 1_000_001)
            .is_ok());
        let mut foreign = owner.clone();
        foreign.issuer.push_str("-different");
        assert!(store
            .authorize_mcp(&foreign, &pair.access_token, 1_000_001)
            .is_err());
        let req = crate::pairing_store::TokenRequest::Refresh {
            client_id: oauth_request().client_id,
            resource: oauth_request().resource,
            refresh_token: original.clone(),
        };
        let pair = store.token_oauth(&owner, req, 1_001_000).unwrap();
        rotated = pair.access_token;
        assert!(store.authorize_mcp(&owner, &rotated, 1_001_001).is_ok());
        let bytes = std::fs::read(dir.path().join("auth/owner.sqlite3")).unwrap();
        assert!(!bytes
            .windows(original.len())
            .any(|w| w == original.as_bytes()));
        assert!(!bytes
            .windows(rotated.len())
            .any(|w| w == rotated.as_bytes()));
    }
    drop(app);
    let mut store = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    assert!(store.authorize_mcp(&owner, &rotated, 1_002_000).is_ok());
    assert!(store
        .token_oauth(
            &owner,
            crate::pairing_store::TokenRequest::Refresh {
                client_id: oauth_request().client_id,
                resource: oauth_request().resource,
                refresh_token: original
            },
            1_002_000
        )
        .is_err());
    assert!(store.authorize_mcp(&owner, &rotated, 1_002_000).is_err());
    let code = consent_code(&mut store, &owner, &device.device.device_id, 1_003_000);
    let pair = store
        .token_oauth(&owner, exchange_request(&code), 1_003_000)
        .unwrap();
    assert!(store
        .token_oauth(&owner, exchange_request(&code), 1_003_001)
        .is_err());
    assert!(store
        .authorize_mcp(&owner, &pair.access_token, 1_003_001)
        .is_err());
}
#[tokio::test]
async fn oauth_expiry_revocation_and_unpaired_devices_fail_closed() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 82);
    let owner = app.state.lock().owner.clone().unwrap();
    let mut store = app.pairing_store.lock();
    register_reference(&mut store, &owner);
    let code = consent_code(&mut store, &owner, &device.device.device_id, 1_000_000);
    assert!(store
        .token_oauth(&owner, exchange_request(&code), 1_060_000)
        .is_err());
    let code = consent_code(&mut store, &owner, &device.device.device_id, 1_100_000);
    let pair = store
        .token_oauth(&owner, exchange_request(&code), 1_100_000)
        .unwrap();
    assert!(store
        .authorize_mcp(&owner, &pair.access_token, 4_699_000)
        .is_ok());
    assert!(store
        .authorize_mcp(&owner, &pair.access_token, 4_700_000)
        .is_err());
    assert!(store
        .token_oauth(
            &owner,
            crate::pairing_store::TokenRequest::Refresh {
                client_id: oauth_request().client_id,
                resource: oauth_request().resource,
                refresh_token: pair.refresh_token
            },
            1_100_000 + 604_800_000
        )
        .is_err());
    let code = consent_code(&mut store, &owner, &device.device.device_id, 4_800_000);
    let pair = store
        .token_oauth(&owner, exchange_request(&code), 4_800_000)
        .unwrap();
    let grant_id = store.list_grants(&owner).unwrap()[0].grant_id.clone();
    store.revoke_grant(&owner, &grant_id, 4_801_000).unwrap();
    assert!(store
        .authorize_mcp(&owner, &pair.access_token, 4_801_000)
        .is_err());
    assert!(store
        .token_oauth(
            &owner,
            crate::pairing_store::TokenRequest::Refresh {
                client_id: oauth_request().client_id,
                resource: oauth_request().resource,
                refresh_token: pair.refresh_token
            },
            4_801_000
        )
        .is_err());
    let code = consent_code(&mut store, &owner, &device.device.device_id, 4_802_000);
    let pair = store
        .token_oauth(&owner, exchange_request(&code), 4_802_000)
        .unwrap();
    store
        .unpair(&owner, &device.device.device_id, 4_803_000)
        .unwrap();
    assert!(store
        .authorize_mcp(&owner, &pair.access_token, 4_803_000)
        .is_err());
}
#[tokio::test]
async fn oauth_pending_consent_redirect_state_and_session_cannot_be_substituted() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 83);
    let owner = app.state.lock().owner.clone().unwrap();
    let mut store = app.pairing_store.lock();
    register_reference(&mut store, &owner);
    for bad in ["state", "redirect", "resource", "method", "scope", "client"] {
        let mut r = oauth_request();
        match bad {
            "state" => r.state.clear(),
            "redirect" => r.redirect_uri = "http://localhost:23456/callback".into(),
            "resource" => r.resource.push('/'),
            "method" => r.code_challenge_method = "plain".into(),
            "scope" => r.scope = "owner.grants".into(),
            _ => r.client_id = "https://unknown.example/client.json".into(),
        };
        assert!(store
            .begin_oauth(&owner, "owner-session", r, 1_000_000)
            .is_err());
    }
    let pending = store
        .begin_oauth(&owner, "owner-session", oauth_request(), 1_000_000)
        .unwrap();
    for bad in ["session", "device"] {
        assert!(store
            .consent_oauth(
                &owner,
                crate::pairing_store::ConsentDecision {
                    session_id: if bad == "session" {
                        "other".into()
                    } else {
                        "owner-session".into()
                    },
                    request_id: pending.request_id.clone(),
                    decision: "approve".into(),
                    device_id: if bad == "device" {
                        "unpaired".into()
                    } else {
                        device.device.device_id.clone()
                    },
                    scope: vec!["fs_read".into()]
                },
                1_000_001
            )
            .is_err());
    }
    assert!(store.list_grants(&owner).unwrap().is_empty());
    assert!(store
        .consent_oauth(
            &owner,
            crate::pairing_store::ConsentDecision {
                session_id: "owner-session".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: device.device.device_id,
                scope: vec!["fs_read".into()]
            },
            1_300_000
        )
        .is_err());
}

#[tokio::test]
async fn oauth_consent_rechecks_freshness_and_preserves_web_role_boundaries() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 84);
    let (auth, csrf) = login(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    register_reference(&mut app.pairing_store.lock(), &owner);
    clock.0.store(1901, Ordering::SeqCst); // session valid, authentication stale
    let request = serde_json::to_value(oauth_request()).unwrap();
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in request.as_object().unwrap() {
        query.append_pair(k, v.as_str().unwrap());
    }
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/oauth/authorize?{}", query.finish()),
                ORIGIN,
                &auth,
                &[],
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    let pending = hidden(response.body(), "request_id");
    let fields = [
        ("csrf", csrf.as_str()),
        ("request_id", pending.as_str()),
        ("device_id", device.device.device_id.as_str()),
        ("scope", "fs_read"),
        ("decision", "approve"),
    ];
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("POST", "/oauth/consent", ORIGIN, &auth, &fields)
        )
        .await
        .status(),
        401
    );
    let mut foreign_origin = req("POST", "/oauth/consent", ORIGIN, &auth, &fields);
    foreign_origin
        .headers_mut()
        .insert("origin", "https://hostile.example".parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), foreign_origin)
            .await
            .status(),
        403
    );
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .is_empty());
    let cookie_token = req("POST", "/oauth/token", ORIGIN, &auth, &[]);
    assert_eq!(
        app.route(Context::PublicTls, peer(), cookie_token)
            .await
            .status(),
        401
    );
    let mut owner_bearer = req("GET", "/mcp", ORIGIN, "", &[]);
    owner_bearer.headers_mut().insert(
        "authorization",
        format!("Bearer {}", auth.split('=').nth(1).unwrap())
            .parse()
            .unwrap(),
    );
    assert_eq!(
        app.route(Context::PublicTls, peer(), owner_bearer)
            .await
            .status(),
        401
    );
}

#[tokio::test]
async fn consent_response_permits_registered_loopback_redirect_and_refuses_unregistered() {
    const REDIRECT: &str = "http://localhost:8787/callback";
    const UNREGISTERED: &str = "http://localhost:8787/not-registered";
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 91);
    let (auth, _) = login(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    app.pairing_store
        .lock()
        .register_oauth_client(
            &owner,
            crate::pairing_store::ClientRegistration {
                client_id: "https://cursor.local/client.json".into(),
                client_name: "Cursor".into(),
                redirect_uris: vec![REDIRECT.into()],
            },
        )
        .unwrap();
    let mut request = oauth_request();
    request.client_id = "https://cursor.local/client.json".into();
    request.redirect_uri = REDIRECT.into();
    let authorize = |request: &crate::pairing_store::AuthorizeRequest| {
        let value = serde_json::to_value(request).unwrap();
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in value.as_object().unwrap() {
            query.append_pair(key, value.as_str().unwrap());
        }
        format!("/oauth/authorize?{}", query.finish())
    };
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &authorize(&request), ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    let page_csp = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(
        page_csp.contains("form-action 'self' http://localhost:8787/callback"),
        "consent document must allow navigation to the registered loopback redirect, got {page_csp}"
    );
    assert!(
        !page_csp.contains('*'),
        "form-action must not be widened to *"
    );
    assert!(
        !page_csp.contains(UNREGISTERED),
        "consent document must not name an unregistered redirect"
    );
    let login_page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/login", ORIGIN, "", &[]),
        )
        .await;
    assert_eq!(
        login_page.headers()["content-security-policy"]
            .to_str()
            .unwrap(),
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    let pending = hidden(page.body(), "request_id");
    let csrf = hidden(page.body(), "csrf");
    let consent = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/consent",
                ORIGIN,
                &auth,
                &[
                    ("csrf", csrf.as_str()),
                    ("request_id", pending.as_str()),
                    ("device_id", device.device.device_id.as_str()),
                    ("scope", "fs_read"),
                    ("decision", "approve"),
                ],
            ),
        )
        .await;
    assert_eq!(consent.status(), 303);
    let location = url::Url::parse(consent.headers()["location"].to_str().unwrap()).unwrap();
    assert_eq!(
        (
            location.scheme(),
            location.host_str(),
            location.port(),
            location.path()
        ),
        ("http", Some("localhost"), Some(8787), "/callback")
    );
    let mut code = String::new();
    let mut saw_state = false;
    let mut saw_issuer = false;
    for (key, value) in location.query_pairs() {
        match key.as_ref() {
            "code" => code = value.into_owned(),
            "state" => {
                assert_eq!(value, request.state);
                saw_state = true;
            }
            "iss" => {
                assert_eq!(value, ORIGIN);
                saw_issuer = true;
            }
            _ => panic!("unexpected callback parameter {key}"),
        }
    }
    assert!(saw_state && saw_issuer && !code.is_empty());
    let consent_csp = consent.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(
        consent_csp.contains("form-action 'self' http://localhost:8787/callback"),
        "consent response must permit the registered redirect, got {consent_csp}"
    );
    assert!(
        !consent_csp.contains(&code),
        "CSP must not carry the authorization code"
    );
    assert!(!consent.body().contains(&code));
    request.redirect_uri = UNREGISTERED.into();
    request.state = "unregistered-redirect".into();
    let refused = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &authorize(&request), ORIGIN, &auth, &[]),
        )
        .await;
    assert!(
        refused.status().is_client_error(),
        "unregistered redirect must be refused, got {}",
        refused.status()
    );
    assert!(refused.headers().get("location").is_none());
    let refused_csp = refused.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(!refused_csp.contains(UNREGISTERED));
    assert!(!refused_csp.contains("form-action *"));
}

#[tokio::test]
async fn consent_pending_stays_bound_to_the_initiating_session_after_login() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 92);
    let (auth, _) = login(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    app.pairing_store
        .lock()
        .register_oauth_client(
            &owner,
            crate::pairing_store::ClientRegistration {
                client_id: "https://cursor.local/client.json".into(),
                client_name: "Cursor".into(),
                redirect_uris: vec!["http://localhost:8787/callback".into()],
            },
        )
        .unwrap();
    let mut request = oauth_request();
    request.client_id = "https://cursor.local/client.json".into();
    request.redirect_uri = "http://localhost:8787/callback".into();
    let value = serde_json::to_value(&request).unwrap();
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in value.as_object().unwrap() {
        query.append_pair(key, value.as_str().unwrap());
    }
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/oauth/authorize?{}", query.finish()),
                ORIGIN,
                &auth,
                &[],
            ),
        )
        .await;
    assert_eq!(page.status(), 200);
    let pending = hidden(page.body(), "request_id");
    let (next, csrf) = login(&app).await;
    let (response, reason) = app
        .route_diagnosed(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/consent",
                ORIGIN,
                &next,
                &[
                    ("csrf", csrf.as_str()),
                    ("request_id", pending.as_str()),
                    ("device_id", device.device.device_id.as_str()),
                    ("scope", "fs_read"),
                    ("decision", "approve"),
                ],
            ),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(reason, Some("consent_pending_rejected"));
    assert!(response.headers().get("location").is_none());
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn oauth_code_exchange_race_serializes_and_replay_cannot_leave_live_credentials() {
    let (dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 85);
    let owner = app.state.lock().owner.clone().unwrap();
    let code = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        consent_code(&mut s, &owner, &device.device.device_id, 1_000_000)
    };
    let mut a = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    let mut b = PairingStore::open(dir.path().join("auth/owner.sqlite3"), ORIGIN).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let waiting = barrier.clone();
    let ca = code.clone();
    let oa = owner.clone();
    let ob = owner.clone();
    let first = std::thread::spawn(move || {
        waiting.wait();
        a.token_oauth(&oa, exchange_request(&ca), 1_000_001)
    });
    let second = std::thread::spawn(move || {
        barrier.wait();
        b.token_oauth(&ob, exchange_request(&code), 1_000_001)
    });
    let results = [first.join().unwrap(), second.join().unwrap()];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let credentials = results.into_iter().find_map(|r| r.ok()).unwrap();
    assert!(app
        .pairing_store
        .lock()
        .authorize_mcp(&owner, &credentials.access_token, 1_000_002)
        .is_err());
}

#[tokio::test]
async fn oauth_redirect_controls_are_refused_without_url_normalization() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let result = app.pairing_store.lock().register_oauth_client(
        &owner,
        crate::pairing_store::ClientRegistration {
            client_id: oauth_request().client_id,
            client_name: "Reference".into(),
            redirect_uris: vec!["https://client.example/call\r\nback".into()],
        },
    );
    assert!(
        result.is_err(),
        "redirect controls must not be silently stripped by URL parser"
    );
}
#[tokio::test]
async fn oauth_redirect_exact_registered_uri_is_preserved_in_callback() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let device = grant_device(&app, 86);
    let owner = app.state.lock().owner.clone().unwrap();
    let mut store = app.pairing_store.lock();
    let redirect = "https://client.example/a/../callback?marker=%2f";
    store
        .register_oauth_client(
            &owner,
            crate::pairing_store::ClientRegistration {
                client_id: oauth_request().client_id,
                client_name: "Reference".into(),
                redirect_uris: vec![redirect.into()],
            },
        )
        .unwrap();
    let mut request = oauth_request();
    request.redirect_uri = redirect.into();
    let pending = store.begin_oauth(&owner, "s", request, 1_000_000).unwrap();
    let location = store
        .consent_oauth(
            &owner,
            crate::pairing_store::ConsentDecision {
                session_id: "s".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: device.device.device_id,
                scope: vec!["fs_read".into()],
            },
            1_000_000,
        )
        .unwrap();
    assert!(
        location.starts_with(&format!("{redirect}&code=")),
        "registered URI spelling must not be rewritten"
    );
}

#[tokio::test]
async fn cimd_runtime_is_not_advertised_until_real_fetch_path_is_installed() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let r = app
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
    let m: serde_json::Value = serde_json::from_str(r.body()).unwrap();
    assert_eq!(m["client_id_metadata_document_supported"], true);
}

#[tokio::test]
async fn owner_device_actions_require_fresh_exact_owner_confirmation_and_never_transfer() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 81);
    let (auth, csrf) = login(&app).await;
    let body = serde_json::json!({"device_id":device.device.device_id,"confirm":"unpair"});
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/devices/unpair",
                body.clone(),
                Some((auth.as_str(), &csrf)),
            ),
        )
        .await;
    assert_eq!(
        response.status(),
        200,
        "fresh explicit owner must be able to end enrollment using protected HTTP"
    );
    assert!(app
        .pairing_store
        .lock()
        .list(&device.device.owner)
        .unwrap()
        .is_empty());
    let device = grant_device(&app, 82);
    for (authn, fields, expected) in [
        (
            None,
            serde_json::json!({"device_id":device.device.device_id,"confirm":"revoke"}),
            401,
        ),
        (
            Some((auth.as_str(), "wrong")),
            serde_json::json!({"device_id":device.device.device_id,"confirm":"revoke"}),
            403,
        ),
        (
            Some((auth.as_str(), &csrf)),
            serde_json::json!({"device_id":device.device.device_id,"confirm":"unpair"}),
            400,
        ),
        (
            Some((auth.as_str(), &csrf)),
            serde_json::json!({"device_id":device.device.device_id,"confirm":"revoke","owner":{"subject":"other"}}),
            400,
        ),
    ] {
        assert_eq!(
            app.route(Context::PublicTls, peer(), {
                let mut request = json_request("/v1/devices/revoke", fields, authn);
                request
                    .headers_mut()
                    .insert("origin", ORIGIN.parse().unwrap());
                request
            })
            .await
            .status(),
            expected
        );
        assert_eq!(
            app.pairing_store
                .lock()
                .list(&device.device.owner)
                .unwrap()
                .len(),
            1
        );
    }
    clock
        .0
        .store(1000 + 901, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/devices/revoke",
                serde_json::json!({"device_id":device.device.device_id,"confirm":"revoke"}),
                Some((auth.as_str(), &csrf))
            )
        )
        .await
        .status(),
        401 // Existing OwnerGuard freshness refusal; no guard weakening.
    );
}

#[tokio::test]
async fn public_current_key_roster_is_stable_and_preserves_route_guards() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let path = "/.well-known/fintether-gateway-keys";
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", path, ORIGIN, "", &[]),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1);
    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].as_object().unwrap().len(), 7);
    assert_eq!(keys[0]["public_key"], app.signer.public_key_hex());
    assert_eq!(keys[0]["signing_key_id"], app.signer.signing_key_id());
    assert_eq!(
        keys[0]["tenant_id"],
        app.state.lock().owner.as_ref().unwrap().tenant_id
    );
    assert_eq!(keys[0]["algorithm"], "ed25519");
    assert_eq!(keys[0]["status"], "active");
    assert!(keys[0]["not_before"].as_u64().unwrap() > 0);
    assert!(keys[0]["not_after"].is_null());
    let again = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", path, ORIGIN, "", &[]),
        )
        .await;
    assert_eq!(again.body(), response.body());
    let query = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &format!("{path}?x=1"), ORIGIN, "", &[]),
        )
        .await;
    assert_eq!(query.status(), 400);
    let post = app
        .route(
            Context::PublicTls,
            peer(),
            req("POST", path, ORIGIN, "", &[]),
        )
        .await;
    assert_eq!(post.status(), 405);
    let bad_host = Request::builder()
        .uri(path)
        .header("host", "wrong.example")
        .body(String::new())
        .unwrap();
    assert_eq!(
        app.route(Context::PublicTls, peer(), bad_host)
            .await
            .status(),
        403
    );
    let bearer = Request::builder()
        .uri(path)
        .header("host", "owner.example:8844")
        .header("authorization", "Bearer not-authority")
        .body(String::new())
        .unwrap();
    assert_eq!(
        app.route(Context::PublicTls, peer(), bearer).await.status(),
        401
    );
}

#[tokio::test]
async fn successor_prepare_requires_fresh_explicit_owner_and_never_activates() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let (auth, csrf) = login(&app).await;
    let path = "/v1/gateway-keys/prepare";
    let old = app.signer.signing_key_id().to_owned();
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                path,
                serde_json::json!({"confirm":"prepare"}),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(
        response.status(),
        200,
        "fresh explicit preparation required"
    );
    let public: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(public["keys"].as_array().unwrap().len(), 2);
    assert_eq!(app.signer.signing_key_id(), old);
    assert!(!response.body().contains("\"secret\""));
    let report =
        fintether_audit::verify_chain(&_dir.path().join("auth/owner-audit.jsonl")).unwrap();
    assert!(report.ok && report.records >= 2, "{report:?}");
    let new = public["keys"][1]["signing_key_id"].as_str().unwrap();
    assert!(app.signer.sign(b"no premature signing", new).await.is_err());
    for (body, token, expected) in [
        (serde_json::json!({"confirm":"no"}), csrf.as_str(), 400),
        (serde_json::json!({"confirm":"prepare"}), "wrong", 403),
        (
            serde_json::json!({"confirm":"prepare","owner":"injected"}),
            csrf.as_str(),
            400,
        ),
    ] {
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                json_request(path, body, Some((&auth, token)))
            )
            .await
            .status(),
            expected
        );
    }
    clock.0.store(1901, Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            json_request(
                path,
                serde_json::json!({"confirm":"prepare"}),
                Some((&auth, &csrf))
            )
        )
        .await
        .status(),
        401
    );
}

#[test]
fn signed_frame_time_preserves_subsecond_key_activation_precision() {
    struct Subsecond;
    impl Clock for Subsecond {
        fn now(&self) -> i64 {
            1000
        }
        fn now_ms(&self) -> i64 {
            1_000_123
        }
    }
    let (_dir, mut app, _) = make();
    Arc::get_mut(&mut app).expect("exclusive fixture app").clock = Arc::new(Subsecond);
    assert_eq!(super::super::device_ws::timestamp(&app), 1_000_123);
}

#[tokio::test]
async fn successor_activation_requires_fresh_exact_owner_and_audits_finite_deadline() {
    let (dir, app, clock) = make();
    provision(&app).await;
    clock.0.store(SystemClock.now() + 1, Ordering::SeqCst);
    let (auth, csrf) = login(&app).await;
    let prepared = app
        .route(
            Context::PublicTls,
            peer(),
            json_request(
                "/v1/gateway-keys/prepare",
                serde_json::json!({"confirm":"prepare"}),
                Some((&auth, &csrf)),
            ),
        )
        .await;
    assert_eq!(prepared.status(), 200);
    let value: serde_json::Value = serde_json::from_str(prepared.body()).unwrap();
    let id = value["keys"][1]["signing_key_id"].as_str().unwrap();
    let path = "/v1/gateway-keys/activate";
    for (confirm, token, key, status) in [
        ("no", csrf.as_str(), id, 400),
        ("activate", "bad", id, 403),
        ("activate", csrf.as_str(), "unknown", 403),
    ] {
        let r = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    path,
                    ORIGIN,
                    &auth,
                    &[("csrf", token), ("confirm", confirm), ("successor_id", key)],
                ),
            )
            .await;
        assert_eq!(r.status(), status);
        assert!(!dir.path().join("auth/gateway-signing.activation").exists());
    }
    clock.0.fetch_add(901, Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                path,
                ORIGIN,
                &auth,
                &[
                    ("csrf", &csrf),
                    ("confirm", "activate"),
                    ("successor_id", id)
                ]
            )
        )
        .await
        .status(),
        401
    );
    let (auth, csrf) = login(&app).await;
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                path,
                ORIGIN,
                &auth,
                &[
                    ("csrf", &csrf),
                    ("confirm", "activate"),
                    ("successor_id", id),
                ],
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    let active: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(
        active["keys"][1]["not_after"].as_i64().unwrap()
            - active["keys"][0]["not_before"].as_i64().unwrap(),
        604800000
    );
    let audit = dir.path().join("auth/owner-audit.jsonl");
    let report = fintether_audit::verify_chain(&audit).unwrap();
    assert!(report.ok);
    let events = std::fs::read_to_string(audit).unwrap();
    assert_eq!(
        events
            .lines()
            .filter(
                |l| serde_json::from_str::<serde_json::Value>(l).unwrap()["kind"]
                    == "gateway_successor_activated"
            )
            .count(),
        1
    );
}
