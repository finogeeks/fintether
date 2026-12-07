//! AC-10 gates U-1 and U-2 (design §9.4 owner UI web security). O-6 lives in `cimd.rs`.
use super::approvals::pause;
use super::cimd::Fixture;
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

const ATTACKER_ORIGIN: &str = "https://attacker.example:9090";

fn assert_framing_headers(resp: &hyper::Response<String>) {
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY"),
        "X-Frame-Options"
    );
    let csp = resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "CSP must deny framing, got: {csp}"
    );
}

fn framed_get(path: &str, cookie: &str) -> hyper::Request<String> {
    let mut r = req("GET", path, ORIGIN, cookie, &[]);
    r.headers_mut()
        .insert("sec-fetch-dest", "iframe".parse().unwrap());
    r.headers_mut()
        .insert("sec-fetch-mode", "nested-navigate".parse().unwrap());
    r.headers_mut()
        .insert("sec-fetch-site", "same-origin".parse().unwrap());
    r
}

fn framed_post(path: &str, cookie: &str, fields: &[(&str, &str)]) -> hyper::Request<String> {
    let mut r = req("POST", path, ORIGIN, cookie, fields);
    r.headers_mut()
        .insert("sec-fetch-dest", "iframe".parse().unwrap());
    r.headers_mut()
        .insert("sec-fetch-mode", "nested-navigate".parse().unwrap());
    r.headers_mut()
        .insert("sec-fetch-site", "same-origin".parse().unwrap());
    r
}

#[tokio::test]
async fn u1_cross_origin_decision_post_is_forbidden_and_leaves_pending() {
    let (_dir, app, _clock) = make();
    provision(&app).await;
    let device = grant_device(&app, 121);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 2_000_000);
        s.token_oauth(&owner, exchange_request(&code), 2_000_000)
            .unwrap()
            .access_token
    };
    let record = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        2_000_000,
    );
    let (cookie, csrf) = login(&app).await;
    let decision_path = format!("/v1/approvals/{}/decision", record.needs.request_id);
    let mut cross = req(
        "POST",
        &decision_path,
        ATTACKER_ORIGIN,
        &cookie,
        &[
            ("csrf", &csrf),
            ("request_id", &record.needs.request_id),
            ("args_digest", &record.needs.args_digest),
            ("decision", "approve"),
        ],
    );
    cross
        .headers_mut()
        .insert("origin", ATTACKER_ORIGIN.parse().unwrap());
    let refused = app.route(Context::PublicTls, peer(), cross).await;
    assert_eq!(refused.status(), 403, "cross-origin decision POST");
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
    assert_eq!(
        body["state"], "pending",
        "no decision must be recorded after CSRF/origin refusal"
    );
}

#[tokio::test]
async fn u2_owner_ui_pages_emit_framing_protection_headers() {
    let id = "https://u2.example/metadata.json";
    let f = Fixture::new(id, "u2.example").await;
    let (_dir, mut app, _clock) = make();
    std::sync::Arc::get_mut(&mut app).unwrap().cimd = std::sync::Arc::new(f.resolver());
    provision(&app).await;
    let device = grant_device(&app, 122);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 3_000_000);
        s.token_oauth(&owner, exchange_request(&code), 3_000_000)
            .unwrap()
            .access_token
    };
    let record = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        3_000_000,
    );
    let (cookie, csrf) = login(&app).await;
    let approval_page = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/approvals/{}", record.needs.request_id),
                ORIGIN,
                &cookie,
                &[],
            ),
        )
        .await;
    assert_eq!(approval_page.status(), 200);
    assert_framing_headers(&approval_page);

    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest("u2v".repeat(43).as_bytes()));
    let consent_uri = format!(
        "/oauth/authorize?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", id)
            .append_pair("redirect_uri", "http://127.0.0.1:1/callback")
            .append_pair("resource", "https://owner.example:8844/mcp")
            .append_pair("scope", "fintether.device")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "u2")
            .finish()
    );
    let consent_page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &consent_uri, ORIGIN, &cookie, &[]),
        )
        .await;
    assert_eq!(consent_page.status(), 200);
    assert_framing_headers(&consent_page);

    let mint_page = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/v1/enroll/mint",
                ORIGIN,
                &cookie,
                &[("csrf", &csrf)],
            ),
        )
        .await;
    assert_eq!(mint_page.status(), 200);
    assert_framing_headers(&mint_page);

    let devices_page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/devices", ORIGIN, &cookie, &[]),
        )
        .await;
    assert_eq!(devices_page.status(), 200);
    assert_framing_headers(&devices_page);
}

#[tokio::test]
async fn u2_framed_get_on_owner_ui_pages_is_forbidden() {
    let id = "https://u2-frame.example/metadata.json";
    let f = Fixture::new(id, "u2-frame.example").await;
    let (_dir, mut app, _clock) = make();
    std::sync::Arc::get_mut(&mut app).unwrap().cimd = std::sync::Arc::new(f.resolver());
    provision(&app).await;
    let device = grant_device(&app, 123);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 4_000_000);
        s.token_oauth(&owner, exchange_request(&code), 4_000_000)
            .unwrap()
            .access_token
    };
    let record = pause(
        &app,
        &owner,
        &token,
        &device.device.device_id,
        &device.device.public_key_hex,
        4_000_000,
    );
    let (cookie, csrf) = login(&app).await;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest("u2f".repeat(43).as_bytes()));
    let consent_uri = format!(
        "/oauth/authorize?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", id)
            .append_pair("redirect_uri", "http://127.0.0.1:23456/callback")
            .append_pair("resource", "https://owner.example:8844/mcp")
            .append_pair("scope", "fintether.device")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", "u2f")
            .finish()
    );
    for path in [
        format!("/approvals/{}", record.needs.request_id),
        "/owner/devices".to_string(),
        consent_uri,
    ] {
        let resp = app
            .route(Context::PublicTls, peer(), framed_get(&path, &cookie))
            .await;
        assert_eq!(resp.status(), 403, "framed GET must fail for {path}");
    }
    let mint = app
        .route(
            Context::PublicTls,
            peer(),
            framed_post("/v1/enroll/mint", &cookie, &[("csrf", &csrf)]),
        )
        .await;
    assert_eq!(
        mint.status(),
        403,
        "framed POST must fail for /v1/enroll/mint"
    );
}
