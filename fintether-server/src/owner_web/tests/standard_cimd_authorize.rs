//! Standard MCP authorize: CIMD preferred, DCR fallback (no owner cookie).
use super::cimd::Fixture;
use super::standard_small::json_bearer_request;
use super::*;
use base64::Engine;
use ed25519_dalek::SigningKey;
use fintether_protocol::pairing::{
    pairing_code_hash, sign_key_proof, KeyProofPurpose, PairConfirmRequest, PairEnrollRequest,
    PairPlatform,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

const REDIRECT: &str = "http://127.0.0.1:9/callback";

fn s256(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn verifier(state: &str) -> String {
    format!("{state}{}", "a".repeat(64))
}

fn cimd_doc(id: &str, redirect: &str, name: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "client_id": id,
        "client_name": name,
        "redirect_uris": [redirect],
    }))
    .unwrap()
}

async fn authorize_query(
    app: &OwnerApp,
    client_id: &str,
    state: &str,
    owner_cookie: Option<&str>,
) -> hyper::Response<String> {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", REDIRECT)
        .append_pair("resource", &format!("{ORIGIN}/mcp"))
        .append_pair("scope", "fintether.device")
        .append_pair("code_challenge", &s256(&verifier(state)))
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state)
        .finish();
    let mut builder = hyper::Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{query}"))
        .header("host", "owner.example:8844");
    if let Some(cookie) = owner_cookie {
        builder = builder.header("cookie", cookie);
    }
    let req = builder.body(String::new()).unwrap();
    app.route(Context::PublicTls, peer(), req).await
}

fn page_code(page: &hyper::Response<String>) -> String {
    assert_eq!(page.status(), 200, "{}", page.body());
    assert!(page.headers().get("location").is_none());
    let body = page.body();
    let at = body.find("<strong><code>").expect("code on page") + "<strong><code>".len();
    body[at..at + body[at..].find('<').unwrap()].to_string()
}

fn key_proof(
    key: &SigningKey,
    purpose: KeyProofPurpose,
    binding: BTreeMap<String, String>,
    now_ms: i64,
) -> String {
    let payload = fintether_protocol::pairing::KeyProofPayload {
        purpose,
        gateway_origin: ORIGIN.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        binding,
        iat: now_ms,
    };
    sign_key_proof(key, &payload).unwrap()
}

async fn bind_signin(app: &OwnerApp, code: &str, name: &str, client_id: &str) {
    let key = SigningKey::generate(&mut rand::thread_rng());
    let enroll = PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        platform: PairPlatform::Desktop,
        display_name: Some(name.into()),
        device_key_proof: key_proof(
            &key,
            KeyProofPurpose::Enroll,
            BTreeMap::from([("code_hash".into(), pairing_code_hash(code).unwrap())]),
            app.clock.now_ms(),
        ),
    };
    let pending = app
        .route(
            Context::PublicTls,
            peer(),
            hyper::Request::builder()
                .method("POST")
                .uri("/v1/device-binds")
                .header("host", "owner.example:8844")
                .header("content-type", "application/json")
                .body(serde_json::to_string(&enroll).unwrap())
                .unwrap(),
        )
        .await;
    assert_eq!(pending.status(), 200, "{}", pending.body());
    let doc: serde_json::Value = serde_json::from_str(pending.body()).unwrap();
    assert_eq!(doc["agent"]["client_id"], client_id);
    assert_eq!(doc["agent"]["client_kind"], "cimd");
    let enrollment_id = doc["enrollment_id"].as_str().unwrap().to_string();
    let confirm = PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: enrollment_id.clone(),
        device_key_proof: key_proof(
            &key,
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), enrollment_id)]),
            app.clock.now_ms(),
        ),
    };
    let ok = app
        .route(
            Context::PublicTls,
            peer(),
            hyper::Request::builder()
                .method("POST")
                .uri("/v1/device-binds/confirm")
                .header("host", "owner.example:8844")
                .header("content-type", "application/json")
                .body(serde_json::to_string(&confirm).unwrap())
                .unwrap(),
        )
        .await;
    assert_eq!(ok.status(), 200, "{}", ok.body());
}

#[tokio::test]
async fn cimd_authorize_without_owner_cookie_shows_unverified_signin_page() {
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    f.set_body(cimd_doc(id, REDIRECT, "FinDesk"));
    let (_dir, mut app, _) = make();
    provision(&app).await;
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());

    let page = authorize_query(&app, id, "cimd-a", None).await;
    assert_eq!(page.status(), 200, "{}", page.body());
    assert!(page.body().contains("Unverified, self-asserted metadata"));
    assert!(page.body().contains("client.example"));
    assert!(page.body().contains("FinDesk"));
    assert!(!page.body().contains("first-party</strong>"));
    let _ = page_code(&page);
    f.close().await;
}

#[tokio::test]
async fn cimd_signin_token_and_mcp_after_device_approval() {
    let id = "https://client.example/metadata.json";
    let (_dir, mut app, _) = make();
    provision(&app).await;
    let f = Fixture::new(id, "client.example").await;
    f.set_body(cimd_doc(id, REDIRECT, "agent"));
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    let page = authorize_query(&app, id, "cimd-b", None).await;
    let code = page_code(&page);
    bind_signin(&app, &code, "desk", id).await;
    let redirected = authorize_query(&app, id, "cimd-b", None).await;
    f.close().await;
    assert_eq!(redirected.status(), 302);
    let loc = redirected
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let auth_code = url::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");
    let token = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/token",
                ORIGIN,
                "",
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", id),
                    ("resource", &format!("{ORIGIN}/mcp")),
                    ("code", &auth_code),
                    ("code_verifier", &verifier("cimd-b")),
                    ("redirect_uri", REDIRECT),
                ],
            ),
        )
        .await;
    assert_eq!(token.status(), 200, "{}", token.body());
    let access = serde_json::from_str::<serde_json::Value>(token.body()).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let listed = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                "/mcp",
                serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
                &access,
            ),
        )
        .await;
    assert_eq!(listed.status(), 200, "{}", listed.body());
}

#[tokio::test]
async fn cimd_invalid_metadata_is_refused_without_redirect() {
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    f.set_body(br#"not json"#.to_vec());
    let (_dir, mut app, _) = make();
    provision(&app).await;
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());

    let page = authorize_query(&app, id, "bad", None).await;
    assert_eq!(page.status(), 400);
    assert!(page.body().contains("Authorization refused"));
    assert!(page.headers().get("location").is_none());
    f.close().await;
}

#[tokio::test]
async fn cimd_fetch_timeout_returns_503_without_redirect() {
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    f.set_body(cimd_doc(id, REDIRECT, "agent"));
    f.set_delay(true);
    let (_dir, mut app, _) = make();
    provision(&app).await;
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());

    let page = authorize_query(&app, id, "slow", None).await;
    assert_eq!(page.status(), 503);
    assert!(page.body().contains("temporarily unavailable"));
    assert!(page.headers().get("location").is_none());
    f.close().await;
}

#[tokio::test]
async fn unknown_non_cimd_standard_authorize_is_400_without_owner() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let page = authorize_query(&app, "not-an-agent-id", "x", None).await;
    assert_eq!(page.status(), 400);
    assert!(page.headers().get("location").is_none());
}

#[tokio::test]
async fn dcr_register_authorize_shows_self_registered_label() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let body = serde_json::json!({
        "client_name": "FinDesk",
        "redirect_uris": [REDIRECT],
    });
    let registered = app
        .route(
            Context::PublicTls,
            peer(),
            hyper::Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("host", "owner.example:8844")
                .header("content-type", "application/json")
                .body(body.to_string())
                .unwrap(),
        )
        .await;
    assert_eq!(registered.status(), 201);
    let client_id = serde_json::from_str::<serde_json::Value>(registered.body()).unwrap()
        ["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(client_id.starts_with("agent_"));
    let page = authorize_query(&app, &client_id, "dcr", None).await;
    assert!(page.body().contains("Self-registered"));
    assert!(page.body().contains(&client_id));
    assert!(page.body().contains(REDIRECT));
    assert!(page.body().contains("FinDesk"));
    assert!(!page.body().contains("verified client"));
}

#[tokio::test]
async fn standard_mcp_authorize_with_owner_cookie_still_shows_device_signin() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let (auth, _) = login(&app).await;

    let body = serde_json::json!({
        "client_name": "desk",
        "redirect_uris": [REDIRECT],
    });
    let registered = app
        .route(
            Context::PublicTls,
            peer(),
            hyper::Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("host", "owner.example:8844")
                .header("content-type", "application/json")
                .body(body.to_string())
                .unwrap(),
        )
        .await;
    let client_id = serde_json::from_str::<serde_json::Value>(registered.body()).unwrap()
        ["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dcr_page = authorize_query(&app, &client_id, "dcr-cookie", Some(&auth)).await;
    assert_eq!(dcr_page.status(), 200, "{}", dcr_page.body());
    assert!(dcr_page.body().contains("Approve this agent on a device"));
    assert!(dcr_page.body().contains("Self-registered"));
    assert!(
        !dcr_page.body().contains("Authorize this client?"),
        "must not fall through to owner consent"
    );

    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    f.set_body(cimd_doc(id, REDIRECT, "via-cookie"));
    let (_dir2, mut app2, _) = make();
    provision(&app2).await;
    let (auth2, _) = login(&app2).await;
    Arc::get_mut(&mut app2).unwrap().cimd = Arc::new(f.resolver());
    let cimd_page = authorize_query(&app2, id, "cimd-cookie", Some(&auth2)).await;
    assert_eq!(cimd_page.status(), 200, "{}", cimd_page.body());
    assert!(cimd_page
        .body()
        .contains("Unverified, self-asserted metadata"));
    assert!(
        !cimd_page.body().contains("Authorize this client?"),
        "must not fall through to owner consent"
    );
    f.close().await;
}

#[tokio::test]
async fn standard_mcp_authorize_with_stale_owner_cookie_still_shows_device_signin() {
    let stale = format!("{OWNER_COOKIE}=stale-or-unknown-session-id");
    let (_dir, app, _) = make();
    provision(&app).await;
    let body = serde_json::json!({
        "client_name": "desk",
        "redirect_uris": [REDIRECT],
    });
    let registered = app
        .route(
            Context::PublicTls,
            peer(),
            hyper::Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("host", "owner.example:8844")
                .header("content-type", "application/json")
                .body(body.to_string())
                .unwrap(),
        )
        .await;
    let client_id = serde_json::from_str::<serde_json::Value>(registered.body()).unwrap()
        ["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dcr_page = authorize_query(&app, &client_id, "dcr-stale-cookie", Some(&stale)).await;
    assert_eq!(dcr_page.status(), 200, "{}", dcr_page.body());
    assert!(dcr_page.body().contains("Approve this agent on a device"));
    assert!(
        !dcr_page.body().contains("Authorize this client?"),
        "stale owner cookie must not force owner consent or 503"
    );

    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    f.set_body(cimd_doc(id, REDIRECT, "via-stale-cookie"));
    let (_dir2, mut app2, _) = make();
    provision(&app2).await;
    Arc::get_mut(&mut app2).unwrap().cimd = Arc::new(f.resolver());
    let cimd_page = authorize_query(&app2, id, "cimd-stale-cookie", Some(&stale)).await;
    assert_eq!(cimd_page.status(), 200, "{}", cimd_page.body());
    assert!(cimd_page
        .body()
        .contains("Unverified, self-asserted metadata"));
    assert!(
        !cimd_page.body().contains("Authorize this client?"),
        "stale owner cookie must not force owner consent or 503"
    );
    f.close().await;
}

#[tokio::test]
async fn owner_registered_cimd_mcp_authorize_uses_leftover_consent_not_standard() {
    use crate::pairing_store::ClientRegistration;
    let owner_client = "https://owner-reg.example/app.json";
    let (_dir, app, _) = make();
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    app.pairing_store
        .lock()
        .register_oauth_client(
            &owner,
            ClientRegistration {
                client_id: owner_client.into(),
                client_name: "Owner app".into(),
                redirect_uris: vec![REDIRECT.into()],
            },
        )
        .unwrap();
    let (auth, _) = login(&app).await;
    let registered_page = authorize_query(&app, owner_client, "owner-reg", Some(&auth)).await;
    assert_eq!(registered_page.status(), 200, "{}", registered_page.body());
    assert!(
        registered_page.body().contains("Authorize this client?"),
        "owner-registered client must use leftover consent"
    );
    assert!(
        !registered_page
            .body()
            .contains("Approve this agent on a device"),
        "must not use Standard device sign-in"
    );

    let unregistered_id = "https://unreg.example/metadata.json";
    let f = Fixture::new(unregistered_id, "unreg.example").await;
    f.set_body(cimd_doc(unregistered_id, REDIRECT, "unreg"));
    let (_dir2, mut app2, _) = make();
    provision(&app2).await;
    Arc::get_mut(&mut app2).unwrap().cimd = Arc::new(f.resolver());
    let (auth2, _) = login(&app2).await;
    let standard_page = authorize_query(&app2, unregistered_id, "unreg-cookie", Some(&auth2)).await;
    assert_eq!(standard_page.status(), 200, "{}", standard_page.body());
    assert!(
        standard_page
            .body()
            .contains("Unverified, self-asserted metadata"),
        "unregistered CIMD with owner cookie stays on Standard path"
    );
    assert!(
        !standard_page.body().contains("Authorize this client?"),
        "must not fall through to leftover consent"
    );
    f.close().await;
}
