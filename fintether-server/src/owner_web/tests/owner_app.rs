use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
const CLIENT: &str = "https://owner-app.invalid/owner.json";
const REDIRECT: &str = "https://owner-app.invalid/callback";
const MCP_CLIENT: &str = "https://owner-app.invalid/mcp.json";
pub(super) fn allowlist(dir: &Path) {
    let p = dir.join("auth/owner-apps.json");
    std::fs::write(&p,serde_json::json!({"owner_apps":[{"client_id":CLIENT,"redirect_uris":[REDIRECT],"mcp_client_ids":[MCP_CLIENT]}]}).to_string()).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn authorize_query() -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.extend_pairs([
        ("response_type", "code"),
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("resource", &format!("{ORIGIN}/v1")),
        ("scope", "owner.enroll owner.grants"),
        (
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(Sha256::digest("x".repeat(43).as_bytes())),
        ),
        ("code_challenge_method", "S256"),
        ("state", "owner-state-1234567890"),
    ]);
    format!("/oauth/authorize?{}", q.finish())
}
#[tokio::test]
async fn owner_app_pkce_issues_role_separated_bearer_and_challenge() {
    let (dir, old, clock) = make();
    drop(old);
    allowlist(dir.path());
    let app =
        OwnerApp::open_with_clock(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP, clock)
            .unwrap();
    provision(&app).await;
    let (auth, _) = login(&app).await;
    // Existing ordinary MCP registration is NOT owner authority; prevents an
    // unrelated CIMD DNS fetch while reproducing the old MCP-only scope guard.
    let owner = app.state.lock().owner.clone().unwrap();
    app.pairing_store.lock().register_oauth_client(&owner,serde_json::from_value(serde_json::json!({"client_id":CLIENT,"client_name":"reference owner","redirect_uris":[REDIRECT]})).unwrap()).unwrap();
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &authorize_query(), ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(
        page.status(),
        200,
        "allowlisted owner-app consent must not use MCP device/tool authorization"
    );
    assert!(page.body().contains("owner.enroll"));
    assert!(page.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("form-action 'self' https://owner-app.invalid/callback"));
    let id = hidden(page.body(), "request_id");
    let csrf = hidden(page.body(), "csrf");
    let consent = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/owner-consent",
                ORIGIN,
                &auth,
                &[
                    ("request_id", &id),
                    ("csrf", &csrf),
                    ("decision", "approve"),
                ],
            ),
        )
        .await;
    assert_eq!(consent.status(), 303);
    let consent_csp = consent.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(consent_csp.contains("form-action 'self' https://owner-app.invalid/callback"));
    let location = url::Url::parse(consent.headers()["location"].to_str().unwrap()).unwrap();
    let pairs: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert!(!consent_csp.contains(pairs["code"].as_str()));
    assert_eq!(pairs["iss"], ORIGIN);
    assert_eq!(pairs["state"], "owner-state-1234567890");
    let token_req = || {
        req(
            "POST",
            "/oauth/token",
            ORIGIN,
            "",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", CLIENT),
                ("resource", &format!("{ORIGIN}/v1")),
                ("redirect_uri", REDIRECT),
                ("code", &pairs["code"]),
                ("code_verifier", &"x".repeat(43)),
            ],
        )
    };
    let token = app.route(Context::PublicTls, peer(), token_req()).await;
    assert_eq!(token.status(), 200);
    let token: serde_json::Value = serde_json::from_str(token.body()).unwrap();
    assert_eq!(token["resource"], format!("{ORIGIN}/v1"));
    assert_eq!(token["scope"], "owner.enroll owner.grants");
    assert!(token.get("refresh_token").is_none());
    assert_eq!(
        app.route(Context::PublicTls, peer(), token_req())
            .await
            .status(),
        400,
        "code single use"
    );
    let bearer = token["access_token"].as_str().unwrap();
    let challenge = app
        .route(
            Context::PublicTls,
            peer(),
            Request::builder()
                .method("POST")
                .uri("/v1/devices/challenge")
                .header("host", &app.host)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {bearer}"))
                .body("{}".into())
                .unwrap(),
        )
        .await;
    assert_eq!(challenge.status(), 200);
    let challenge: serde_json::Value = serde_json::from_str(challenge.body()).unwrap();
    assert_eq!(challenge["expires_in"], 120);
    assert!(challenge["nonce"].as_str().unwrap().len() >= 64);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", "/owner/session", ORIGIN, "", &[]).map(|_| String::new())
        )
        .await
        .status(),
        401
    );
    let mut mcp = req("POST", "/mcp", ORIGIN, "", &[]);
    mcp.headers_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    mcp.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    *mcp.body_mut() = "{}".into();
    assert_eq!(
        app.route(Context::PublicTls, peer(), mcp).await.status(),
        401,
        "owner API token never authorizes MCP"
    );
}

pub(super) async fn access(app: &OwnerApp, auth: &str) -> String {
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &authorize_query(), ORIGIN, auth, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    let result = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/owner-consent",
                ORIGIN,
                auth,
                &[
                    ("csrf", &hidden(page.body(), "csrf")),
                    ("request_id", &hidden(page.body(), "request_id")),
                    ("decision", "approve"),
                ],
            ),
        )
        .await;
    assert_eq!(result.status(), 303);
    let url = url::Url::parse(result.headers()["location"].to_str().unwrap()).unwrap();
    let f: HashMap<_, _> = url.query_pairs().into_owned().collect();
    let result = app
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
                    ("resource", &format!("{ORIGIN}/v1")),
                    ("client_id", CLIENT),
                    ("redirect_uri", REDIRECT),
                    ("code", &f["code"]),
                    ("code_verifier", &"x".repeat(43)),
                ],
            ),
        )
        .await;
    assert_eq!(result.status(), 200);
    serde_json::from_str::<serde_json::Value>(result.body()).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .into()
}
pub(super) fn api_req(path: &str, bearer: &str, body: serde_json::Value) -> Request<String> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(
            "host",
            &url::Url::parse(ORIGIN).unwrap()[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .body(body.to_string())
        .unwrap()
}
pub(super) async fn nonce(app: &OwnerApp, bearer: &str) -> String {
    let result = app
        .route(
            Context::PublicTls,
            peer(),
            api_req("/v1/devices/challenge", bearer, serde_json::json!({})),
        )
        .await;
    assert_eq!(result.status(), 200);
    serde_json::from_str::<serde_json::Value>(result.body()).unwrap()["nonce"]
        .as_str()
        .unwrap()
        .into()
}
pub(super) fn bootstrap_body(
    app: &OwnerApp,
    nonce: &str,
    alter: Option<(&str, &str)>,
) -> serde_json::Value {
    use fintether_protocol::pairing::{sign_key_proof, KeyProofPayload, KeyProofPurpose};
    let key = ed25519_dalek::SigningKey::from_bytes(&[81; 32]);
    let owner = app.state.lock().owner.clone().unwrap();
    let mut binding = std::collections::BTreeMap::from([
        ("nonce".into(), nonce.into()),
        ("tenant_id".into(), owner.tenant_id),
        ("issuer".into(), owner.issuer),
        ("subject".into(), owner.subject),
        ("mcp_client_id".into(), MCP_CLIENT.into()),
        ("grant_mode".into(), "current_device_default".into()),
    ]);
    if let Some((k, v)) = alter {
        binding.insert(k.into(), v.into());
    }
    let public = hex::encode(key.verifying_key().as_bytes());
    let proof = sign_key_proof(
        &key,
        &KeyProofPayload {
            purpose: KeyProofPurpose::Bootstrap,
            gateway_origin: ORIGIN.into(),
            public_key_hex: public.clone(),
            binding,
            iat: app.clock.now() * 1000,
        },
    )
    .unwrap();
    serde_json::json!({"device_public_key_hex":public,"device_key_proof":proof,"platform":"server","display_name":"owned reference fixture","mcp_client_id":MCP_CLIENT,"scope":["fs_read"],"grant_mode":"current_device_default"})
}
#[tokio::test]
async fn owner_app_bootstrap_proof_is_exact_single_use_and_unenrolled_keys_never_create_grants() {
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
    let bearer = access(&app, &auth).await;
    let n = nonce(&app, &bearer).await;
    let body = bootstrap_body(&app, &n, None);
    let result = app
        .route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", &bearer, body.clone()),
        )
        .await;
    assert_eq!(
        result.status(),
        403,
        "unenrolled key must not create a default grant"
    );
    assert!(!result.body().contains("grant_id"));
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", &bearer, body)
        )
        .await
        .status(),
        401,
        "proof nonce single use"
    );
    for (k, v) in [
        ("subject", "wrong-owner"),
        ("mcp_client_id", "https://other.invalid/mcp"),
        ("grant_mode", "all_devices"),
        ("extra", "ambiguous"),
    ] {
        let n = nonce(&app, &bearer).await;
        let body = bootstrap_body(&app, &n, Some((k, v)));
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                api_req("/v1/integrations/bootstrap", &bearer, body)
            )
            .await
            .status(),
            401,
            "exact signed binding required"
        );
    }
    let n = nonce(&app, &bearer).await;
    let body = bootstrap_body(&app, &n, None);
    clock.0.fetch_add(121, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            api_req("/v1/integrations/bootstrap", &bearer, body)
        )
        .await
        .status(),
        401,
        "expired nonce not revived by still-live bearer"
    );
    let owner = app.state.lock().owner.clone().unwrap();
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .is_empty());
    assert!(app.pairing_store.lock().list(&owner).unwrap().is_empty());
}

#[tokio::test]
async fn owner_app_current_signin_expiry_role_and_strict_inputs_fail_closed() {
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
    let (auth, csrf) = login(&app).await;
    let bearer = access(&app, &auth).await;
    let mut r = api_req("/v1/devices/challenge", &bearer, serde_json::json!({}));
    r.headers_mut().insert("cookie", auth.parse().unwrap());
    assert_eq!(app.route(Context::PublicTls, peer(), r).await.status(), 401);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            api_req(
                "/v1/devices/challenge",
                "agent-fixture",
                serde_json::json!({})
            )
        )
        .await
        .status(),
        401
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            api_req(
                "/v1/devices/challenge",
                &bearer,
                serde_json::json!({"owner":{}})
            )
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("POST", "/v1/devices/challenge", ORIGIN, &auth, &[])
        )
        .await
        .status(),
        415,
        "form/cookie never substitutes for owner bearer JSON"
    );
    let wrong = authorize_query().replace(
        "owner-app.invalid%2Fowner.json",
        "not-allowlisted.invalid%2Fowner.json",
    );
    assert_ne!(wrong, authorize_query());
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &wrong, ORIGIN, &auth, &[])
        )
        .await
        .status(),
        401
    );
    clock.0.fetch_add(301, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            api_req("/v1/devices/challenge", &bearer, serde_json::json!({}))
        )
        .await
        .status(),
        401,
        "expired access denied"
    );
    let second = access(&app, &auth).await;
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("POST", "/owner/logout", ORIGIN, &auth, &[("csrf", &csrf)])
        )
        .await
        .status(),
        303
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            api_req("/v1/devices/challenge", &second, serde_json::json!({}))
        )
        .await
        .status(),
        401,
        "logout invalidates owner API authority"
    );
}
#[tokio::test]
async fn owner_app_code_pkce_audience_client_expiry_and_csrf_are_not_mcp_authority() {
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
    for mode in ["csrf", "deny", "pkce", "audience", "client", "expiry"] {
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", &authorize_query(), ORIGIN, &auth, &[]),
            )
            .await;
        assert_eq!(page.status(), 200);
        let id = hidden(page.body(), "request_id");
        let csrf = hidden(page.body(), "csrf");
        let result = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/oauth/owner-consent",
                    ORIGIN,
                    &auth,
                    &[
                        ("csrf", if mode == "csrf" { "wrong" } else { &csrf }),
                        ("request_id", &id),
                        ("decision", if mode == "deny" { "deny" } else { "approve" }),
                    ],
                ),
            )
            .await;
        if mode == "csrf" {
            assert_eq!(result.status(), 403);
            continue;
        }
        assert_eq!(result.status(), 303);
        let location = url::Url::parse(result.headers()["location"].to_str().unwrap()).unwrap();
        let f: HashMap<_, _> = location.query_pairs().into_owned().collect();
        if mode == "deny" {
            assert_eq!(f["error"], "access_denied");
            assert!(!f.contains_key("code"));
            continue;
        }
        if mode == "expiry" {
            clock.0.fetch_add(121, std::sync::atomic::Ordering::SeqCst);
        }
        let result = app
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
                        (
                            "resource",
                            &format!("{ORIGIN}/{}", if mode == "audience" { "mcp" } else { "v1" }),
                        ),
                        (
                            "client_id",
                            if mode == "client" { MCP_CLIENT } else { CLIENT },
                        ),
                        ("redirect_uri", REDIRECT),
                        ("code", &f["code"]),
                        (
                            "code_verifier",
                            &if mode == "pkce" {
                                "z".repeat(43)
                            } else {
                                "x".repeat(43)
                            },
                        ),
                    ],
                ),
            )
            .await;
        assert_eq!(result.status(), 400);
    }
    clock.0.fetch_add(901, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &authorize_query(), ORIGIN, &auth, &[])
        )
        .await
        .status(),
        401,
        "stale local owner cannot consent to owner API"
    );
}
#[test]
fn owner_app_allowlist_is_explicit_private_strict_and_bounded() {
    let (dir, old, _) = make();
    drop(old);
    let p = dir.path().join("auth/owner-apps.json");
    assert!(OwnerApp::open(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP).is_ok());
    allowlist(dir.path());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(OwnerApp::open(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP).is_err());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&p, r#"{"owner_apps":[],"trust_all":true}"#).unwrap();
    assert!(OwnerApp::open(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP).is_err());
    std::fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink("missing-target", &p).unwrap();
    assert!(OwnerApp::open(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP).is_err());
}
