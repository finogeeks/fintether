//! Standard allow-list path: agent OAuth, device bind, list, and device enforcement.
use super::standard_small::json_bearer_request;
use super::*;
use base64::Engine;
use ed25519_dalek::SigningKey;
use fintether_agent::access::{self, Stream};
use fintether_protocol::pairing::{
    pairing_code_hash, sign_key_proof, KeyProofPayload, KeyProofPurpose, PairConfirmRequest,
    PairEnrollRequest, PairPlatform,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn s256(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn proof(
    key: &SigningKey,
    purpose: KeyProofPurpose,
    binding: BTreeMap<String, String>,
    now_ms: i64,
) -> String {
    let payload = KeyProofPayload {
        purpose,
        gateway_origin: ORIGIN.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        binding,
        iat: now_ms,
    };
    sign_key_proof(key, &payload).unwrap()
}

struct Agent {
    client_id: String,
    token: String,
}

struct Device {
    id: String,
    token: String,
}

const REDIRECT: &str = "http://127.0.0.1:9/callback";

fn verifier(state: &str) -> String {
    format!("{state}{}", "a".repeat(64))
}

async fn register(app: &OwnerApp) -> String {
    let body = serde_json::json!({
        "client_name": "coder",
        "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    let register_req = hyper::Request::builder()
        .method("POST")
        .uri("/oauth/register")
        .header("host", "owner.example:8844")
        .header("content-type", "application/json")
        .body(body.to_string())
        .unwrap();
    let registered = app.route(Context::PublicTls, peer(), register_req).await;
    assert_eq!(registered.status(), 201, "{}", registered.body());
    let doc: serde_json::Value = serde_json::from_str(registered.body()).unwrap();
    doc["client_id"].as_str().unwrap().to_string()
}

async fn authorize(app: &OwnerApp, client_id: &str, state: &str) -> hyper::Response<String> {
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
    let authorize = hyper::Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{query}"))
        .header("host", "owner.example:8844")
        .body(String::new())
        .unwrap();
    app.route(Context::PublicTls, peer(), authorize).await
}

/// The sign-in code shown on a waiting page.
fn page_code(page: &hyper::Response<String>) -> String {
    assert_eq!(page.status(), 200, "{}", page.body());
    assert!(page.headers().get("location").is_none());
    assert_eq!(page.headers().get("refresh").unwrap(), "3");
    let body = page.body();
    let at = body.find("<strong><code>").expect("code on page") + "<strong><code>".len();
    body[at..at + body[at..].find('<').unwrap()].to_string()
}

fn redirect_param(resp: &hyper::Response<String>, name: &str) -> Option<String> {
    assert_eq!(resp.status(), 302, "{}", resp.body());
    let loc = resp.headers().get("location").unwrap().to_str().unwrap();
    url::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

async fn redeem(
    app: &OwnerApp,
    client_id: &str,
    state: &str,
    code: &str,
) -> hyper::Response<String> {
    let resource = format!("{ORIGIN}/mcp");
    let verifier = verifier(state);
    app.route(
        Context::PublicTls,
        peer(),
        req(
            "POST",
            "/oauth/token",
            ORIGIN,
            "",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("resource", &resource),
                ("code", code),
                ("code_verifier", &verifier),
                ("redirect_uri", REDIRECT),
            ],
        ),
    )
    .await
}

/// Reloads the waiting page after approval and redeems the code.
async fn finish_signin(app: &OwnerApp, client_id: &str, state: &str) -> Agent {
    let redirected = authorize(app, client_id, state).await;
    assert_eq!(redirect_param(&redirected, "state").as_deref(), Some(state));
    let code = redirect_param(&redirected, "code").expect("auth code");
    let token = redeem(app, client_id, state, &code).await;
    assert_eq!(token.status(), 200, "{}", token.body());
    let tok: serde_json::Value = serde_json::from_str(token.body()).unwrap();
    Agent {
        client_id: client_id.to_string(),
        token: tok["access_token"].as_str().unwrap().to_string(),
    }
}

async fn begin(
    app: &OwnerApp,
    key: &SigningKey,
    code: &str,
    name: &str,
) -> hyper::Response<String> {
    let enroll = PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        platform: PairPlatform::Desktop,
        display_name: Some(name.into()),
        device_key_proof: proof(
            key,
            KeyProofPurpose::Enroll,
            BTreeMap::from([("code_hash".into(), pairing_code_hash(code).unwrap())]),
            app.clock.now_ms(),
        ),
    };
    app.route(
        Context::PublicTls,
        peer(),
        json_post("/v1/device-binds", &serde_json::to_value(&enroll).unwrap()),
    )
    .await
}

async fn finish_bind(
    app: &OwnerApp,
    key: &SigningKey,
    enrollment_id: &str,
    path: &str,
) -> hyper::Response<String> {
    let confirm = PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: enrollment_id.into(),
        device_key_proof: proof(
            key,
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), enrollment_id.into())]),
            app.clock.now_ms(),
        ),
    };
    app.route(
        Context::PublicTls,
        peer(),
        json_post(path, &serde_json::to_value(&confirm).unwrap()),
    )
    .await
}

/// Binds a device with a code and returns it. `kind` is what the gateway
/// reports for the code: "bind" or "sign_in".
async fn bind_with(app: &OwnerApp, code: &str, name: &str, kind: &str, client_id: &str) -> Device {
    let key = SigningKey::generate(&mut rand::thread_rng());
    let pending = begin(app, &key, code, name).await;
    assert_eq!(pending.status(), 200, "{}", pending.body());
    let pending: serde_json::Value = serde_json::from_str(pending.body()).unwrap();
    assert_eq!(pending["agent"]["client_id"], client_id);
    assert_eq!(pending["agent"]["client_name"], "coder");
    assert_eq!(pending["kind"], kind);
    let enrollment_id = pending["enrollment_id"].as_str().unwrap().to_string();
    let again = begin(app, &key, code, name).await;
    assert_eq!(again.status(), 400, "code is single-use");
    let confirmed = finish_bind(app, &key, &enrollment_id, "/v1/device-binds/confirm").await;
    assert_eq!(confirmed.status(), 200, "{}", confirmed.body());
    let confirmed: serde_json::Value = serde_json::from_str(confirmed.body()).unwrap();
    Device {
        id: confirmed["device_id"].as_str().unwrap().to_string(),
        token: confirmed["device_token"].as_str().unwrap().to_string(),
    }
}

/// Registers an agent and signs it in by binding its first device.
async fn sign_in(app: &OwnerApp, name: &str) -> (Agent, Device) {
    let client_id = register(app).await;
    let code = page_code(&authorize(app, &client_id, "first").await);
    let device = bind_with(app, &code, name, "sign_in", &client_id).await;
    (finish_signin(app, &client_id, "first").await, device)
}

async fn bind_device(app: &OwnerApp, agent: &Agent, name: &str) -> Device {
    let minted = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                "/v1/device-binding-codes",
                serde_json::json!({}),
                &agent.token,
            ),
        )
        .await;
    assert_eq!(minted.status(), 200, "{}", minted.body());
    let minted: serde_json::Value = serde_json::from_str(minted.body()).unwrap();
    let code = minted["binding_code"].as_str().unwrap();
    bind_with(app, code, name, "bind", &agent.client_id).await
}

fn json_post(path: &str, body: &serde_json::Value) -> hyper::Request<String> {
    hyper::Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "owner.example:8844")
        .header("content-type", "application/json")
        .body(body.to_string())
        .unwrap()
}

fn mcp(token: &str, body: serde_json::Value) -> hyper::Request<String> {
    json_bearer_request("/mcp", body, token)
}

#[tokio::test]
async fn unknown_caller_is_refused_and_bound_devices_list_with_status() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let unknown = app
        .route(
            Context::PublicTls,
            peer(),
            mcp(
                "not-a-token",
                serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
            ),
        )
        .await;
    assert_eq!(unknown.status(), 401);

    let (agent, first) = sign_in(&app, "desk").await;
    let second = bind_device(&app, &agent, "lab").await;
    let listed = app
        .route(
            Context::PublicTls,
            peer(),
            mcp(
                &agent.token,
                serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}),
            ),
        )
        .await;
    assert_eq!(listed.status(), 200, "{}", listed.body());
    let body: serde_json::Value = serde_json::from_str(listed.body()).unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    let devices: serde_json::Value = serde_json::from_str(text).unwrap();
    let rows = devices["devices"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|d| d["status"] == "offline"));
    let ids: Vec<_> = rows
        .iter()
        .map(|d| d["device_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&first.id.as_str()) && ids.contains(&second.id.as_str()));

    let foreign = app
        .route(
            Context::PublicTls,
            peer(),
            mcp(
                &agent.token,
                serde_json::json!({
                    "jsonrpc":"2.0","id":3,"method":"tools/call",
                    "params":{"name":"call_device_tool","arguments":{
                        "device_id":"not-this-agent","tool":"echo_ok","args":{}
                    }}
                }),
            ),
        )
        .await;
    let foreign: serde_json::Value = serde_json::from_str(foreign.body()).unwrap();
    let text = foreign["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("unbound"), "{text}");
}

#[tokio::test]
async fn device_refuses_unlisted_calls_and_streams_a_listed_command() {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.toml");
    access::write_private(
        &access,
        "[[allow]]\nname=\"echo_ok\"\ndescription=\"Echo\"\nrun=[\"/bin/echo\",\"hello-device\"]\ntimeout=\"5s\"\n",
    )
    .unwrap();
    let (_tmp, app, _) = make();
    provision(&app).await;
    let (agent, device) = sign_in(&app, "desk").await;
    let device_id = device.id;
    let (_gen, mut calls) = super::super::standard_access::attach_for_test(&app, &device_id);
    let access_path = access.clone();
    let worker = tokio::spawn(async move {
        let call = calls.recv().await.expect("call");
        let chunks = call.chunks.clone();
        let output = access::execute(&access_path, &call.tool, &call.args, |stream, text| {
            let name = match stream {
                Stream::Stdout => "stdout",
                Stream::Stderr => "stderr",
            };
            let _ = chunks.send((name.to_string(), text.to_string()));
        })
        .await
        .unwrap();
        let mut body = serde_json::json!({
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "stdout": output.stdout,
            "stderr": output.stderr,
            "timeout": output.timeout_label,
        });
        if let Some(code) = output.error_code {
            body["error_code"] = serde_json::json!(code);
        }
        let _ = call.done.send(body);
        // Second call, if any, is handled below by reading again in this task.
        if let Some(call) = calls.recv().await {
            let chunks = call.chunks.clone();
            let output = access::execute(&access_path, &call.tool, &call.args, |stream, text| {
                let name = match stream {
                    Stream::Stdout => "stdout",
                    Stream::Stderr => "stderr",
                };
                let _ = chunks.send((name.to_string(), text.to_string()));
            })
            .await
            .unwrap();
            let mut body = serde_json::json!({
                "exit_code": output.exit_code,
                "timed_out": output.timed_out,
                "stdout": output.stdout,
                "stderr": output.stderr,
                "timeout": output.timeout_label,
            });
            if let Some(code) = output.error_code {
                body["error_code"] = serde_json::json!(code);
            }
            let _ = call.done.send(body);
        }
    });

    let refused = app
        .route(
            Context::PublicTls,
            peer(),
            mcp(
                &agent.token,
                serde_json::json!({
                    "jsonrpc":"2.0","id":4,"method":"tools/call",
                    "params":{"name":"call_device_tool","arguments":{
                        "device_id": device_id, "tool":"fs_read","args":{"path":"hello.txt"}
                    }}
                }),
            ),
        )
        .await;
    let refused: serde_json::Value = serde_json::from_str(refused.body()).unwrap();
    let text = refused["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("not_allowed"), "{text}");
    assert!(refused["result"]["isError"].as_bool().unwrap());

    let events = app
        .open_mcp_events(
            &serde_json::json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params":{"name":"call_device_tool","arguments":{
                    "device_id": device_id, "tool":"echo_ok","args":{}
                }}
            })
            .to_string(),
            &agent.token,
        )
        .unwrap()
        .expect("stream");
    let mut rx = events;
    let mut saw_chunk = false;
    let mut final_text = String::new();
    while let Some(frame) = rx.recv().await {
        if frame.contains("hello-device") && frame.contains("notifications/message") {
            saw_chunk = true;
        }
        if frame.contains("\"id\":5") || frame.contains("\"id\": 5") {
            final_text = frame;
        }
    }
    assert!(saw_chunk, "stdout chunk before the call finished");
    assert!(final_text.contains("hello-device"), "{final_text}");
    assert!(final_text.contains("exit_code"), "{final_text}");
    assert!(final_text.contains("\"isError\":false"), "{final_text}");
    worker.abort();
}

fn signin_body(device: &Device, extra: (&str, &str)) -> serde_json::Value {
    serde_json::json!({"device_token": device.token, extra.0: extra.1})
}

async fn inspect(app: &OwnerApp, device: &Device, code: &str) -> hyper::Response<String> {
    app.route(
        Context::PublicTls,
        peer(),
        json_post("/v1/agent-signins", &signin_body(device, ("code", code))),
    )
    .await
}

async fn decide(
    app: &OwnerApp,
    device: &Device,
    claim_id: &str,
    approve: bool,
) -> hyper::Response<String> {
    let path = if approve {
        "/v1/agent-signins/confirm"
    } else {
        "/v1/agent-signins/cancel"
    };
    app.route(
        Context::PublicTls,
        peer(),
        json_post(path, &signin_body(device, ("claim_id", claim_id))),
    )
    .await
}

#[tokio::test]
async fn knowing_a_client_id_gives_no_token_without_device_approval() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let (agent, _device) = sign_in(&app, "desk").await;

    let page = authorize(&app, &agent.client_id, "attacker").await;
    let code = page_code(&page);
    assert!(page.body().contains("Self-registered"));
    assert!(page.body().contains("coder") && page.body().contains(&agent.client_id));
    assert_eq!(
        page_code(&authorize(&app, &agent.client_id, "attacker").await),
        code
    );
    let guessed = redeem(&app, &agent.client_id, "attacker", &code).await;
    assert_ne!(guessed.status(), 200, "a sign-in code is not an auth code");
}

#[tokio::test]
async fn a_second_signin_is_approved_only_from_the_same_agents_device() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let (agent, desk) = sign_in(&app, "desk").await;
    let (_other, foreign) = sign_in(&app, "other-desk").await;

    let code = page_code(&authorize(&app, &agent.client_id, "second").await);
    let stranger = SigningKey::generate(&mut rand::thread_rng());
    let refused = begin(&app, &stranger, &code, "new-laptop").await;
    assert_eq!(refused.status(), 409, "{}", refused.body());
    assert!(refused.body().contains("agent_has_devices"));

    assert_eq!(inspect(&app, &foreign, &code).await.status(), 400);
    let claim = inspect(&app, &desk, &code).await;
    assert_eq!(claim.status(), 200, "{}", claim.body());
    let claim: serde_json::Value = serde_json::from_str(claim.body()).unwrap();
    assert_eq!(claim["agent"]["client_id"], agent.client_id);
    assert_eq!(claim["agent"]["client_name"], "coder");
    assert_eq!(claim["devices"], 1);
    assert_eq!(
        inspect(&app, &desk, &code).await.status(),
        400,
        "code is single-use"
    );
    let claim_id = claim["claim_id"].as_str().unwrap();

    let waiting = authorize(&app, &agent.client_id, "second").await;
    assert_eq!(waiting.status(), 200);
    assert!(
        !waiting.body().contains(&code),
        "claimed code is no longer shown"
    );
    assert_eq!(decide(&app, &foreign, claim_id, true).await.status(), 400);
    assert_eq!(decide(&app, &desk, claim_id, true).await.status(), 200);
    let second = finish_signin(&app, &agent.client_id, "second").await;
    assert_ne!(second.token, agent.token);
    let done = authorize(&app, &agent.client_id, "second").await;
    assert_eq!(done.status(), 200);
    assert!(done.body().contains("Sign-in finished"));
}

#[tokio::test]
async fn cancelled_signins_redirect_with_access_denied() {
    let (_dir, app, clock) = make();
    provision(&app).await;
    let (agent, desk) = sign_in(&app, "desk").await;

    let code = page_code(&authorize(&app, &agent.client_id, "nope").await);
    let claim: serde_json::Value =
        serde_json::from_str(inspect(&app, &desk, &code).await.body()).unwrap();
    assert_eq!(
        decide(&app, &desk, claim["claim_id"].as_str().unwrap(), false)
            .await
            .status(),
        200
    );
    let denied = authorize(&app, &agent.client_id, "nope").await;
    assert_eq!(
        redirect_param(&denied, "error").as_deref(),
        Some("access_denied")
    );
    assert!(redirect_param(&denied, "code").is_none());

    let fresh = register(&app).await;
    let code = page_code(&authorize(&app, &fresh, "install-no").await);
    let key = SigningKey::generate(&mut rand::thread_rng());
    let pending: serde_json::Value =
        serde_json::from_str(begin(&app, &key, &code, "lab").await.body()).unwrap();
    assert_eq!(pending["kind"], "sign_in");
    let cancelled = finish_bind(
        &app,
        &key,
        pending["enrollment_id"].as_str().unwrap(),
        "/v1/device-binds/cancel",
    )
    .await;
    assert_eq!(cancelled.status(), 200, "{}", cancelled.body());
    let denied = authorize(&app, &fresh, "install-no").await;
    assert_eq!(
        redirect_param(&denied, "error").as_deref(),
        Some("access_denied")
    );

    page_code(&authorize(&app, &fresh, "late").await);
    clock
        .0
        .fetch_add(10 * 60 * 1000 + 1, std::sync::atomic::Ordering::SeqCst);
    let expired = authorize(&app, &fresh, "late").await;
    assert_eq!(
        redirect_param(&expired, "error").as_deref(),
        Some("access_denied")
    );
}

#[tokio::test]
async fn open_signin_pages_per_agent_are_capped() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let client_id = register(&app).await;
    for n in 0..32 {
        page_code(&authorize(&app, &client_id, &format!("s{n}")).await);
    }
    assert_eq!(authorize(&app, &client_id, "one-more").await.status(), 429);
    page_code(&authorize(&app, &client_id, "s0").await);
}

#[tokio::test]
async fn device_session_relays_large_output_and_answers_pings_mid_call() {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{protocol::Role, Message};
    use tokio_tungstenite::WebSocketStream;

    let (_dir, app, _) = make();
    provision(&app).await;
    let (agent, device) = sign_in(&app, "desk").await;
    let (server_io, client_io) = tokio::io::duplex(1 << 20);
    let server = WebSocketStream::from_raw_socket(
        server_io,
        Role::Server,
        Some(super::super::transport::ws_config(true)),
    )
    .await;
    tokio::spawn(super::super::standard_access::session(app.clone(), server));
    let mut ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    ws.send(Message::Text(
        serde_json::json!({"type":"hello","device_token":device.token,"tools":[{"name":"dump"}]})
            .to_string(),
    ))
    .await
    .unwrap();
    let ready = ws.next().await.unwrap().unwrap();
    assert!(ready.to_text().unwrap().contains("ready"));

    // Control characters escape to six bytes each in JSON, so one 4096-byte
    // chunk becomes a ~24 KiB frame: larger than the legacy 16 KiB limit.
    let chunk = "\u{1}".repeat(4096);
    let device_side = tokio::spawn(async move {
        let call = loop {
            let msg = ws.next().await.unwrap().unwrap();
            if let Message::Text(text) = msg {
                break serde_json::from_str::<serde_json::Value>(&text).unwrap();
            }
        };
        let call_id = call["call_id"].as_str().unwrap().to_string();
        for n in 0..8 {
            let frame = serde_json::json!({
                "type":"output","call_id":call_id,"stream":"stdout","chunk":chunk
            })
            .to_string();
            assert!(frame.len() > 16_384);
            ws.send(Message::Text(frame)).await.unwrap();
            if n == 3 {
                ws.send(Message::Ping(b"keepalive".to_vec())).await.unwrap();
            }
        }
        ws.send(Message::Text(
            serde_json::json!({
                "type":"result","call_id":call_id,"exit_code":0,"timed_out":false,"timeout":"5s"
            })
            .to_string(),
        ))
        .await
        .unwrap();
        let mut ponged = false;
        while let Ok(Some(Ok(msg))) =
            tokio::time::timeout(std::time::Duration::from_millis(200), ws.next()).await
        {
            ponged |= matches!(msg, Message::Pong(ref p) if p == b"keepalive");
        }
        ponged
    });

    let reply = app
        .route(
            Context::PublicTls,
            peer(),
            mcp(
                &agent.token,
                serde_json::json!({
                    "jsonrpc":"2.0","id":7,"method":"tools/call",
                    "params":{"name":"call_device_tool","arguments":{
                        "device_id": device.id, "tool":"dump","args":{}
                    }}
                }),
            ),
        )
        .await;
    let body: serde_json::Value = serde_json::from_str(reply.body()).unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    let result: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(result["exit_code"], 0, "{text:.200}");
    assert_eq!(result["stdout"].as_str().unwrap().len(), 8 * 4096);
    assert!(device_side.await.unwrap(), "ping answered during the call");
}

#[tokio::test]
async fn standard_session_hello_applies_display_name() {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{protocol::Role, Message};
    use tokio_tungstenite::WebSocketStream;

    let (_dir, app, _) = make();
    provision(&app).await;
    let (agent, device) = sign_in(&app, "Before rename").await;
    let device_id = device.id.clone();
    let (server_io, client_io) = tokio::io::duplex(1 << 20);
    let server = WebSocketStream::from_raw_socket(
        server_io,
        Role::Server,
        Some(super::super::transport::ws_config(true)),
    )
    .await;
    tokio::spawn(super::super::standard_access::session(app.clone(), server));
    let mut ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    ws.send(Message::Text(
        serde_json::json!({
            "type": "hello",
            "device_token": device.token,
            "tools": [],
            "display_name": "Published on connect",
        })
        .to_string(),
    ))
    .await
    .unwrap();
    let ready = ws.next().await.unwrap().unwrap();
    assert!(ready.to_text().unwrap().contains("ready"));

    let listed = app
        .route(
            Context::PublicTls,
            peer(),
            mcp(
                &agent.token,
                serde_json::json!({"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}),
            ),
        )
        .await;
    let body: serde_json::Value = serde_json::from_str(listed.body()).unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    let devices: serde_json::Value = serde_json::from_str(text).unwrap();
    let row = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"].as_str() == Some(device_id.as_str()))
        .expect("device listed");
    assert_eq!(row["display_name"], "Published on connect");
}

#[tokio::test]
async fn enroll_stores_exact_display_name_and_allows_duplicates() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let (agent, _) = sign_in(&app, "Office Mac").await;
    let first = bind_device(&app, &agent, "Shared label").await;
    let second = bind_device(&app, &agent, "Shared label").await;
    assert_ne!(first.id, second.id);
    let listed = app
        .route(
            Context::PublicTls,
            peer(),
            mcp(
                &agent.token,
                serde_json::json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}),
            ),
        )
        .await;
    let body: serde_json::Value = serde_json::from_str(listed.body()).unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    let devices: serde_json::Value = serde_json::from_str(text).unwrap();
    let names: Vec<_> = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["display_name"].as_str())
        .collect();
    assert!(names.iter().filter(|n| **n == "Shared label").count() >= 2);
    assert!(names.contains(&"Office Mac"));
}

#[tokio::test]
async fn invalid_enroll_display_name_is_rejected() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let client_id = register(&app).await;
    let code = page_code(&authorize(&app, &client_id, "bad-name").await);
    let key = SigningKey::generate(&mut rand::thread_rng());
    for bad in ["", "   ", &"x".repeat(65), "bad\u{0007}name"] {
        let resp = begin(&app, &key, &code, bad).await;
        assert_eq!(resp.status(), 400, "name={bad:?} body={}", resp.body());
    }
}

#[tokio::test]
async fn dcr_register_accepts_more_than_four_redirect_uris() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let redirects: Vec<String> = (0..5)
        .map(|i| format!("http://127.0.0.1:{}/callback", 54000 + i))
        .collect();
    let body = serde_json::json!({
        "client_name": "multi-callback",
        "redirect_uris": redirects,
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    let register_req = hyper::Request::builder()
        .method("POST")
        .uri("/oauth/register")
        .header("host", "owner.example:8844")
        .header("content-type", "application/json")
        .body(body.to_string())
        .unwrap();
    let registered = app.route(Context::PublicTls, peer(), register_req).await;
    assert_eq!(registered.status(), 201, "{}", registered.body());
    let doc: serde_json::Value = serde_json::from_str(registered.body()).unwrap();
    assert_eq!(doc["redirect_uris"].as_array().unwrap().len(), 5);
}

type DeviceSocket = tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>;

/// A device session over an in-memory socket, after `hello` and `ready`.
async fn live_device(app: &std::sync::Arc<OwnerApp>, device: &Device) -> DeviceSocket {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{protocol::Role, Message};
    use tokio_tungstenite::WebSocketStream;

    let (server_io, client_io) = tokio::io::duplex(1 << 20);
    let server = WebSocketStream::from_raw_socket(
        server_io,
        Role::Server,
        Some(super::super::transport::ws_config(true)),
    )
    .await;
    tokio::spawn(super::super::standard_access::session(app.clone(), server));
    let mut ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    ws.send(Message::Text(
        serde_json::json!({"type":"hello","device_token":device.token,"tools":[{"name":"build"}]})
            .to_string(),
    ))
    .await
    .unwrap();
    let ready = ws.next().await.unwrap().unwrap();
    assert!(ready.to_text().unwrap().contains("ready"));
    ws
}

async fn next_frame(ws: &mut DeviceSocket) -> Option<serde_json::Value> {
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("frame within 5s")?
            .ok()?;
        match msg {
            Message::Text(text) => return serde_json::from_str(&text).ok(),
            Message::Close(_) => return None,
            _ => {}
        }
    }
}

fn call_build(agent: &Agent, device: &Device, id: u64) -> hyper::Request<String> {
    mcp(
        &agent.token,
        serde_json::json!({
            "jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"call_device_tool","arguments":{
                "device_id": device.id, "tool":"build","args":{"target":"release"}
            }}
        }),
    )
}

fn standard_audit(dir: &tempfile::TempDir) -> Vec<serde_json::Value> {
    let path = dir.path().join("auth/owner-audit.jsonl");
    assert!(fintether_audit::verify_chain(&path).unwrap().ok);
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|record| {
            record["kind"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("standard_"))
        })
        .collect()
}

#[tokio::test]
async fn agent_that_stops_waiting_cancels_the_call_on_the_device() {
    use futures::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let (dir, app, _) = make();
    provision(&app).await;
    let (agent, device) = sign_in(&app, "desk").await;
    let mut ws = live_device(&app, &device).await;

    let waiting = {
        let app = app.clone();
        let request = call_build(&agent, &device, 1);
        tokio::spawn(async move { app.route(Context::PublicTls, peer(), request).await })
    };
    let call = next_frame(&mut ws).await.expect("call frame");
    assert_eq!(call["type"], "call");
    let first_id = call["call_id"].as_str().unwrap().to_string();

    // The agent's connection goes away: its request future is dropped.
    waiting.abort();
    let cancel = next_frame(&mut ws).await.expect("cancel frame");
    assert_eq!(cancel["type"], "cancel");
    assert_eq!(cancel["call_id"], first_id.as_str());

    // The device answers the cancelled call late; the session stays usable.
    ws.send(Message::Text(
        serde_json::json!({"type":"result","call_id":first_id,"exit_code":null,"timed_out":false,"error_code":"cancelled"})
            .to_string(),
    ))
    .await
    .unwrap();
    let second = {
        let app = app.clone();
        let request = call_build(&agent, &device, 2);
        tokio::spawn(async move { app.route(Context::PublicTls, peer(), request).await })
    };
    let call = next_frame(&mut ws).await.expect("second call frame");
    let second_id = call["call_id"].as_str().unwrap().to_string();
    assert_ne!(second_id, first_id);
    ws.send(Message::Text(
        serde_json::json!({"type":"result","call_id":second_id,"exit_code":0,"timed_out":false,"timeout":"5s"})
            .to_string(),
    ))
    .await
    .unwrap();
    let reply = second.await.unwrap();
    let body: serde_json::Value = serde_json::from_str(reply.body()).unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("\"exit_code\":0"), "{text}");

    let records = standard_audit(&dir);
    let results: Vec<(&str, &str)> = records
        .iter()
        .map(|r| {
            (
                r["payload"]["call_id"].as_str().unwrap(),
                r["payload"]["result"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        results,
        vec![
            (first_id.as_str(), "dispatched"),
            (first_id.as_str(), "cancelled"),
            (second_id.as_str(), "dispatched"),
            (second_id.as_str(), "completed"),
        ]
    );
    let first = &records[0]["payload"];
    assert_eq!(first["device_id"], device.id.as_str());
    assert_eq!(first["tool"], "build");
    assert!(first["client_id_digest"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert_eq!(first["args_digest"].as_str().unwrap().len(), 64);
    assert!(
        !records.iter().any(|r| r.to_string().contains("release")),
        "argument values stay out of the audit log"
    );
}

#[tokio::test]
async fn revoking_a_bind_stops_the_running_call_and_ends_the_session() {
    let (dir, app, _) = make();
    provision(&app).await;
    let (agent, device) = sign_in(&app, "desk").await;
    let mut ws = live_device(&app, &device).await;

    let waiting = {
        let app = app.clone();
        let request = call_build(&agent, &device, 1);
        tokio::spawn(async move { app.route(Context::PublicTls, peer(), request).await })
    };
    let call = next_frame(&mut ws).await.expect("call frame");
    let call_id = call["call_id"].as_str().unwrap().to_string();

    let revoked = app
        .route(
            Context::PublicTls,
            peer(),
            json_bearer_request(
                "/v1/device-binds/revoke",
                serde_json::json!({"device_id": device.id}),
                &agent.token,
            ),
        )
        .await;
    assert_eq!(revoked.status(), 200, "{}", revoked.body());

    let cancel = next_frame(&mut ws).await.expect("cancel frame");
    assert_eq!(cancel["type"], "cancel");
    assert_eq!(cancel["call_id"], call_id.as_str());
    assert!(next_frame(&mut ws).await.is_none(), "the session is closed");

    let reply = waiting.await.unwrap();
    let body: serde_json::Value = serde_json::from_str(reply.body()).unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("\"error_code\":\"revoked\""), "{text}");
    assert_eq!(body["result"]["isError"], true);

    let kinds: Vec<(String, String)> = standard_audit(&dir)
        .iter()
        .map(|r| {
            (
                r["kind"].as_str().unwrap().to_string(),
                r["payload"]["result"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(kinds.contains(&("standard_call".into(), "dispatched".into())));
    assert!(kinds.contains(&("standard_revoke".into(), "revoked".into())));
    assert!(kinds.contains(&("standard_call".into(), "revoked".into())));
}
