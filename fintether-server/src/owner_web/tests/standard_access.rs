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

async fn register_and_token(app: &OwnerApp) -> Agent {
    let body = serde_json::json!({
        "client_name": "coder",
        "redirect_uris": ["http://127.0.0.1:9/callback"],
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
    let client_id = doc["client_id"].as_str().unwrap().to_string();
    let verifier = "a".repeat(64);
    let challenge = s256(&verifier);
    let resource = format!("{ORIGIN}/mcp");
    let redirect = "http://127.0.0.1:9/callback";
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect)
        .append_pair("resource", &resource)
        .append_pair("scope", "fintether.device")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "xyz")
        .finish();
    let authorize = hyper::Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{query}"))
        .header("host", "owner.example:8844")
        .body(String::new())
        .unwrap();
    let redirected = app.route(Context::PublicTls, peer(), authorize).await;
    assert_eq!(redirected.status(), 302, "{}", redirected.body());
    let loc = redirected
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let code = url::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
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
                    ("client_id", &client_id),
                    ("resource", &resource),
                    ("code", &code),
                    ("code_verifier", &verifier),
                    ("redirect_uri", redirect),
                ],
            ),
        )
        .await;
    assert_eq!(token.status(), 200, "{}", token.body());
    let tok: serde_json::Value = serde_json::from_str(token.body()).unwrap();
    Agent {
        client_id,
        token: tok["access_token"].as_str().unwrap().to_string(),
    }
}

async fn bind_device(app: &OwnerApp, agent: &Agent, name: &str) -> (String, SigningKey) {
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
    let key = SigningKey::generate(&mut rand::thread_rng());
    let now = app.clock.now_ms();
    let enroll = PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code.into(),
        public_key_hex: hex::encode(key.verifying_key().as_bytes()),
        platform: PairPlatform::Desktop,
        display_name: Some(name.into()),
        device_key_proof: proof(
            &key,
            KeyProofPurpose::Enroll,
            BTreeMap::from([("code_hash".into(), pairing_code_hash(code).unwrap())]),
            now,
        ),
    };
    let pending = app
        .route(
            Context::PublicTls,
            peer(),
            json_post("/v1/device-binds", &serde_json::to_value(&enroll).unwrap()),
        )
        .await;
    assert_eq!(pending.status(), 200, "{}", pending.body());
    let pending: serde_json::Value = serde_json::from_str(pending.body()).unwrap();
    assert_eq!(pending["agent"]["client_id"], agent.client_id);
    let enrollment_id = pending["enrollment_id"].as_str().unwrap().to_string();
    let again = app
        .route(
            Context::PublicTls,
            peer(),
            json_post("/v1/device-binds", &serde_json::to_value(&enroll).unwrap()),
        )
        .await;
    assert_eq!(again.status(), 400, "binding code is single-use");
    let confirm = PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: enrollment_id.clone(),
        device_key_proof: proof(
            &key,
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), enrollment_id)]),
            app.clock.now_ms(),
        ),
    };
    let confirmed = app
        .route(
            Context::PublicTls,
            peer(),
            json_post(
                "/v1/device-binds/confirm",
                &serde_json::to_value(&confirm).unwrap(),
            ),
        )
        .await;
    assert_eq!(confirmed.status(), 200, "{}", confirmed.body());
    let confirmed: serde_json::Value = serde_json::from_str(confirmed.body()).unwrap();
    (confirmed["device_id"].as_str().unwrap().to_string(), key)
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

    let agent = register_and_token(&app).await;
    let (first, _) = bind_device(&app, &agent, "desk").await;
    let (second, _) = bind_device(&app, &agent, "lab").await;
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
    assert!(ids.contains(&first.as_str()) && ids.contains(&second.as_str()));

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
    let agent = register_and_token(&app).await;
    let (device_id, _) = bind_device(&app, &agent, "desk").await;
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
