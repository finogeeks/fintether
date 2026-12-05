//! Issue #23: explicit device targets, live directories, and file version fields.
use super::pairing::{
    consent_code, exchange_request, grant_device, oauth_request, register_reference,
};
use super::*;
use crate::pairing_store::{ConsentDecision, PairingStore};
use fintether_protocol::owner_read::ReadResult;
use fintether_protocol::DeviceWorkspaceRoots;
use hyper::Request;
const WORKSPACE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const POLL_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn rpc(access: &str, method: &str, params: serde_json::Value) -> Request<String> {
    let mut r = req("POST", "/mcp", ORIGIN, "", &[]);
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    r.headers_mut()
        .insert("authorization", format!("Bearer {access}").parse().unwrap());
    *r.body_mut() =
        serde_json::json!({"jsonrpc":"2.0","id":"i06-rpc","method":method,"params":params})
            .to_string();
    r
}

fn fixture_workspace_roots() -> DeviceWorkspaceRoots {
    DeviceWorkspaceRoots {
        read_root: "/fixture/read".into(),
        read_root_id: "unix-devino:1:2".into(),
        write_root: Some("/fixture/write".into()),
        write_root_id: Some("unix-devino:1:3".into()),
    }
}

fn issue_token_with_scopes(
    store: &mut PairingStore,
    owner: &fintether_protocol::Principal,
    device: &str,
    scopes: &[&str],
    now: i64,
) -> String {
    let pending = store
        .begin_oauth(owner, "fixture-owner-session", oauth_request(), now)
        .unwrap();
    let location = store
        .consent_oauth(
            owner,
            ConsentDecision {
                session_id: "fixture-owner-session".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: device.into(),
                scope: scopes.iter().map(|s| (*s).to_string()).collect(),
            },
            now,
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
        .token_oauth(owner, exchange_request(&code), now)
        .unwrap()
        .access_token
}

fn tool_json(response: &hyper::Response<String>) -> serde_json::Value {
    let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    serde_json::from_str(body["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

async fn workspace_execution_poll(
    app: &std::sync::Arc<OwnerApp>,
    access: &str,
    device_id: &str,
) -> serde_json::Value {
    tool_json(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                access,
                "tools/call",
                serde_json::json!({
                    "name": "inspect_device_workspace",
                    "arguments": {"device_id": device_id, "workspace_id": WORKSPACE}
                }),
            ),
        )
        .await,
    );
    tool_json(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                access,
                "tools/call",
                serde_json::json!({
                    "name": "get_workspace_execution",
                    "arguments": {
                        "device_id": device_id,
                        "workspace_id": WORKSPACE,
                        "execution_id": WORKSPACE
                    }
                }),
            ),
        )
        .await,
    )
}

#[tokio::test]
async fn list_devices_includes_live_workspace_roots() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 140);
    let owner = app.state.lock().owner.clone().unwrap();
    app.live_devices.lock().insert(x.device.device_id.clone());
    app.live_device_context
        .lock()
        .insert(x.device.device_id.clone(), fixture_workspace_roots());
    let issued = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &x.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
    };
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            rpc(
                &issued.access_token,
                "tools/call",
                serde_json::json!({"name":"list_devices","arguments":{}}),
            ),
        )
        .await;
    let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    let listed: Vec<serde_json::Value> =
        serde_json::from_str(body["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(listed[0]["workspace_roots"]["read_root"], "/fixture/read");
}

#[tokio::test]
async fn read_only_grant_omits_write_roots_from_list_devices_and_fs_read() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 143);
    let owner = app.state.lock().owner.clone().unwrap();
    app.live_devices.lock().insert(x.device.device_id.clone());
    app.live_device_context
        .lock()
        .insert(x.device.device_id.clone(), fixture_workspace_roots());
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    app.read_channels
        .lock()
        .insert(x.device.device_id.clone(), tx);
    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            let _ = job.reply.send(Ok(ReadResult {
                call_id: job.call.call_id.clone(),
                request_digest: job.call.digest().unwrap(),
                result: Some(serde_json::json!({
                    "path": "note.txt",
                    "content": "hello",
                    "content_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                })),
                error_code: None,
                approval: None,
            }));
        }
    });
    let read_access = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        issue_token_with_scopes(&mut s, &owner, &x.device.device_id, &["fs_read"], 1_000_000)
    };
    let listed = tool_json(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &read_access,
                "tools/call",
                serde_json::json!({"name":"list_devices","arguments":{}}),
            ),
        )
        .await,
    );
    let device = listed.as_array().unwrap()[0].clone();
    for roots in [
        &device["workspace_roots"],
        &device["target_prelude"]["workspace_roots"],
    ] {
        assert_eq!(roots["read_root"], "/fixture/read");
        assert!(roots.get("write_root").is_none());
        assert!(roots.get("write_root_id").is_none());
    }
    let read = tool_json(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &read_access,
                "tools/call",
                serde_json::json!({
                    "name":"call_device_tool",
                    "arguments":{
                        "device_id":x.device.device_id,
                        "tool":"fs_read",
                        "args":{"path":"note.txt"},
                        "intent":"read"
                    }
                }),
            ),
        )
        .await,
    );
    let target_roots = &read["target"]["workspace_roots"];
    assert_eq!(target_roots["read_root"], "/fixture/read");
    assert!(target_roots.get("write_root").is_none());
    assert!(target_roots.get("write_root_id").is_none());

    let write_access = {
        let mut s = app.pairing_store.lock();
        issue_token_with_scopes(
            &mut s,
            &owner,
            &x.device.device_id,
            &["fs_read", "fs_write"],
            1_000_001,
        )
    };
    let listed = tool_json(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &write_access,
                "tools/call",
                serde_json::json!({"name":"list_devices","arguments":{}}),
            ),
        )
        .await,
    );
    let device = listed.as_array().unwrap()[0].clone();
    assert_eq!(device["workspace_roots"]["write_root"], "/fixture/write");
    assert_eq!(
        device["workspace_roots"]["write_root_id"],
        "unix-devino:1:3"
    );
    let read = tool_json(
        &app.route(
            Context::PublicTls,
            peer(),
            rpc(
                &write_access,
                "tools/call",
                serde_json::json!({
                    "name":"call_device_tool",
                    "arguments":{
                        "device_id":x.device.device_id,
                        "tool":"fs_read",
                        "args":{"path":"note.txt"},
                        "intent":"read"
                    }
                }),
            ),
        )
        .await,
    );
    assert_eq!(
        read["target"]["workspace_roots"]["write_root"],
        "/fixture/write"
    );
}

#[tokio::test]
async fn enrich_tool_result_reads_live_grant_scope_after_scope_narrowed() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 144);
    let owner = app.state.lock().owner.clone().unwrap();
    app.live_device_context
        .lock()
        .insert(x.device.device_id.clone(), fixture_workspace_roots());
    let _access = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        issue_token_with_scopes(
            &mut s,
            &owner,
            &x.device.device_id,
            &["fs_read", "fs_write"],
            1_000_000,
        )
    };
    let grant_id = {
        let store = app.pairing_store.lock();
        store
            .list_grants(&owner)
            .unwrap()
            .into_iter()
            .find(|g| g.scope.iter().any(|s| s == "fs_write"))
            .unwrap()
            .grant_id
    };
    app.pairing_store
        .lock()
        .replace_grant_scope_for_test(&owner, &grant_id, vec!["fs_read".into()])
        .unwrap();
    let body = super::target_provenance::enrich_tool_result(
        &app,
        &x.device,
        &owner,
        &grant_id,
        "fs_read",
        serde_json::json!({"path": "note.txt", "content": "hello"}),
    );
    let target_roots = &body["target"]["workspace_roots"];
    assert_eq!(target_roots["read_root"], "/fixture/read");
    assert!(target_roots.get("write_root").is_none());
    assert!(target_roots.get("write_root_id").is_none());
}

#[tokio::test]
async fn workspace_execution_poll_honors_grant_scoped_write_roots() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 145);
    let owner = app.state.lock().owner.clone().unwrap();
    app.live_devices.lock().insert(x.device.device_id.clone());
    app.live_device_context
        .lock()
        .insert(x.device.device_id.clone(), fixture_workspace_roots());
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
                    "stdout": {"sha256": POLL_HASH, "size": 9}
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
    let read_access = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        issue_token_with_scopes(
            &mut s,
            &owner,
            &x.device.device_id,
            &["workspace:read", "workspace:execute"],
            1_000_000,
        )
    };
    let read_poll = workspace_execution_poll(&app, &read_access, &x.device.device_id).await;
    assert_eq!(read_poll["stdout"]["sha256"], POLL_HASH);
    let read_roots = &read_poll["target"]["workspace_roots"];
    assert_eq!(read_roots["read_root"], "/fixture/read");
    assert!(read_roots.get("write_root").is_none());

    let write_access = {
        let mut s = app.pairing_store.lock();
        issue_token_with_scopes(
            &mut s,
            &owner,
            &x.device.device_id,
            &["workspace:read", "workspace:execute", "fs_write"],
            1_000_001,
        )
    };
    let write_poll = workspace_execution_poll(&app, &write_access, &x.device.device_id).await;
    assert_eq!(
        write_poll["target"]["workspace_roots"]["write_root"],
        "/fixture/write"
    );
}

#[tokio::test]
async fn call_device_tool_refuses_offline_and_foreign_device_without_fallback() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 141);
    let y = grant_device(&app, 142);
    let owner = app.state.lock().owner.clone().unwrap();
    let issued = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &x.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
    };
    let offline = app
        .route(
            Context::PublicTls,
            peer(),
            rpc(
                &issued.access_token,
                "tools/call",
                serde_json::json!({
                    "name":"call_device_tool",
                    "arguments":{"device_id":x.device.device_id,"tool":"fs_read","args":{"path":"hello.txt"},"intent":"read"}
                }),
            ),
        )
        .await;
    let offline_body: serde_json::Value = serde_json::from_str(offline.body()).unwrap();
    assert!(offline_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("device_unavailable"));
    let foreign = app
        .route(
            Context::PublicTls,
            peer(),
            rpc(
                &issued.access_token,
                "tools/call",
                serde_json::json!({
                    "name":"call_device_tool",
                    "arguments":{"device_id":y.device.device_id,"tool":"fs_read","args":{"path":"hello.txt"},"intent":"read"}
                }),
            ),
        )
        .await;
    let foreign_body: serde_json::Value = serde_json::from_str(foreign.body()).unwrap();
    assert!(foreign_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("grant_denied"));
}
