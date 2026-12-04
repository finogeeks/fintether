//! Issue #23: explicit device targets, live directories, and file version fields.
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::*;
use fintether_protocol::DeviceWorkspaceRoots;
use hyper::Request;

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

#[tokio::test]
async fn list_devices_includes_live_workspace_roots() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 140);
    let owner = app.state.lock().owner.clone().unwrap();
    app.live_devices.lock().insert(x.device.device_id.clone());
    app.live_device_context.lock().insert(
        x.device.device_id.clone(),
        DeviceWorkspaceRoots {
            read_root: "/fixture/read".into(),
            read_root_id: "unix-devino:1:2".into(),
            write_root: Some("/fixture/write".into()),
            write_root_id: Some("unix-devino:1:3".into()),
        },
    );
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
    assert!(
        offline_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("device_unavailable")
    );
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
    assert!(
        foreign_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("grant_denied")
    );
}