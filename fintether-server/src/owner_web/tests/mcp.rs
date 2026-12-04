use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::*;
fn rpc(access: &str, method: &str, params: serde_json::Value) -> Request<String> {
    let mut r = req("POST", "/mcp", ORIGIN, "", &[]);
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    r.headers_mut()
        .insert("authorization", format!("Bearer {access}").parse().unwrap());
    *r.body_mut() =
        serde_json::json!({"jsonrpc":"2.0","id":"fixture-rpc","method":method,"params":params})
            .to_string();
    r
}
#[tokio::test]
async fn owner_mcp_adapter_filters_full_live_grant_and_requires_explicit_workspace_permissions() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 92);
    let y = grant_device(&app, 93);
    let owner = app.state.lock().owner.clone().unwrap();
    // Synthetic liveness for this narrow HTTP authorization test, NOT WSS proof.
    app.live_devices
        .lock()
        .extend([x.device.device_id.clone(), y.device.device_id.clone()]);
    let issued = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &x.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
    };
    let response=app.route(Context::PublicTls,peer(),rpc(&issued.access_token,"initialize",serde_json::json!({"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"reference","version":"test"}}))).await;
    assert_eq!(response.status(), 200, "protected MCP adapter is absent");
    let init: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    for version in ["2025-06-18", "2025-03-26"] {
        let response = app
            .route(
                Context::PublicTls,
                peer(),
                rpc(
                    &issued.access_token,
                    "initialize",
                    serde_json::json!({
                        "protocolVersion": version,
                        "capabilities": {},
                        "clientInfo": {"name": "reference", "version": "test"}
                    }),
                ),
            )
            .await;
        let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
        assert_eq!(
            body["result"]["protocolVersion"].as_str(),
            Some(version),
            "negotiate {version}"
        );
    }
    let bad = app
        .route(
            Context::PublicTls,
            peer(),
            rpc(
                &issued.access_token,
                "initialize",
                serde_json::json!({
                    "protocolVersion": "2099-01-01",
                    "capabilities": {},
                    "clientInfo": {"name": "reference", "version": "test"}
                }),
            ),
        )
        .await;
    let unknown: serde_json::Value = serde_json::from_str(bad.body()).unwrap();
    assert_eq!(
        unknown["result"]["protocolVersion"], "2025-06-18",
        "unknown initialize version falls back to latest supported"
    );
    let mut dup = rpc(
        &issued.access_token,
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "reference", "version": "test"}
        }),
    );
    dup.headers_mut()
        .append("mcp-protocol-version", "2024-11-05".parse().unwrap());
    dup.headers_mut()
        .append("mcp-protocol-version", "2024-11-05".parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), dup).await.status(),
        400,
        "duplicate MCP-Protocol-Version header"
    );
    let mut non_utf8 = rpc(
        &issued.access_token,
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "reference", "version": "test"}
        }),
    );
    non_utf8.headers_mut().insert(
        "mcp-protocol-version",
        hyper::header::HeaderValue::from_bytes(b"2025-06-18\xff").unwrap(),
    );
    assert_eq!(
        app.route(Context::PublicTls, peer(), non_utf8)
            .await
            .status(),
        400,
        "non-UTF-8 MCP-Protocol-Version header"
    );
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            rpc(&issued.access_token, "tools/list", serde_json::json!({})),
        )
        .await;
    let list: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(
        tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec![
            "cancel_task",
            "get_task",
            "list_devices",
            "call_device_tool",
            "get_device_environments",
            "create_device_workspace",
            "plan_workspace_environment",
            "prepare_workspace_environment",
            "get_environment_preparation",
            "cancel_environment_preparation",
            "inspect_device_workspace",
            "put_workspace_content",
            "publish_workspace_revision",
            "read_workspace_content",
            "run_workspace_action",
            "get_workspace_execution",
            "cancel_workspace_execution",
            "list_workspace_artifacts"
        ]
    );
    assert_eq!(tools[0]["inputSchema"]["additionalProperties"], false);
    assert_eq!(
        tools[0]["inputSchema"]["required"],
        serde_json::json!(["request_id"])
    );
    let call = || {
        rpc(
            &issued.access_token,
            "tools/call",
            serde_json::json!({"name":"list_devices","arguments":{}}),
        )
    };
    let response = app.route(Context::PublicTls, peer(), call()).await;
    let result: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    let devices: serde_json::Value =
        serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(devices.as_array().unwrap().len(), 1);
    assert_eq!(devices[0]["device_id"], x.device.device_id);
    assert_eq!(devices[0]["online"], true);
    assert_eq!(devices[0]["callable"], false);
    assert!(!response.body().contains(&y.device.device_id));
    let response=app.route(Context::PublicTls,peer(),rpc(&issued.access_token,"tools/call",serde_json::json!({"name":"run_workspace_action","arguments":{"device_id":x.device.device_id,"request":{"workspace_id":"a".repeat(64),"revision":"b".repeat(64),"environment_id":"c".repeat(64),"action":"run","entrypoint":"src/main.py","args":[],"timeout_seconds":30,"idempotency_key":uuid::Uuid::new_v4().to_string()}}}))).await;
    let denied: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(denied["result"]["isError"], true);
    let detail: serde_json::Value =
        serde_json::from_str(denied["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(detail["error_code"], "grant_denied");
    for name in [
        "call_device_tool",
        "get_task",
        "cancel_task",
        "delegate_task",
        "fs_write",
    ] {
        let response=app.route(Context::PublicTls,peer(),rpc(&issued.access_token,"tools/call",serde_json::json!({"name":name,"arguments":{"device_id":y.device.device_id,"tool":"fs_write","args":{}}}))).await;
        let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
        assert_eq!(body["error"]["code"], -32602);
    }
    let (cookie, _) = login(&app).await;
    let mut request = call();
    request
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), request)
            .await
            .status(),
        401
    );
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            rpc(&x.device_token, "tools/list", serde_json::json!({}))
        )
        .await
        .status(),
        401
    );
    let mut foreign = serde_json::to_value(&owner).unwrap();
    foreign["subject"] = serde_json::json!("foreign-subject");
    app.state.lock().owner = Some(serde_json::from_value(foreign).unwrap());
    assert_eq!(
        app.route(Context::PublicTls, peer(), call()).await.status(),
        401
    );
    app.state.lock().owner = Some(owner.clone());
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
    assert_eq!(
        app.route(Context::PublicTls, peer(), call()).await.status(),
        401
    );
}
#[tokio::test]
async fn owner_audit_reopen_refuses_tampering_and_nonprivate_files() {
    let (dir, app, clock) = make();
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    app.owner_audit
        .cimd(
            &owner,
            "https://client.example/doc?secret=FIXTURE_QUERY_SECRET",
            "accepted",
            "https",
        )
        .unwrap();
    drop(app);
    let path = dir.path().join("auth/owner-audit.jsonl");
    let original = std::fs::read_to_string(&path).unwrap();
    assert!(!original.contains("FIXTURE_QUERY_SECRET"));
    let altered = original.replace("accepted", "rejected");
    std::fs::write(&path, altered).unwrap();
    assert!(
        OwnerApp::open_with_clock(
            dir.path().join("auth/owner.sqlite3"),
            ORIGIN,
            SETUP,
            clock.clone()
        )
        .is_err(),
        "tampered audit must not reopen"
    );
    std::fs::write(&path, original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(OwnerApp::open_with_clock(
            dir.path().join("auth/owner.sqlite3"),
            ORIGIN,
            SETUP,
            clock
        )
        .is_err());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}

#[tokio::test]
async fn owner_signed_read_is_a_supported_resource_method_not_inventory_only() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 94);
    let owner = app.state.lock().owner.clone().unwrap();
    let issued = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &x.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
    };
    let r = app
        .route(
            Context::PublicTls,
            peer(),
            rpc(&issued.access_token, "tools/list", serde_json::json!({})),
        )
        .await;
    let body: serde_json::Value = serde_json::from_str(r.body()).unwrap();
    assert!(
        body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == "call_device_tool"),
        "signed read resource adapter absent"
    );
}

#[tokio::test]
async fn owner_mcp_adapter_accepts_request_meta_but_still_rejects_bad_tool_arguments() {
    let (_dir, app, _) = make();
    provision(&app).await;
    let x = grant_device(&app, 95);
    let owner = app.state.lock().owner.clone().unwrap();
    let issued = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &x.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
    };
    let send = |method: &'static str, params: serde_json::Value| {
        let request = rpc(&issued.access_token, method, params);
        let app = &app;
        async move {
            let response = app.route(Context::PublicTls, peer(), request).await;
            let status = response.status();
            let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
            (status, body)
        }
    };
    let meta = serde_json::json!({"progressToken": "cursor-progress-1"});
    let (_, list) = send("tools/list", serde_json::json!({"_meta": meta})).await;
    assert!(
        list["result"]["tools"]
            .as_array()
            .is_some_and(|t| !t.is_empty()),
        "tools/list with _meta: {list}"
    );
    let (_, devices) = send(
        "tools/call",
        serde_json::json!({"name":"list_devices","arguments":{},"_meta":meta}),
    )
    .await;
    assert_eq!(devices["result"]["isError"], false, "{devices}");
    let read = serde_json::json!({"device_id":x.device.device_id,"tool":"fs_read","args":{"path":"hello.txt"},"intent":"read"});
    let (_, accepted) = send(
        "tools/call",
        serde_json::json!({"name":"call_device_tool","arguments":read,"_meta":meta}),
    )
    .await;
    assert!(
        accepted.get("error").is_none() && accepted["result"]["content"].is_array(),
        "call_device_tool with _meta.progressToken reaches dispatch: {accepted}"
    );
    for bad in [
        serde_json::json!({"name":"call_device_tool","arguments":{"device_id":x.device.device_id,"tool":"fs_read","args":{"path":"hello.txt"},"intent":"read","unexpected":true},"_meta":meta}),
        serde_json::json!({"name":"call_device_tool","arguments":{"device_id":x.device.device_id,"tool":"fs_read","args":"hello.txt","intent":"read"},"_meta":meta}),
        serde_json::json!({"name":"call_device_tool","arguments":{"device_id":x.device.device_id,"tool":"fs_read","args":{"path":"hello.txt"},"intent":"read","_meta":meta}}),
        serde_json::json!({"name":"call_device_tool","arguments":read,"_meta":"not-an-object"}),
        serde_json::json!({"name":"call_device_tool","arguments":read,"progressToken":"top-level"}),
    ] {
        let (_, body) = send("tools/call", bad.clone()).await;
        assert_eq!(body["error"]["code"], -32602, "{bad} -> {body}");
        assert_eq!(body["error"]["message"], "invalid_tool_arguments", "{bad}");
    }
    let (_, body) = send("tools/list", serde_json::json!({"_meta": meta, "extra": 1})).await;
    assert_eq!(body["error"]["message"], "invalid_params");
    let mut note = rpc(
        &issued.access_token,
        "notifications/initialized",
        serde_json::json!({"_meta": meta}),
    );
    *note.body_mut() = serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":meta}}).to_string();
    assert_eq!(
        app.route(Context::PublicTls, peer(), note).await.status(),
        202
    );
}
