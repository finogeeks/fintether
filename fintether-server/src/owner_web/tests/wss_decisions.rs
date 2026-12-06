use super::workspace_target::workspace_target_dir;
use super::*;
pub(super) fn decision_frame(
    base: &OwnerFrame,
    seq: u64,
    method: &str,
    id: &str,
    params: serde_json::Value,
) -> OwnerFrame {
    let mut r = copy_frame(base);
    r.envelope.seq = seq;
    r.envelope.payload = EnvelopePayload::Mcp(McpFrame {
        jsonrpc: "2.0".into(),
        id: Some(serde_json::json!(id)),
        method: Some(method.into()),
        params: Some(params),
        result: None,
        error: None,
    });
    r
}
pub(super) type DecisionBinding<'a> = (&'a VerifyingKey, &'a str, &'a Principal, &'a str);
pub(super) async fn decision_reply<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    binding: DecisionBinding<'_>,
    seq: u64,
    call: &ReadCall,
) -> anyhow::Result<ReadResult> {
    let (key, origin, owner, id) = binding;
    let frame = peer_frame(ws).await?;
    frame.verify(
        key,
        Role::Device,
        origin,
        owner,
        id,
        seq,
        fintether_protocol::envelope::now_ms(),
    )?;
    let EnvelopePayload::Mcp(m) = frame.envelope.payload else {
        anyhow::bail!("signed result required")
    };
    anyhow::ensure!(
        m.method.is_none() && m.id == Some(serde_json::json!(call.call_id)) && m.error.is_none(),
        "operation correlation"
    );
    let result: ReadResult =
        serde_json::from_value(m.result.ok_or_else(|| anyhow::anyhow!("result required"))?)?;
    anyhow::ensure!(result.matches(call), "full request digest result binding");
    Ok(result)
}
#[tokio::test]
async fn actual_daemon_signed_decision_hostile_fields_and_terminal_redelivery() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new().await;
    let mut checks = 0;
    let result = async {
        let binary = workspace_target_dir().join("debug/fintetherd");
        anyhow::ensure!(binary.is_file(), "build actual daemon first");
        for (index, mode) in [
            "drop:request_id",
            "drop:device_id",
            "drop:call_id",
            "drop:tool",
            "drop:intent",
            "drop:args_digest",
            "drop:nonce",
            "drop:expires_at",
            "drop:decided_at",
            "drop:decision",
            "alter:request_id",
            "alter:device_id",
            "alter:call_id",
            "alter:tool",
            "alter:intent",
            "alter:args_digest",
            "alter:nonce",
            "alter:expires_at",
            "alter:decided_at",
            "alter:decision",
            "swap:request_id",
            "swap:call_id",
            "swap:args_digest",
            "swap:nonce",
            "call:client",
            "call:grant",
            "call:content",
            "operation",
            "session",
            "sequence",
            "signature",
            "signer-key",
            "owner",
            "envelope-replay",
            "fresh-duplicate",
            "deny-duplicate",
        ]
        .iter()
        .enumerate()
        {
            eprintln!("SIGNED_DECISION case={mode}");
            let dir = f.dir.path().join(format!("decision-hostile-{index}"));
            std::fs::create_dir(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            let root = dir.join("read-root");
            std::fs::create_dir(&root)?;
            let oracle = format!("owned-read-oracle-{}", uuid::Uuid::new_v4());
            std::fs::write(root.join("oracle.txt"), &oracle)?;
            let policy = dir.join("policy.json");
            std::fs::write(
                &policy,
                br#"{"default":"deny","tiers":{"read":"allow","write":"allow"}}"#,
            )?;
            std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600))?;
            std::fs::write(dir.join("device.key"), f.key.to_bytes())?;
            std::fs::set_permissions(
                dir.join("device.key"),
                std::fs::Permissions::from_mode(0o600),
            )?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let origin = format!("https://localhost:{}", listener.local_addr()?.port());
            fintether_agent::pairing_state::PairingPins::new(
                origin.clone(),
                f.id.clone(),
                hex::encode(f.key.verifying_key().as_bytes()),
                f.owner.clone(),
                f.app.signer.public_key_hex(),
                f.token.clone(),
                f.app.clock.now() * 1000,
            )?
            .publish_new(dir.join("pairing.json"))?;
            let pins = std::fs::read(dir.join("pairing.json"))?;
            let tls = crate::tls::ReloadableTls::load(
                &f.dir.path().join("cert.pem"),
                &f.dir.path().join("key.pem"),
            )?;
            let signer = f.app.signer.clone();
            let key = f.key.verifying_key();
            let expected_owner = f.owner.clone();
            let id = f.id.clone();
            let expected = oracle.clone();
            let mode = *mode;
            let target_root = root.clone();
            let peer = tokio::spawn(async move {
                let (stream, _) = listener.accept().await?;
                let mut ws = tokio_tungstenite::accept_async(tls.accept(stream).await?).await?;
                let hello = peer_frame(&mut ws).await?;
                hello.verify(
                    &key,
                    Role::Device,
                    &origin,
                    &expected_owner,
                    &id,
                    1,
                    fintether_protocol::envelope::now_ms(),
                )?;
                let count = match &hello.envelope.payload {
                    EnvelopePayload::Hello(h) => h.connection_count,
                    _ => anyhow::bail!("hello"),
                };
                let nonce = hex::encode(rand::random::<[u8; 32]>());
                let now = fintether_protocol::envelope::now_ms();
                let mut out = copy_frame(&hello);
                out.role = Role::Gateway;
                out.signing_key_id = Some(signer.signing_key_id().into());
                out.envelope.call_id = nonce.clone();
                out.envelope.payload =
                    EnvelopePayload::AuthChallenge(fintether_protocol::auth::DeviceAuthChallenge {
                        v: 1,
                        device_id: id.clone(),
                        nonce: nonce.clone(),
                        connection_count: count,
                        issued_unix_ms: now,
                        expires_unix_ms: now + 10000,
                    });
                gateway_send(&mut ws, signer.as_ref(), copy_frame(&out)).await?;
                let proof = peer_frame(&mut ws).await?;
                proof.verify(
                    &key,
                    Role::Device,
                    &origin,
                    &expected_owner,
                    &id,
                    2,
                    fintether_protocol::envelope::now_ms(),
                )?;
                out.envelope.seq = 2;
                out.envelope.payload =
                    EnvelopePayload::Welcome(fintether_protocol::hello::DeviceWelcome {
                        gateway_keys: signer.current_public_roster(&expected_owner.tenant_id)?,
                        v: 1,
                        device_id: id.clone(),
                        gateway_public_key: signer.public_key_hex(),
                        heartbeat_interval_secs: 1,
                        server_time_unix_ms: now,
                        session_nonce: nonce.clone(),
                        enrolled_user_id: None,
                    });
                gateway_send(&mut ws, signer.as_ref(), copy_frame(&out)).await?;
                let hb = peer_frame(&mut ws).await?;
                hb.verify(
                    &key,
                    Role::Device,
                    &origin,
                    &expected_owner,
                    &id,
                    3,
                    fintether_protocol::envelope::now_ms(),
                )?;
                anyhow::ensure!(
                    matches!(
                        hb.envelope.payload,
                        EnvelopePayload::Heartbeat { seq: 3, .. }
                    ),
                    "healthy heartbeat before fault"
                );
                out.envelope.seq = 3;
                out.envelope.payload = EnvelopePayload::Heartbeat {
                    seq: 3,
                    policy_version: None,
                    display_name: None,
                };
                gateway_send(&mut ws, signer.as_ref(), copy_frame(&out)).await?;
                let args = fintether_protocol::owner_read::ReadArguments {
                    path: "approved.txt".into(),
                    content: Some(expected.clone()),
            ..Default::default()
        };
                let call = ReadCall {
                    call_id: uuid::Uuid::new_v4().to_string(),
                    client_id: "https://decision-client.example/metadata".into(),
                    grant_id: "explicit-fixture-write-grant".into(),
                    device_id: id.clone(),
                    tool: "fs_write".into(),
                    args_digest: ReadCall::args_digest(&args)?,
                    arguments: args,
                    intent: ToolIntent::Write,
                    expires_at: fintether_protocol::envelope::now_ms() + 10000,
                };
                let mut local = 0;
                let mut tx = 4u64;
                let mut rx = 4u64;
                let first = decision_frame(
                    &out,
                    tx,
                    "owner/read",
                    &call.call_id,
                    serde_json::to_value(&call)?,
                );
                gateway_send(&mut ws, signer.as_ref(), first).await?;
                tx += 1;
                let paused =
                    decision_reply(&mut ws, (&key, &origin, &expected_owner, &id), rx, &call)
                        .await?;
                rx += 1;
                let needs = paused
                    .approval
                    .ok_or_else(|| anyhow::anyhow!("actual write pause required"))?;
                anyhow::ensure!(
                    !target_root.join("approved.txt").exists(),
                    "pause cannot write"
                );
                local += 1;
                let mut good = fintether_protocol::owner_read::ApprovalDecision::from_needs(
                    &needs,
                    "approve",
                    fintether_protocol::envelope::now_ms(),
                );
                let mut wire = serde_json::json!({"call":call,"decision":good});
                if mode.starts_with("swap:") {
                    let mut second = call.clone();
                    second.call_id = uuid::Uuid::new_v4().to_string();
                    second.arguments.path = "second.txt".into();
                    second.args_digest = ReadCall::args_digest(&second.arguments)?;
                    gateway_send(
                        &mut ws,
                        signer.as_ref(),
                        decision_frame(
                            &out,
                            tx,
                            "owner/read",
                            &second.call_id,
                            serde_json::to_value(&second)?,
                        ),
                    )
                    .await?;
                    tx += 1;
                    let second_needs =
                        decision_reply(&mut ws, (&key, &origin, &expected_owner, &id), rx, &second)
                            .await?
                            .approval
                            .ok_or_else(|| anyhow::anyhow!("second actual pause required"))?;
                    rx += 1;
                    let second_decision = serde_json::to_value(
                        fintether_protocol::owner_read::ApprovalDecision::from_needs(
                            &second_needs,
                            "approve",
                            fintether_protocol::envelope::now_ms(),
                        ),
                    )?;
                    let field = mode.strip_prefix("swap:").unwrap();
                    wire["decision"][field] = second_decision[field].clone();
                }
                if let Some(field) = mode.strip_prefix("drop:") {
                    wire["decision"].as_object_mut().unwrap().remove(field);
                }
                if let Some(field) = mode.strip_prefix("alter:") {
                    wire["decision"][field] = match field {
                        "expires_at" | "decided_at" => serde_json::json!(0),
                        "intent" => serde_json::json!("read"),
                        _ => serde_json::json!("altered"),
                    };
                }
                if mode == "call:client" {
                    wire["call"]["client_id"] =
                        serde_json::json!("https://other-client.example/doc");
                }
                if mode == "call:grant" {
                    wire["call"]["grant_id"] = serde_json::json!("other-grant");
                }
                if mode == "call:content" {
                    let mut changed = call.clone();
                    changed.arguments.content = Some("SUBSTITUTED_CONTENT".into());
                    changed.args_digest = ReadCall::args_digest(&changed.arguments)?;
                    wire["call"] = serde_json::to_value(changed)?;
                }
                if mode == "deny-duplicate" {
                    wire["decision"]["decision"] = serde_json::json!("deny");
                }
                let expected_call: ReadCall = serde_json::from_value(wire["call"].clone())?;
                let mut request =
                    decision_frame(&out, tx, "owner/approval_decision", &call.call_id, wire);
                if mode == "operation" {
                    if let EnvelopePayload::Mcp(m) = &mut request.envelope.payload {
                        m.id = Some(serde_json::json!("wrong-operation"));
                    }
                }
                if mode == "session" {
                    request.envelope.call_id = "old-session".into();
                }
                if mode == "sequence" {
                    request.envelope.seq += 1;
                }
                if mode == "signer-key" {
                    request.signing_key_id = Some("unrelated-key".into());
                }
                if mode == "owner" {
                    request.owner.subject = "other-owner".into();
                }
                if mode == "signature" {
                    request.signature = "00".repeat(64);
                    ws.send(tokio_tungstenite::tungstenite::Message::Text(
                        serde_json::to_string(&request)?,
                    ))
                    .await?;
                } else {
                    gateway_send(&mut ws, signer.as_ref(), copy_frame(&request)).await?;
                }
                tx += 1;
                // Malformed decision bodies are rejected with a signed approval_denied
                // result frame (parse/ binding failure), not a bare connection close.
                let fatal = matches!(
                    mode,
                    "operation" | "session" | "sequence" | "signature" | "signer-key" | "owner"
                );
                if fatal {
                    let received = tokio::time::timeout(Duration::from_secs(15), ws.next()).await?;
                    anyhow::ensure!(
                        !matches!(
                            received,
                            Some(Ok(tokio_tungstenite::tungstenite::Message::Text(_)))
                        ),
                        "bad signed decision context must close without result"
                    );
                    anyhow::ensure!(
                        !target_root.join("approved.txt").exists(),
                        "bad decision cannot write"
                    );
                    local += 2;
                } else {
                    let first_result = decision_reply(
                        &mut ws,
                        (&key, &origin, &expected_owner, &id),
                        rx,
                        &expected_call,
                    )
                    .await?;
                    rx += 1;
                    let positive = matches!(mode, "fresh-duplicate" | "envelope-replay");
                    if !positive {
                        anyhow::ensure!(
                            first_result.result.is_none()
                                && first_result.error_code.as_deref() == Some("approval_denied")
                                && !target_root.join("approved.txt").exists(),
                            "hostile bound fields cannot execute or expose data"
                        );
                        local += 1;
                    }
                    if mode.starts_with("drop:") {
                        let _ = ws.close(Some(
                            tokio_tungstenite::tungstenite::protocol::CloseFrame {
                                code:
                                    tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy,
                                reason: "adversarial fixture complete".into(),
                            },
                        ))
                        .await;
                    } else if mode == "deny-duplicate" {
                        request.envelope.seq = tx;
                        gateway_send(&mut ws, signer.as_ref(), request).await?;
                        tx += 1;
                        let cached = decision_reply(
                            &mut ws,
                            (&key, &origin, &expected_owner, &id),
                            rx,
                            &call,
                        )
                        .await?;
                        rx += 1;
                        anyhow::ensure!(
                            serde_json::to_value(cached)? == serde_json::to_value(first_result)?,
                            "denied terminal redelivery must be idempotent"
                        );
                        local += 1;
                        gateway_send(
                            &mut ws,
                            signer.as_ref(),
                            decision_frame(
                                &out,
                                tx,
                                "owner/approval_decision",
                                &call.call_id,
                                serde_json::json!({"call":call,"decision":good}),
                            ),
                        )
                        .await?;
                        let denied = decision_reply(
                            &mut ws,
                            (&key, &origin, &expected_owner, &id),
                            rx,
                            &call,
                        )
                        .await?;
                        anyhow::ensure!(
                            denied.result.is_none() && !target_root.join("approved.txt").exists(),
                            "later approve cannot revive terminal deny"
                        );
                        local += 1;
                    } else {
                        let mut active = call.clone();
                        if !positive {
                            active.call_id = uuid::Uuid::new_v4().to_string();
                            active.args_digest = ReadCall::args_digest(&active.arguments)?;
                            gateway_send(
                                &mut ws,
                                signer.as_ref(),
                                decision_frame(
                                    &out,
                                    tx,
                                    "owner/read",
                                    &active.call_id,
                                    serde_json::to_value(&active)?,
                                ),
                            )
                            .await?;
                            tx += 1;
                            let repaused = decision_reply(
                                &mut ws,
                                (&key, &origin, &expected_owner, &id),
                                rx,
                                &active,
                            )
                            .await?;
                            rx += 1;
                            let fresh = repaused
                                .approval
                                .ok_or_else(|| anyhow::anyhow!("fresh pause required after hostile denial"))?;
                            good = fintether_protocol::owner_read::ApprovalDecision::from_needs(
                                &fresh,
                                "approve",
                                fintether_protocol::envelope::now_ms(),
                            );
                        }
                        let final_result = if positive {
                            first_result
                        } else {
                            gateway_send(
                                &mut ws,
                                signer.as_ref(),
                                decision_frame(
                                    &out,
                                    tx,
                                    "owner/approval_decision",
                                    &active.call_id,
                                    serde_json::json!({"call":active,"decision":good}),
                                ),
                            )
                            .await?;
                            tx += 1;
                            let r = decision_reply(
                                &mut ws,
                                (&key, &origin, &expected_owner, &id),
                                rx,
                                &active,
                            )
                            .await?;
                            rx += 1;
                            r
                        };
                        anyhow::ensure!(
                            final_result.result.is_some()
                                && std::fs::read_to_string(target_root.join("approved.txt"))?
                                    == expected,
                            "only exact legitimate decision executes real write once"
                        );
                        local += 1;
                        std::fs::write(target_root.join("approved.txt"), "TERMINAL_SENTINEL")?;
                        if mode == "envelope-replay" {
                            gateway_send(&mut ws, signer.as_ref(), request).await?;
                            let received =
                                tokio::time::timeout(Duration::from_secs(15), ws.next()).await?;
                            anyhow::ensure!(
                                !matches!(
                                    received,
                                    Some(Ok(tokio_tungstenite::tungstenite::Message::Text(_)))
                                ),
                                "old signed envelope sequence rejected"
                            );
                            local += 1;
                        } else {
                            // Same decision, fresh signed sequence: data cache, never a repeated effect.
                            gateway_send(
                                &mut ws,
                                signer.as_ref(),
                                decision_frame(
                                    &out,
                                    tx,
                                    "owner/approval_decision",
                                    &active.call_id,
                                    serde_json::json!({"call":active,"decision":good}),
                                ),
                            )
                            .await?;
                            tx += 1;
                            let cached = decision_reply(
                                &mut ws,
                                (&key, &origin, &expected_owner, &id),
                                rx,
                                &active,
                            )
                            .await?;
                            rx += 1;
                            anyhow::ensure!(
                                serde_json::to_value(&cached)?
                                    == serde_json::to_value(&final_result)?,
                                "exact authorization duplicate returns same terminal data"
                            );
                            local += 1;
                            gateway_send(
                                &mut ws,
                                signer.as_ref(),
                                decision_frame(
                                    &out,
                                    tx,
                                    "owner/read",
                                    &active.call_id,
                                    serde_json::to_value(&active)?,
                                ),
                            )
                            .await?;
                            let cached = decision_reply(
                                &mut ws,
                                (&key, &origin, &expected_owner, &id),
                                rx,
                                &active,
                            )
                            .await?;
                            anyhow::ensure!(
                                serde_json::to_value(cached)?
                                    == serde_json::to_value(final_result)?,
                                "operation redelivery returns terminal data without new pause"
                            );
                            local += 1;
                        }
                        anyhow::ensure!(
                            std::fs::read_to_string(target_root.join("approved.txt"))?
                                == "TERMINAL_SENTINEL"
                                && !target_root.join("second.txt").exists(),
                            "zero duplicate/cross-pause file effects"
                        );
                        local += 1;
                    }
                    // Direct result/file/audit refusal oracles above remain mandatory.
                    // Normal/empty close now deliberately retries; explicit Policy ends
                    // this adversarial fixture without disabling production reconnect.
                    let _ = ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                        code:tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy,
                        reason:"adversarial fixture complete".into(),
                    })).await;
                }
                Ok::<_, anyhow::Error>(local)
            });
            let mut child = tokio::process::Command::new(&binary);
            child
                .arg("connect")
                .arg("--data-dir")
                .arg(&dir)
                .arg("--read-root")
                .arg(&root)
                .arg("--write-root")
                .arg(&root)
                .arg("--policy-file")
                .arg(&policy)
                .env_clear()
                .env("FINTETHER_TLS_CA_FILE", f.dir.path().join("cert.pem"))
                .kill_on_drop(true)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let child = child.spawn()?;
            let pid = child.id().unwrap_or(0);
            eprintln!("OWN_RESOURCE started aa9 hostile-decision daemon pid={pid}");
            let output =
                tokio::time::timeout(Duration::from_secs(45), child.wait_with_output()).await??;
            eprintln!("OWN_RESOURCE stopped aa9 hostile-decision daemon pid={pid}");
            checks += peer.await??;
            check(
                !output.status.success()
                    && !String::from_utf8_lossy(&output.stdout).contains(&oracle)
                    && !String::from_utf8_lossy(&output.stderr).contains(&oracle),
                &mut checks,
            )?;
            check(
                std::fs::read(dir.join("pairing.json"))? == pins
                    && std::fs::read(dir.join("device.key"))? == f.key.to_bytes()
                    && std::fs::read_to_string(root.join("oracle.txt"))? == oracle,
                &mut checks,
            )?;
            let audit = dir.join("owner-wss-audit/events.jsonl");
            let records = if audit.exists() {
                std::fs::read_to_string(&audit)?
            } else {
                String::new()
            };
            let successful = records
                .lines()
                .map(serde_json::from_str::<serde_json::Value>)
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .filter(|v| v["kind"] == "tool_call")
                .count();
            let success_expected = !mode.starts_with("drop:")
                && !matches!(
                    mode,
                    "operation"
                        | "session"
                        | "sequence"
                        | "signature"
                        | "signer-key"
                        | "owner"
                        | "deny-duplicate"
                );
            check(
                successful == usize::from(success_expected) && !records.contains(&oracle),
                &mut checks,
            )?;
            if mode.starts_with("drop:") || mode == "operation" {
                check(
                    records.lines().any(|l| {
                        serde_json::from_str::<serde_json::Value>(l)
                            .is_ok_and(|e| e["kind"] == "approval_rejected")
                    }),
                    &mut checks,
                )?;
            }
            check(fintether_audit::verify_chain(&audit)?.ok, &mut checks)?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        result.is_ok(),
        "actual signed decision boundary after {checks} checks: {result:?}"
    );
    eprintln!("PASS actual DEFAULT daemon signed decision missing/alter/swap/full-call/transport/replay/terminal safety: {checks} checks; no forbidden extra write or content; actual filesystem and audit oracles, not fake result success");
}

#[tokio::test]
async fn signed_approval_inflight_grant_unpair_revoke_discard_terminal_data() {
    use fintether_protocol::owner_read::{ApprovalTarget, NeedsApproval};
    let mut checks = 0;
    for mode in ["grant", "unpair", "revoke"] {
        let f = Fixture::new().await;
        let outcome=async {
            let token=access(&f);
            let mut hello=reader_frame(&f,1);hello.daemon.capabilities.push("owner_approval_read_v1".into());
            let (mut ws,nonce)=f.authenticate_frame(1,false,copy_frame(&hello)).await?;
            let initial=http(&f,&token);let (_,call)=command(&f,&mut ws,3).await?;
            let needs=NeedsApproval {request_id:ulid::Ulid::new().to_string(),device_id:call.device_id.clone(),call_id:call.call_id.clone(),tool:call.tool.clone(),intent:call.intent,args_digest:call.args_digest.clone(),policy_version:"fixture-policy".into(),summary:"Fixture paused read, not a device executor".into(),target:ApprovalTarget {kind:"path".into(),value:call.arguments.path.clone()},long_running:false,expires_at:f.app.clock.now()*1000+60000,nonce:hex::encode(rand::random::<[u8;16]>())};
            let mut paused=reply(&f,&hello,&nonce,3,&call);
            if let EnvelopePayload::Mcp(m)=&mut paused.envelope.payload {m.result=Some(serde_json::to_value(ReadResult {call_id:call.call_id.clone(),request_digest:call.digest()?,result:None,error_code:None,approval:Some(needs.clone())})?);}
            f.send(&mut ws,paused).await?;
            let (status,body)=initial.await??;check(status==200&&body.contains(&needs.request_id)&&!body.contains("hostile-result-sentinel"),&mut checks)?;
            // Fixture owner decision uses the same durable store + audit + dispatcher seam as HTTP.
            // It is not fresh-owner HTTP proof or a real device executor success.
            let record=f.app.pairing_store.lock().decide_approval(&f.owner,&needs.request_id,&needs.args_digest,"approve",f.app.signer.signing_key_id(),f.app.clock.now()*1000)?;
            f.app.owner_audit.approval(&record)?;
            let app=f.app.clone();let continuation=tokio::spawn(async move {crate::owner_web::signed_read::continue_approval(&app,&record).await});
            let decision=Fixture::read(&mut ws).await?;f.verify(&decision,4)?;
            let EnvelopePayload::Mcp(m)=decision.envelope.payload else {anyhow::bail!("signed decision required")};
            let dispatch:fintether_protocol::owner_read::ApprovalDispatch=serde_json::from_value(m.params.ok_or_else(||anyhow::anyhow!("canonical dispatch required"))?)?;
            check(m.method.as_deref()==Some("owner/approval_decision")&&dispatch.call.digest()?==call.digest()?&&dispatch.decision.binds(&needs),&mut checks)?;
            let grant=f.app.pairing_store.lock().list_grants(&f.owner)?[0].grant_id.clone();
            match mode {
                "grant"=>{f.app.pairing_store.lock().revoke_grant(&f.owner,&grant,f.app.clock.now()*1000)?;}
                "unpair"=>f.app.pairing_store.lock().unpair(&f.owner,&f.id,f.app.clock.now()*1000)?,
                "revoke"=>f.app.pairing_store.lock().revoke(&f.owner,&f.id,f.app.clock.now()*1000)?,
                _=>unreachable!(),
            }
            f.send(&mut ws,reply(&f,&hello,&nonce,4,&call)).await?;
            let delivered=tokio::time::timeout(Duration::from_secs(4),continuation).await??;
            check(!matches!(delivered,Ok(true)),&mut checks)?;
            let row=f.app.pairing_store.lock().approval_detail(&f.owner,&needs.request_id,f.app.clock.now()*1000)?;
            check(row.state=="cancelled"&&row.result.is_none(),&mut checks)?;
            let (status,body)=http_rpc(&f,&token,serde_json::json!({"jsonrpc":"2.0","id":"poll-revoked","method":"tools/call","params":{"name":"get_task","arguments":{"request_id":needs.request_id}}})).await??;
            check(status==401&&!body.contains("hostile-result-sentinel"),&mut checks)?;
            check(f.app.pairing_store.lock().poll_approval(&f.owner,&grant,&needs.request_id,f.app.clock.now()*1000).is_err(),&mut checks)?;
            let _=ws.close(None).await;absent(&f).await?;check(f.app.read_jobs.available_permits()==16,&mut checks)?;
            Ok::<_,anyhow::Error>(())
        }.await;
        f.stop().await;
        assert!(
            outcome.is_ok(),
            "signed approval result revoke mode={mode}: {outcome:?}"
        );
    }
    eprintln!("PASS actual TLS gateway signed approval in-flight grant/unpair/revoke terminal-data refusal: {checks} checks; correctly bound synthetic peer data discarded, NOT real daemon execution or active cancel proof");
}
