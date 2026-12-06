//! Real TLS boundary faults. Malicious peer payloads are NOT real tool successes.
use super::workspace_target::workspace_target_dir;
use super::*;
use crate::pairing_store::{AuthorizeRequest, ClientRegistration, ConsentDecision, TokenRequest};
use base64::Engine;
use fintether_protocol::{
    owner_read::{ReadCall, ReadResult},
    tool::{ToolDescriptor, ToolIntent},
};
use sha2::Digest;
fn reader_frame(f: &Fixture, count: u64) -> OwnerFrame {
    let mut h = f.device_frame(count);
    h.daemon.capabilities.push("owner_signed_read_v1".into());
    if let EnvelopePayload::Hello(v) = &mut h.envelope.payload {
        v.tools = vec![ToolDescriptor {
            name: "fs_read".into(),
            description: "bounded test reader".into(),
            intent: ToolIntent::Read,
            input_schema: serde_json::json!({}),
            long_running: false,
        }];
    }
    h
}
fn access(f: &Fixture) -> String {
    access_scope(f, "fs_read")
}
fn access_scope(f: &Fixture, tool: &str) -> String {
    let mut s = f.app.pairing_store.lock();
    let now = f.app.clock.now() * 1000;
    let client = "https://read-client.example/metadata";
    if s.list_grants(&f.owner).unwrap().is_empty() {
        s.register_oauth_client(
            &f.owner,
            ClientRegistration {
                client_id: client.into(),
                client_name: "Unverified fixture".into(),
                redirect_uris: vec!["http://127.0.0.1:1/callback".into()],
            },
        )
        .unwrap();
    }
    let resource = format!("{}/mcp", f.app.origin);
    let pending = s
        .begin_oauth(
            &f.owner,
            "explicit-fixture-owner",
            AuthorizeRequest {
                response_type: "code".into(),
                client_id: client.into(),
                redirect_uri: "http://127.0.0.1:1/callback".into(),
                resource: resource.clone(),
                scope: "fintether.device".into(),
                code_challenge: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sha2::Sha256::digest("v".repeat(64))),
                code_challenge_method: "S256".into(),
                state: "fixture-owner-approved-state".into(),
            },
            now,
        )
        .unwrap();
    let location = s
        .consent_oauth(
            &f.owner,
            ConsentDecision {
                session_id: "explicit-fixture-owner".into(),
                request_id: pending.request_id,
                decision: "approve".into(),
                device_id: f.id.clone(),
                scope: vec![tool.into()],
            },
            now,
        )
        .unwrap();
    let url = url::Url::parse(&location).unwrap();
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    s.token_oauth(
        &f.owner,
        TokenRequest::Code {
            client_id: client.into(),
            redirect_uri: "http://127.0.0.1:1/callback".into(),
            resource,
            code,
            verifier: "v".repeat(64),
        },
        now,
    )
    .unwrap()
    .access_token
}
fn copy_frame(v: &OwnerFrame) -> OwnerFrame {
    serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap()
}
fn http(f: &Fixture, access: &str) -> tokio::task::JoinHandle<anyhow::Result<(u16, String)>> {
    http_rpc(
        f,
        access,
        serde_json::json!({"jsonrpc":"2.0","id":"fault-fixture","method":"tools/call","params":{"name":"call_device_tool","arguments":{"device_id":f.id,"tool":"fs_read","args":{"path":"oracle.txt"}}}}),
    )
}
fn http_rpc(
    f: &Fixture,
    access: &str,
    body: serde_json::Value,
) -> tokio::task::JoinHandle<anyhow::Result<(u16, String)>> {
    let addr = f.addr;
    let config = f.config.clone();
    let token = access.to_owned();
    let body = body.to_string();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tls = tokio_rustls::TlsConnector::from(config);
        let mut stream = tls
            .connect(
                rustls::pki_types::ServerName::try_from("localhost")?,
                TcpStream::connect(addr).await?,
            )
            .await?;

        let request=format!("POST /mcp HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: application/json\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",addr.port(),token,body.len(),body);
        stream.write_all(request.as_bytes()).await?;
        let mut data = Vec::new();
        let _ = tokio::time::timeout(
            Duration::from_secs(14),
            stream.take(65537).read_to_end(&mut data),
        )
        .await?;
        anyhow::ensure!(data.len() <= 65536, "response bound");
        let raw = String::from_utf8(data)?;
        let (head, body) = raw
            .split_once("\r\n\r\n")
            .ok_or_else(|| anyhow::anyhow!("HTTP response"))?;
        let status = head
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("status"))?
            .parse()?;
        let length = head
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, n)| n.trim().parse::<usize>().ok())
            })
            .ok_or_else(|| anyhow::anyhow!("response length"))?;
        anyhow::ensure!(body.len() == length, "complete response");
        Ok((status, body.to_owned()))
    })
}

async fn command(f: &Fixture, ws: &mut Client, seq: u64) -> anyhow::Result<(OwnerFrame, ReadCall)> {
    let frame = Fixture::read(ws).await?;
    f.verify(&frame, seq)?;
    let EnvelopePayload::Mcp(m) = &frame.envelope.payload else {
        anyhow::bail!("expected signed command")
    };
    anyhow::ensure!(m.method.as_deref() == Some("owner/read"), "read method");
    let call = serde_json::from_value(
        m.params
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing call"))?,
    )?;
    Ok((frame, call))
}
fn reply(f: &Fixture, hello: &OwnerFrame, nonce: &str, seq: u64, c: &ReadCall) -> OwnerFrame {
    let mut r = copy_frame(hello);
    r.envelope.seq = seq;
    r.envelope.call_id = nonce.into();
    r.envelope.ts_unix_ms = fintether_protocol::envelope::now_ms();
    r.envelope.payload = EnvelopePayload::Mcp(McpFrame {
        jsonrpc: "2.0".into(),
        id: Some(serde_json::json!(c.call_id)),
        method: None,
        params: None,
        result: Some(
            serde_json::to_value(ReadResult {
                call_id: c.call_id.clone(),
                request_digest: c.digest().unwrap(),
                result: Some(serde_json::json!({"content":"hostile-result-sentinel"})),
                error_code: None,
                approval: None,
            })
            .unwrap(),
        ),
        error: None,
    });
    let _ = f;
    r
}
async fn absent(f: &Fixture) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !f.app.read_channels.lock().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    Ok(())
}
fn denied(body: &str) -> bool {
    !body.contains("hostile-result-sentinel")
        && serde_json::from_str::<serde_json::Value>(body)
            .is_ok_and(|v| v["result"]["isError"] == true || v["error"].is_object())
}
#[tokio::test]
async fn signed_read_hostile_results_and_inflight_revoke_never_escape_http() {
    let f = Fixture::new().await;
    let token = access(&f);
    let mut checks = 0;
    let outcome = async {
        for (index, mode) in [
            "operation",
            "digest",
            "session",
            "sequence",
            "replay",
            "revoke",
        ]
        .iter()
        .enumerate()
        {
            eprintln!("READ_FAULT case={mode}");
            let hello = reader_frame(&f, index as u64 + 1);
            let (mut ws, nonce) = f
                .authenticate_frame(index as u64 + 1, false, copy_frame(&hello))
                .await?;
            let pending = http(&f, &token);
            let (_, c) = command(&f, &mut ws, 3).await?;
            let mut r = reply(&f, &hello, &nonce, 3, &c);
            match *mode {
                "operation" => {
                    if let EnvelopePayload::Mcp(m) = &mut r.envelope.payload {
                        m.id = Some(serde_json::json!("unrelated-operation"));
                    }
                }
                "digest" => {
                    if let EnvelopePayload::Mcp(m) = &mut r.envelope.payload {
                        m.result.as_mut().unwrap()["request_digest"] =
                            serde_json::json!(format!("sha256:{}", "00".repeat(32)));
                    }
                }
                "session" => r.envelope.call_id = "previous-session".into(),
                "sequence" => r.envelope.seq = 4,
                "replay" => {
                    // A legitimate error result first, then replay the OLD signed operation/counter against a new pending call.
                    if let EnvelopePayload::Mcp(m) = &mut r.envelope.payload {
                        m.result.as_mut().unwrap()["result"] = serde_json::Value::Null;
                        m.result.as_mut().unwrap()["error_code"] =
                            serde_json::json!("read_refused");
                    }
                }
                "revoke" => {
                    let id = f.app.pairing_store.lock().list_grants(&f.owner)?[0]
                        .grant_id
                        .clone();
                    f.app.pairing_store.lock().revoke_grant(
                        &f.owner,
                        &id,
                        f.app.clock.now() * 1000,
                    )?;
                }
                _ => unreachable!(),
            }
            f.send(&mut ws, copy_frame(&r)).await?;
            let (status, body) = pending.await??;
            check(status == 200 && denied(&body), &mut checks)?;
            if *mode == "replay" {
                let second = http(&f, &token);
                let (_, next) = command(&f, &mut ws, 4).await?;
                check(next.call_id != c.call_id, &mut checks)?;
                f.send(&mut ws, r).await?;
                let (_, body) = second.await??;
                check(denied(&body), &mut checks)?;
            }
            let _ = ws.close(None).await;
            absent(&f).await?;
            check(f.app.read_jobs.available_permits() == 16, &mut checks)?;
        }
        check(
            f.app
                .pairing_store
                .lock()
                .authorize_mcp(&f.owner, &token, f.app.clock.now() * 1000)
                .is_err(),
            &mut checks,
        )?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        outcome.is_ok(),
        "signed-read hostile result boundary after {checks}"
    );
    eprintln!("PASS real TLS signed hostile result/replay + dispatched-result revoke: {checks} checks; malicious result is NOT a device tool execution");
}
#[tokio::test]
async fn signed_read_with_request_meta_progress_token_returns_device_result() {
    let f = Fixture::new().await;
    let token = access(&f);
    let mut checks = 0;
    let outcome = async {
        let hello = reader_frame(&f, 1);
        let (mut ws, nonce) = f.authenticate_frame(1, false, copy_frame(&hello)).await?;
        let pending = http_rpc(
            &f,
            &token,
            serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"call_device_tool","arguments":{"device_id":f.id,"tool":"fs_read","args":{"path":"hello.txt"},"intent":"read"},"_meta":{"progressToken":"cursor-progress-1"}}}),
        );
        let (_, c) = command(&f, &mut ws, 3).await?;
        check(
            serde_json::to_value(&c)?.to_string().contains("hello.txt")
                && !serde_json::to_value(&c)?.to_string().contains("progressToken"),
            &mut checks,
        )?;
        f.send(&mut ws, reply(&f, &hello, &nonce, 3, &c)).await?;
        let (status, body) = pending.await??;
        let v: serde_json::Value = serde_json::from_str(&body)?;
        check(
            status == 200
                && v["id"] == 7
                && v.get("error").is_none()
                && v["result"]["isError"] == false
                && body.contains("hostile-result-sentinel"),
            &mut checks,
        )?;
        let _ = ws.close(None).await;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        outcome.is_ok(),
        "signed read with _meta after {checks}: {outcome:?}"
    );
}
#[tokio::test]
async fn signed_read_queue_deadline_disconnect_retains_and_reclaims_permits() {
    let f = Fixture::new().await;
    let token = access(&f);
    let mut checks = 0;
    let outcome = async {
        let (mut ws, _) = f.authenticate_frame(1, false, reader_frame(&f, 1)).await?;
        let first = http(&f, &token);
        let _ = command(&f, &mut ws, 3).await?;
        check(f.app.read_jobs.available_permits() == 15, &mut checks)?;
        let second = http(&f, &token);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if f.app
                    .read_channels
                    .lock()
                    .get(&f.id)
                    .is_some_and(|s| s.capacity() == 0)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        check(f.app.read_jobs.available_permits() == 14, &mut checks)?;
        let third = http(&f, &token).await??;
        check(
            denied(&third.1)
                && third.1.contains("device_busy")
                && f.app.read_jobs.available_permits() == 14,
            &mut checks,
        )?;
        second.abort();
        let _ = second.await;
        check(f.app.read_jobs.available_permits() == 14, &mut checks)?;
        let elapsed = std::time::Instant::now();
        let (_, body) = first.await??;
        check(denied(&body) && body.contains("timed_out"), &mut checks)?;
        check(elapsed.elapsed() < Duration::from_secs(12), &mut checks)?;
        absent(&f).await?;
        check(f.app.read_jobs.available_permits() == 16, &mut checks)?;
        let _ = ws.close(None).await;
        let (mut ws, _) = f.authenticate_frame(2, false, reader_frame(&f, 2)).await?;
        let request = http(&f, &token);
        let _ = command(&f, &mut ws, 3).await?;
        ws.close(None).await?;
        let (_, body) = request.await??;
        check(denied(&body), &mut checks)?;
        absent(&f).await?;
        check(f.app.read_jobs.available_permits() == 16, &mut checks)?;
        // New authenticated session after disconnect; old unfinished call is not replayed.
        let (mut ws, nonce) = f.authenticate_frame(3, false, reader_frame(&f, 3)).await?;
        let mut hb = reader_frame(&f, 3);
        hb.envelope.seq = 3;
        hb.envelope.call_id = nonce.clone();
        hb.envelope.payload = EnvelopePayload::Heartbeat {
            seq: 3,
            policy_version: None,
            display_name: None,
        };
        f.send(&mut ws, hb).await?;
        let ack = Fixture::read(&mut ws).await?;
        f.verify(&ack, 3)?;
        anyhow::ensure!(
            ack.envelope.call_id == nonce
                && matches!(
                    ack.envelope.payload,
                    EnvelopePayload::Heartbeat { seq: 3, .. }
                ),
            "reader reconnect heartbeat context"
        );
        check(f.app.read_jobs.available_permits() == 16, &mut checks)?;
        ws.close(None).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(outcome.is_ok(), "queue/deadline/disconnect after {checks}");
    eprintln!("PASS real TLS read queue capacity/client-disconnect/deadline/device-disconnect/reconnect: {checks} checks; no process-restart claim");
}

async fn peer_frame<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
) -> anyhow::Result<OwnerFrame> {
    let m = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("closed"))??;
    let tokio_tungstenite::tungstenite::Message::Text(t) = m else {
        anyhow::bail!("expected application frame")
    };
    Ok(serde_json::from_str(&t)?)
}
async fn gateway_send<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    signer: &dyn crate::gateway_signer::GatewaySigner,
    mut r: OwnerFrame,
) -> anyhow::Result<()> {
    r.envelope.ts_unix_ms = fintether_protocol::envelope::now_ms();
    r.signature = hex::encode(
        signer
            .sign(&r.signing_bytes()?, signer.signing_key_id())
            .await?
            .to_bytes(),
    );
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::to_string(&r)?,
    ))
    .await?;
    Ok(())
}
#[tokio::test]
async fn actual_daemon_signed_read_hostile_command_binding_and_replay_oracles() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new().await;
    let mut checks = 0;
    let result = async {
        let binary = workspace_target_dir().join("debug/fintetherd");
        anyhow::ensure!(binary.is_file(), "build actual daemon first");
        for (index, mode) in [
            "operation",
            "digest",
            "session",
            "sequence",
            "envelope-replay",
            "call-replay",
            "expired",
        ]
        .iter()
        .enumerate()
        {
            eprintln!("READ_COMMAND case={mode}");
            let dir = f.dir.path().join(format!("read-hostile-{index}"));
            std::fs::create_dir(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            let root = dir.join("read-root");
            std::fs::create_dir(&root)?;
            let oracle = format!("owned-read-oracle-{}", uuid::Uuid::new_v4());
            std::fs::write(root.join("oracle.txt"), &oracle)?;
            let policy = dir.join("policy.json");
            std::fs::write(&policy, br#"{"default":"deny","tiers":{"read":"allow"}}"#)?;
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
                    content: None,
                    path: "oracle.txt".into(),
            ..Default::default()
        };
                let mut call = ReadCall {
                    call_id: uuid::Uuid::new_v4().to_string(),
                    client_id: "https://read-client.example/metadata".into(),
                    grant_id: "fixture-approved-grant".into(),
                    device_id: id.clone(),
                    tool: "fs_read".into(),
                    args_digest: ReadCall::args_digest(&args)?,
                    arguments: args,
                    intent: ToolIntent::Read,
                    expires_at: fintether_protocol::envelope::now_ms() + 10000,
                };
                if mode == "digest" {
                    call.args_digest = format!("sha256:{}", "00".repeat(32));
                }
                if mode == "expired" {
                    call.expires_at = fintether_protocol::envelope::now_ms() - 1;
                }
                out.envelope.seq = 4;
                out.envelope.payload = EnvelopePayload::Mcp(McpFrame {
                    jsonrpc: "2.0".into(),
                    id: Some(serde_json::json!(if mode == "operation" {
                        "unrelated-operation"
                    } else {
                        &call.call_id
                    })),
                    method: Some("owner/read".into()),
                    params: Some(serde_json::to_value(&call)?),
                    result: None,
                    error: None,
                });
                if mode == "session" {
                    out.envelope.call_id = "previous-session".into();
                }
                if mode == "sequence" {
                    out.envelope.seq = 5;
                }
                gateway_send(&mut ws, signer.as_ref(), copy_frame(&out)).await?;
                let mut local = 1;
                if mode == "envelope-replay" || mode == "call-replay" {
                    let r = peer_frame(&mut ws).await?;
                    r.verify(
                        &key,
                        Role::Device,
                        &origin,
                        &expected_owner,
                        &id,
                        4,
                        fintether_protocol::envelope::now_ms(),
                    )?;
                    let EnvelopePayload::Mcp(m) = r.envelope.payload else {
                        anyhow::bail!("read result")
                    };
                    let result: ReadResult = serde_json::from_value(
                        m.result.ok_or_else(|| anyhow::anyhow!("read result"))?,
                    )?;
                    anyhow::ensure!(
                        result.matches(&call)
                            && result
                                .result
                                .as_ref()
                                .is_some_and(|v| v["content"] == expected),
                        "actual first file oracle"
                    );
                    local += 1;
                    if mode == "call-replay" {
                        out.envelope.seq = 5;
                    }
                    gateway_send(&mut ws, signer.as_ref(), copy_frame(&out)).await?;
                }
                if mode == "digest" || mode == "expired" || mode == "call-replay" {
                    let r = peer_frame(&mut ws).await?;
                    r.verify(
                        &key,
                        Role::Device,
                        &origin,
                        &expected_owner,
                        &id,
                        if mode == "call-replay" { 5 } else { 4 },
                        fintether_protocol::envelope::now_ms(),
                    )?;
                    let EnvelopePayload::Mcp(m) = r.envelope.payload else {
                        anyhow::bail!("error result")
                    };
                    let r: ReadResult = serde_json::from_value(
                        m.result.ok_or_else(|| anyhow::anyhow!("error result"))?,
                    )?;
                    anyhow::ensure!(
                        r.result.is_none()
                            && r.error_code.as_deref()
                                == Some(if mode == "call-replay" {
                                    "replayed_call"
                                } else {
                                    "invalid_request"
                                }),
                        "no oracle in refused result"
                    );
                    local += 1;
                    // Direct result/file/audit refusal oracles above remain mandatory.
                    // Normal/empty close now deliberately retries; explicit Policy ends
                    // this adversarial fixture without disabling production reconnect.
                    let _ = ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                        code:tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy,
                        reason:"adversarial fixture complete".into(),
                    })).await;
                } else {
                    let received = tokio::time::timeout(Duration::from_secs(3), ws.next()).await?;
                    anyhow::ensure!(
                        !matches!(
                            received,
                            Some(Ok(tokio_tungstenite::tungstenite::Message::Text(_)))
                        ),
                        "hostile context must close without a result"
                    );
                    local += 1;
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
            eprintln!("OWN_RESOURCE started aa9 hostile-read daemon pid={pid}");
            let output =
                tokio::time::timeout(Duration::from_secs(12), child.wait_with_output()).await??;
            eprintln!("OWN_RESOURCE stopped aa9 hostile-read daemon pid={pid}");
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
            check(
                successful == usize::from(mode == "envelope-replay" || mode == "call-replay")
                    && !records.contains(&oracle),
                &mut checks,
            )?;
            if audit.exists() {
                check(fintether_audit::verify_chain(&audit)?.ok, &mut checks)?;
            }
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        result.is_ok(),
        "actual daemon signed read faults after {checks}"
    );
    eprintln!("PASS actual native daemon signed command operation/digest/session/sequence/expiry/envelope+call replay: {checks} checks; exactly2 legitimate filesystem reads across7 processes, zero extra successes/content leaks, pins unchanged");
}

#[path = "wss_decisions.rs"]
mod decisions;

#[path = "wss_cancel.rs"]
mod cancellation;
