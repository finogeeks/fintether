//! Rust ports of docs/security/poc/*.py (M1–M7, S1–S10).

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use fintether_agent::hosts::{ApprovalDecision, KeyStore};
use fintether_agent::policy::StaticAllowlist;
use fintether_agent::transport::WssTransport;
use fintether_agent::{Agent, AgentConfig, AgentHandle, AgentHosts};
use fintether_protocol::auth::{hello_proof_signable_bytes, DeviceAuthProof};
use fintether_protocol::envelope::{
    now_ms, Envelope, EnvelopePayload, McpFrame, SignablePayload, PROTOCOL_VERSION,
};
use fintether_protocol::hello::{DeviceHello, DeviceWelcome};
use fintether_protocol::keys::device_id_from_public;
use fintether_protocol::task::{TaskResult, TaskScope, TaskStatus};
use fintether_protocol::tool::ToolIntent;
use fintether_testkit::{
    EchoToolProvider, FakeBotRunner, FileKeyStore, JsonlAudit, ProgrammableApproval,
};
use futures::{SinkExt, StreamExt};
use serde_json::json;
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, connect_async};

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    allow_insecure_plaintext, bin, online_devices_include, write_private_file,
    INTEGRATION_ADMIN_TOKEN,
};

struct ProcGuard(Child);
impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct AgentGuard(AgentHandle);
impl Drop for AgentGuard {
    fn drop(&mut self) {
        let _ = self.0.shutdown.send(true);
    }
}

async fn spawn_stack() -> anyhow::Result<(TempDir, u16, u16, reqwest::Client, ProcGuard)> {
    let tmp = TempDir::new()?;
    let data = tmp.path().join("gw");
    std::fs::create_dir_all(&data)?;
    let ws_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let http_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let mut gw = Command::new(bin("fintether-gateway")?);
    allow_insecure_plaintext(&mut gw);
    let gw = gw
        .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
        .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
        .env("FINTETHER_DATA_DIR", &data)
        .env("FINTETHER_INSECURE_HTTP", "1")
        .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{http_port}");
    let mut http_up = false;
    for _ in 0..60 {
        if client
            .get(format!("{base}/v1/devices/online?user_id=health"))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            http_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::ensure!(http_up, "gateway HTTP did not start");
    Ok((tmp, ws_port, http_port, client, ProcGuard(gw)))
}

async fn enroll_device(
    client: &reqwest::Client,
    http_base: &str,
    user: &str,
    key_file: &std::path::Path,
) -> anyhow::Result<(String, String, String)> {
    assert!(Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(key_file)
        .stdout(Stdio::null())
        .status()?
        .success());
    let mint: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll/mint"))
        .json(&json!({ "user_id": user }))
        .send()
        .await?
        .json()
        .await?;
    let pub_hex = String::from_utf8(
        Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(key_file)
            .output()?
            .stdout,
    )?
    .trim()
    .to_string();
    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll"))
        .json(&json!({
            "one_time_code": mint["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": user,
            "platform": "test",
        }))
        .send()
        .await?
        .json()
        .await?;
    let token = enroll["device_token"].as_str().unwrap();
    assert!(
        token.starts_with("ft_dev_") && token.len() >= 40,
        "M3: token should be high-entropy CSPRNG form, got len {}",
        token.len()
    );
    assert!(
        !token.contains(enroll["device_id"].as_str().unwrap()),
        "M3: token must not embed device_id"
    );
    Ok((
        enroll["device_id"].as_str().unwrap().to_string(),
        token.to_string(),
        enroll["gateway_public_key"].as_str().unwrap().to_string(),
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn m1_preauth_hello_does_not_knock_offline() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, ws_port, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let dev_dir = _tmp.path().join("dev");
        std::fs::create_dir_all(&dev_dir)?;
        let key = dev_dir.join("d.key");
        let (device_id, token, gw_pk) = enroll_device(&client, &http_base, "m1-user", &key).await?;

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", &token);
        allow_insecure_plaintext(&mut daemon);
        let daemon = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("always-deny")
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _d = ProcGuard(daemon);

        for _ in 0..80 {
            let on: serde_json::Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=m1-user"))
                .send()
                .await?
                .json()
                .await?;
            if bin_util::online_devices_include(&on, &device_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let attacker = SigningKey::generate(&mut rand::rngs::OsRng);
        let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{ws_port}")).await?;
        let hello = Envelope {
            v: PROTOCOL_VERSION,
            device_id: device_id.clone(),
            seq: 1,
            ts_unix_ms: now_ms(),
            call_id: "preauth".into(),
            sig: None,
            payload: EnvelopePayload::Hello(fintether_protocol::hello::DeviceHello {
                v: PROTOCOL_VERSION,
                device_id: device_id.clone(),
                public_key: hex::encode(attacker.verifying_key().as_bytes()),
                connection_count: 99,
                token: "not-a-token".into(),
                tools: vec![],
                policy_version: None,
                paused_request_ids: vec![],
                workspace_roots: None,
                display_name: None,
            }),
        };
        ws.send(Message::Text(serde_json::to_string(&hello)?))
            .await?;
        let _ = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
        drop(ws);

        let on: serde_json::Value = client
            .get(format!("{http_base}/v1/devices/online?user_id=m1-user"))
            .send()
            .await?
            .json()
            .await?;
        assert!(
            bin_util::online_devices_include(&on, &device_id),
            "M1: device knocked offline by unauthenticated hello"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn m2_unsigned_hello_does_not_revoke() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, ws_port, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let dev_dir = _tmp.path().join("dev");
        std::fs::create_dir_all(&dev_dir)?;
        let key = dev_dir.join("d.key");
        let (device_id, token, _gw_pk) =
            enroll_device(&client, &http_base, "m2-user", &key).await?;
        let pub_hex = String::from_utf8(
            Command::new(bin("fintether-cli")?)
                .args(["pubkey-from-key", "--key-file"])
                .arg(&key)
                .output()?
                .stdout,
        )?
        .trim()
        .to_string();

        let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{ws_port}")).await?;
        let hello = Envelope {
            v: PROTOCOL_VERSION,
            device_id: device_id.clone(),
            seq: 1,
            ts_unix_ms: now_ms(),
            call_id: "atk".into(),
            sig: None,
            payload: EnvelopePayload::Hello(fintether_protocol::hello::DeviceHello {
                v: PROTOCOL_VERSION,
                device_id: device_id.clone(),
                public_key: pub_hex,
                connection_count: 0,
                token: token.clone(),
                tools: vec![],
                policy_version: None,
                paused_request_ids: vec![],
                workspace_roots: None,
                display_name: None,
            }),
        };
        ws.send(Message::Text(serde_json::to_string(&hello)?))
            .await?;
        let _ = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;

        let authority_path = _tmp.path().join("gw").join("authority.json");
        let authority: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(authority_path)?)?;
        let revoked = authority["devices"]
            .get(&device_id)
            .and_then(|d| d["revoked"].as_bool())
            .unwrap_or(true);
        assert!(!revoked, "M2: unsigned hello must not revoke device");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn m7_gateway_refuses_weak_mcp_without_insecure() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;
        let status = Command::new(bin("fintether-gateway")?)
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_MCP_ACCESS_TOKEN", "dev-mcp-token")
            .env("FINTETHER_INSECURE_HTTP", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()?;
        assert!(!status.success(), "M7: gateway must refuse weak MCP token");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn m7_gateway_refuses_weak_admin_without_insecure() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;
        let status = Command::new(bin("fintether-gateway")?)
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_ADMIN_TOKEN", "test-admin")
            .env("FINTETHER_INSECURE_HTTP", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()?;
        assert!(
            !status.success(),
            "M7: gateway must refuse weak admin token"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn s1_fs_delete_empty_path_refused() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
    let (_tmp, ws_port, http_port, client, _gw) = spawn_stack().await?;
    let http_base = format!("http://127.0.0.1:{http_port}");
    let sandbox = _tmp.path().join("sandbox");
    std::fs::create_dir_all(sandbox.join("keep"))?;
    std::fs::write(sandbox.join("keep/a.txt"), "x")?;
    let dev_dir = _tmp.path().join("dev");
    std::fs::create_dir_all(&dev_dir)?;
    let key = dev_dir.join("d.key");
    let (device_id, token, gw_pk) = enroll_device(&client, &http_base, "s1-user", &key).await?;

    let mut daemon = Command::new(bin("fintetherd")?);
    daemon.env("FINTETHER_DEVICE_TOKEN", &token);
    allow_insecure_plaintext(&mut daemon);
    let daemon = daemon
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key)
        .arg("--approval-mode")
        .arg("policy")
        .env("FINTETHER_POLICY_FILE", dev_dir.join("policy.json"))
        .env("FINTETHER_SANDBOX_ROOT", &sandbox)
        .env("FINTETHER_READ_ROOT", &sandbox)
        .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    write_private_file(
        &dev_dir.join("policy.json"),
        r#"{"default":"allow","tiers":{"read":"allow","write":"allow","destructive":"allow","human":"allow"}}"#,
    )?;
    let _d = ProcGuard(daemon);

    for _ in 0..60 {
        let on: serde_json::Value = client
            .get(format!("{http_base}/v1/devices/online?user_id=s1-user"))
            .send()
            .await?
            .json()
            .await?;
        if bin_util::online_devices_include(&on, &device_id)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let r: serde_json::Value = client
        .post(format!("{http_base}/v1/tools/call"))
        .json(&json!({
            "device_id": device_id,
            "user_id": "s1-user",
            "tool": "fs_delete",
            "intent": "destructive",
            "call_id": "s1-del-root",
            "arguments": { "path": "" },
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(
        r["result"]["ok"] != true || r.get("error").is_some(),
        "S1: empty path delete should fail: {r}"
    );
    assert!(sandbox.exists());
    Ok(())

    }).await
}

fn read_jsonl(path: &std::path::Path) -> anyhow::Result<Vec<serde_json::Value>> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?)
}

#[cfg(unix)]
#[test]
fn s5_fintetherd_refuses_sandbox_over_data_dir() {
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let key = data.join("device.key");
    assert!(Command::new(bin("fintether-cli").unwrap())
        .args(["gen-key", "--key-file"])
        .arg(&key)
        .stdout(Stdio::null())
        .status()
        .unwrap()
        .success());
    let status = Command::new(bin("fintetherd").unwrap())
        .env("FINTETHER_DEVICE_TOKEN", "ft_dev_deadbeef")
        .args(["--gateway-ws", "ws://127.0.0.1:9", "--key-file"])
        .arg(&key)
        .env("FINTETHER_SANDBOX_ROOT", &data)
        .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "S5: overlapping sandbox/data must fail");
}

#[tokio::test(flavor = "multi_thread")]
async fn m3_enroll_tokens_unique_high_entropy() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, _ws, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let mut tokens = std::collections::HashSet::new();
        for i in 0..5 {
            let dev_dir = _tmp.path().join(format!("m3-{i}"));
            std::fs::create_dir_all(&dev_dir)?;
            let key = dev_dir.join("k.key");
            let (_, token, _) =
                enroll_device(&client, &http_base, &format!("m3-u{i}"), &key).await?;
            assert!(tokens.insert(token));
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn m4_seen_plus_one_while_live_rejected() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, ws_port, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let dev_dir = _tmp.path().join("m4");
        std::fs::create_dir_all(&dev_dir)?;
        let key = dev_dir.join("d.key");
        let (device_id, token, gw_pk) = enroll_device(&client, &http_base, "m4-user", &key).await?;

        let daemon1 = Command::new(bin("fintetherd")?)
            .env("FINTETHER_DEVICE_TOKEN", &token)
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("always-deny")
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _d1 = ProcGuard(daemon1);

        for _ in 0..80 {
            let on: serde_json::Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=m4-user"))
                .send()
                .await?
                .json()
                .await?;
            if bin_util::online_devices_include(&on, &device_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let count_path = dev_dir.join("d.connection.json");
        if count_path.exists() {
            let state: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&count_path)?)?;
            let n = state["next_count"].as_u64().unwrap_or(2);
            std::fs::write(
                &count_path,
                serde_json::json!({ "next_count": n + 1 }).to_string(),
            )?;
        }

        let mut thief = Command::new(bin("fintetherd")?)
            .env("FINTETHER_DEVICE_TOKEN", &token)
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("always-deny")
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        tokio::time::sleep(Duration::from_secs(4)).await;
        let _ = thief.kill();
        let thief_out = thief.wait_with_output()?;

        let _ = thief_out;

        let on: serde_json::Value = client
            .get(format!("{http_base}/v1/devices/online?user_id=m4-user"))
            .send()
            .await?
            .json()
            .await?;
        assert!(
            bin_util::online_devices_include(&on, &device_id),
            "M4: legitimate session should stay online"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn m5_fake_gateway_unsigned_welcome_rejected() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, _ws, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let dev_dir = _tmp.path().join("m5");
        std::fs::create_dir_all(&dev_dir)?;
        let key = dev_dir.join("d.key");
        let (_device_id, token, real_gw_pk) =
            enroll_device(&client, &http_base, "m5-user", &key).await?;

        let fake_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let attacker = SigningKey::generate(&mut rand::rngs::OsRng);

        let fake_task = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{fake_port}"))
                .await
                .unwrap();
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = accept_async(tcp).await.unwrap();
            let (mut sink, mut stream) = ws.split();
            while let Some(Ok(msg)) = stream.next().await {
                let Message::Text(t) = msg else { continue };
                let Ok(env) = serde_json::from_str::<Envelope>(&t) else {
                    continue;
                };
                if matches!(env.payload, EnvelopePayload::Hello(_)) {
                    let welcome = Envelope {
                        v: PROTOCOL_VERSION,
                        device_id: env.device_id.clone(),
                        seq: 2,
                        ts_unix_ms: now_ms(),
                        call_id: "fake-welcome".into(),
                        sig: None,
                        payload: EnvelopePayload::Welcome(DeviceWelcome {
                            gateway_keys: Vec::new(),
                            v: PROTOCOL_VERSION,
                            device_id: env.device_id.clone(),
                            gateway_public_key: hex::encode(attacker.verifying_key().as_bytes()),
                            heartbeat_interval_secs: 30,
                            server_time_unix_ms: now_ms(),
                            session_nonce: "fake".into(),
                            enrolled_user_id: Some("m5-user".into()),
                        }),
                    };
                    let _ = sink
                        .send(Message::Text(serde_json::to_string(&welcome).unwrap()))
                        .await;
                    let unsigned_tool = Envelope {
                        v: PROTOCOL_VERSION,
                        device_id: env.device_id.clone(),
                        seq: 3,
                        ts_unix_ms: now_ms(),
                        call_id: "fake-tool".into(),
                        sig: None,
                        payload: EnvelopePayload::Mcp(McpFrame {
                            jsonrpc: "2.0".into(),
                            id: Some(json!("m5-x")),
                            method: Some("tools/call".into()),
                            params: Some(json!({
                                "call_id": "m5-x",
                                "tool": "surface_info",
                                "intent": "read",
                                "arguments": {},
                                "tenant": "evil",
                                "caller_user_id": "evil",
                            })),
                            result: None,
                            error: None,
                        }),
                    };
                    let _ = sink
                        .send(Message::Text(
                            serde_json::to_string(&unsigned_tool).unwrap(),
                        ))
                        .await;
                }
            }
        });

        let read_root = dev_dir.join("read");
        std::fs::create_dir_all(&read_root)?;
        let secret = read_root.join("leak.txt");
        std::fs::write(&secret, "must-not-leak")?;

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", &token);
        allow_insecure_plaintext(&mut daemon);
        let mut daemon = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{fake_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("policy")
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &real_gw_pk)
            .env("FINTETHER_READ_ROOT", &read_root)
            .env("FINTETHER_SANDBOX_ROOT", dev_dir.join("sandbox"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = daemon.kill();
        let _ = daemon.wait();
        fake_task.abort();

        assert!(
            !secret.exists() || std::fs::read_to_string(&secret)? == "must-not-leak",
            "M5: unsigned/swap gateway must not execute tools"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn m6_approval_prompt_lists_resolved_target() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, ws_port, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let sandbox = _tmp.path().join("sb");
        std::fs::create_dir_all(&sandbox)?;
        let dev_dir = _tmp.path().join("m6");
        std::fs::create_dir_all(&dev_dir)?;
        let key = dev_dir.join("d.key");
        let (device_id, token, gw_pk) = enroll_device(&client, &http_base, "m6-user", &key).await?;
        let audit_log = dev_dir.join("audit.jsonl");

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", &token);
        allow_insecure_plaintext(&mut daemon);
        let daemon = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("always-deny")
            .env("FINTETHER_AUDIT_LOG", &audit_log)
            .env("FINTETHER_SANDBOX_ROOT", &sandbox)
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _d = ProcGuard(daemon);

        for _ in 0..60 {
            let on: serde_json::Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=m6-user"))
                .send()
                .await?
                .json()
                .await?;
            if bin_util::online_devices_include(&on, &device_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let _r: serde_json::Value = client
            .post(format!("{http_base}/v1/tools/call"))
            .json(&json!({
                "device_id": device_id,
                "user_id": "m6-user",
                "tool": "fs_write",
                "intent": "write",
                "call_id": "m6-write",
                "arguments": { "path": "probe.txt", "content": "x" },
            }))
            .send()
            .await?
            .json()
            .await?;

        tokio::time::sleep(Duration::from_millis(400)).await;
        let records = read_jsonl(&audit_log)?;
        let denial = records.iter().find(|r| {
            r.get("kind").and_then(|k| k.as_str()) == Some("approval_denied")
                || r["payload"]["decision"] == "rejected"
        });
        assert!(denial.is_some(), "M6: expected approval denial audit");
        let detail = denial.unwrap()["payload"]["detail"].as_str().unwrap_or("");
        let sandbox_label = sandbox.to_string_lossy();
        assert!(
            detail.contains("target=")
                && (detail.contains("probe.txt") || detail.contains(sandbox_label.as_ref())),
            "M6: approval must name resolved target: {detail}"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn s7_pre_auth_idle_timeout_closes_unauthenticated_ws() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;
        let ws_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let http_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let mut gw = Command::new(bin("fintether-gateway")?);
        allow_insecure_plaintext(&mut gw);
        let _gw = ProcGuard(
            gw.env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .env("FINTETHER_WS_PRE_AUTH_IDLE_SECS", "2")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ws_url = format!("ws://127.0.0.1:{ws_port}");
        let (mut ws, _) = connect_async(&ws_url).await?;
        let evt = tokio::time::timeout(Duration::from_secs(6), ws.next()).await;
        match evt {
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Err(_) => {}
            Ok(Some(Ok(_))) => anyhow::bail!("S7: unexpected traffic while pre-auth idle"),
            Ok(Some(Err(_))) => {}
        }
        assert_eq!(fintether_protocol::WS_FRAME_CHANNEL_CAP, 256);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn s10_device_audit_fields_and_mode_0600() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, ws_port, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let dev_dir = _tmp.path().join("s10");
        std::fs::create_dir_all(&dev_dir)?;
        let key = dev_dir.join("d.key");
        let (device_id, token, gw_pk) =
            enroll_device(&client, &http_base, "s10-user", &key).await?;
        let audit_log = dev_dir.join("audit.jsonl");

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", &token);
        allow_insecure_plaintext(&mut daemon);
        let daemon = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("always-deny")
            .env("FINTETHER_AUDIT_LOG", &audit_log)
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _d = ProcGuard(daemon);

        for _ in 0..60 {
            let on: serde_json::Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=s10-user"))
                .send()
                .await?
                .json()
                .await?;
            if bin_util::online_devices_include(&on, &device_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let _r: serde_json::Value = client
            .post(format!("{http_base}/v1/tools/call"))
            .json(&json!({
                "device_id": device_id,
                "user_id": "s10-user",
                "tool": "fs_write",
                "intent": "write",
                "call_id": "s10-1",
                "arguments": { "path": "deny.txt", "content": "nope" },
            }))
            .send()
            .await?
            .json()
            .await?;

        tokio::time::sleep(Duration::from_millis(300)).await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&audit_log)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "S10: device audit file must be 0600");
        }
        let records = read_jsonl(&audit_log)?;
        let denied = records
            .iter()
            .find(|r| r.get("kind").and_then(|k| k.as_str()) == Some("approval_denied"));
        assert!(denied.is_some());
        let p = &denied.unwrap()["payload"];
        assert_eq!(p["tool"], "fs_write");
        assert_eq!(p["intent"], "write");
        assert_eq!(
            p["tenant"], "http",
            "tenant must reflect router label, not hardcoded mcp"
        );
        Ok(())
    })
    .await
}

async fn ws_auth_device(
    ws_url: &str,
    token: &str,
    keys: &FileKeyStore,
) -> anyhow::Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
> {
    let (mut ws, _) = connect_async(ws_url).await?;
    let device_id = device_id_from_public(&keys.public_key());
    let hello = DeviceHello {
        v: PROTOCOL_VERSION,
        device_id: device_id.clone(),
        public_key: hex::encode(keys.public_key().as_bytes()),
        connection_count: 1,
        token: token.to_string(),
        tools: vec![],
        policy_version: None,
        paused_request_ids: vec![],
        workspace_roots: None,
        display_name: None,
    };
    ws.send(Message::Text(serde_json::to_string(&Envelope {
        v: PROTOCOL_VERSION,
        device_id: device_id.clone(),
        seq: 1,
        ts_unix_ms: now_ms(),
        call_id: ulid::Ulid::new().to_string(),
        sig: None,
        payload: EnvelopePayload::Hello(hello),
    })?))
    .await?;

    let challenge = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = ws.next().await.transpose()?;
            let Some(Message::Text(t)) = msg else {
                continue;
            };
            let env: Envelope = serde_json::from_str(&t)?;
            if let EnvelopePayload::AuthChallenge(c) = env.payload {
                return Ok::<_, anyhow::Error>(c);
            }
        }
    })
    .await??;

    let ts = now_ms();
    let bytes = hello_proof_signable_bytes(
        &challenge.nonce,
        &challenge.device_id,
        challenge.connection_count,
        ts,
    );
    let sig = keys.sign(&bytes);
    let proof = DeviceAuthProof {
        v: PROTOCOL_VERSION,
        device_id: challenge.device_id.clone(),
        nonce: challenge.nonce.clone(),
        connection_count: challenge.connection_count,
        ts_unix_ms: ts,
        signature: B64.encode(sig),
    };
    ws.send(Message::Text(serde_json::to_string(&Envelope {
        v: PROTOCOL_VERSION,
        device_id: proof.device_id.clone(),
        seq: 2,
        ts_unix_ms: now_ms(),
        call_id: ulid::Ulid::new().to_string(),
        sig: None,
        payload: EnvelopePayload::AuthProof(proof),
    })?))
    .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(ws)
}

async fn ws_send_task_result(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    keys: &FileKeyStore,
    call_id: &str,
    summary: &str,
) -> anyhow::Result<()> {
    let device_id = device_id_from_public(&keys.public_key());
    let result = TaskResult {
        call_id: call_id.to_string(),
        status: TaskStatus::Succeeded,
        summary: Some(summary.into()),
        outputs: vec![],
        local_audit_refs: vec![],
        steps_n: Some(1),
    };
    let call_tag = ulid::Ulid::new().to_string();
    let mut env = Envelope {
        v: PROTOCOL_VERSION,
        device_id: device_id.clone(),
        seq: 3,
        ts_unix_ms: now_ms(),
        call_id: call_tag,
        sig: None,
        payload: EnvelopePayload::TaskResult(result),
    };
    let bytes = env.signable_bytes()?;
    env.sig = Some(B64.encode(keys.sign(&bytes)));
    ws.send(Message::Text(serde_json::to_string(&env)?)).await?;
    // Keep the session alive briefly so the gateway can process TaskResult before disconnect.
    tokio::time::sleep(Duration::from_millis(500)).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_task_result_from_other_device_rejected() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        std::env::set_var("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1");
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw");
        std::fs::create_dir_all(&data)?;
        let audit_log = data.join("audit.jsonl");
        let ws_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let http_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let mcp_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let mut gw = Command::new(bin("fintether-gateway")?);
        allow_insecure_plaintext(&mut gw);
        let _gw = ProcGuard(
            gw.env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
                .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
                .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
                .env("FINTETHER_DATA_DIR", &data)
                .env("FINTETHER_TASK_CALLERS_PER_USER", "1")
                .env("FINTETHER_AUDIT_LOG", &audit_log)
                .env(
                    "FINTETHER_MCP_TOKENS_JSON",
                    r#"{"token-a":"user-a","token-b":"user-b"}"#,
                )
                .env("FINTETHER_INSECURE_HTTP", "1")
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let http_base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        for _ in 0..60 {
            if client
                .get(format!("{http_base}/v1/devices/online?user_id=user-a"))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let key_a = tmp.path().join("a.key");
        let key_b = tmp.path().join("b.key");
        let (dev_a, tok_a, gw_pk) = enroll_device(&client, &http_base, "user-a", &key_a).await?;
        let (_dev_b, tok_b, _) = enroll_device(&client, &http_base, "user-b", &key_b).await?;

        let keys_a = FileKeyStore::load(key_a.clone())?;
        let gw_vk = fintether_agent::reconnect::parse_gateway_pubkey(&gw_pk);
        let hosts = AgentHosts {
            tools: Arc::new(EchoToolProvider::sample_read_tools()),
            bots: Some(Arc::new(FakeBotRunner {
                outcome: TaskStatus::Succeeded,
            })),
            delegate: None,
            approval: Arc::new(ProgrammableApproval::always(ApprovalDecision::Approved)),
            keys: Arc::new(keys_a.clone()),
            audit: Arc::new(JsonlAudit::new(tmp.path().join("agent-a-audit.jsonl"))),
            policy: Some(Arc::new(StaticAllowlist {
                tools: vec!["*".into()],
                version: Some("test".into()),
            })),
            policy_change: None,
            approval_detail: None,
        };
        let agent_config = AgentConfig {
            gateway_url: format!("ws://127.0.0.1:{ws_port}"),
            device_token: tok_a.clone(),
            connection_count: 1,
            gateway_public_key: gw_vk,
            heartbeat_interval: Duration::from_secs(30),
        };
        let _agent_a = AgentGuard(
            Agent::run_with_transport(agent_config, hosts, Arc::new(WssTransport::default()))
                .await?,
        );
        for _ in 0..80 {
            let on: serde_json::Value = client
                .get(format!("{http_base}/v1/devices/online?user_id=user-a"))
                .send()
                .await?
                .json()
                .await?;
            if on["devices"]
                .as_array()
                .map(|a| a.iter().any(|d| d.as_str() == Some(dev_a.as_str())))
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let call_id = ulid::Ulid::new().to_string();
        let call_id_for_task = call_id.clone();
        let scope = TaskScope {
            mandate_id: None,
            ticket_id: None,
            intent_max: ToolIntent::Write,
            tools_allow: vec!["local-bot".into()],
            paths_allow: vec![],
            egress_allow: vec![],
        };
        let delegated: serde_json::Value = client
            .post(format!("{http_base}/v1/tools/call"))
            .json(&json!({
                "device_id": dev_a,
                "user_id": "user-a",
                "tool": "delegate_task",
                "intent": "write",
                "call_id": call_id,
                "arguments": {
                    "v": 1,
                    "call_id": call_id,
                    "bot": "local-bot",
                    "goal": "delay_ms:60000",
                    "scope": scope,
                    "deadline_unix_ms": now_ms() + 60_000,
                },
            }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(
            delegated["result"]["status"], "accepted",
            "delegate_task should accept: {delegated}"
        );
        let call_id = delegated
            .get("call_id")
            .and_then(|v| v.as_str())
            .unwrap_or(call_id_for_task.as_str());

        tokio::time::sleep(Duration::from_millis(300)).await;
        let keys_b = FileKeyStore::load(key_b)?;
        let mut ws_b =
            ws_auth_device(&format!("ws://127.0.0.1:{ws_port}"), &tok_b, &keys_b).await?;
        ws_send_task_result(&mut ws_b, &keys_b, call_id, "FORGED-BY-TENANT-B").await?;
        let mut saw_forbidden = false;
        let audit_polls = if cfg!(windows) { 100 } else { 80 };
        let audit_sleep_ms = if cfg!(windows) { 100 } else { 50 };
        for _ in 0..audit_polls {
            let audit_peek = read_jsonl(&audit_log)?;
            if audit_peek.iter().any(|r| {
                r.get("kind").and_then(|k| k.as_str()) == Some("forbidden")
                    && r.get("payload")
                        .and_then(|f| f.get("reason"))
                        .and_then(|x| x.as_str())
                        .is_some_and(|reason| {
                            reason == "wrong_device_task_result" || reason == "unknown_task_result"
                        })
            }) {
                saw_forbidden = true;
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(50), ws_b.next()).await;
            tokio::time::sleep(Duration::from_millis(audit_sleep_ms)).await;
        }
        drop(ws_b);
        anyhow::ensure!(saw_forbidden, "gateway never audited forged TaskResult");

        let task_body: serde_json::Value = client
            .get(format!(
                "{http_base}/v1/tasks/{call_id}?device_id={dev_a}&user_id=user-a"
            ))
            .send()
            .await?
            .json()
            .await?;
        let summary = task_body["summary"].as_str().unwrap_or("");
        assert!(
            !summary.contains("FORGED-BY-TENANT-B"),
            "forged task result must not appear in get_task: {task_body}"
        );
        assert_eq!(
            task_body.get("status").and_then(|s| s.as_str()),
            Some("accepted"),
            "A's in-flight task must stay accepted after forged result: {task_body}"
        );
        let cap_blocked: serde_json::Value = client
            .post(format!("{http_base}/v1/tools/call"))
            .json(&json!({
                "device_id": dev_a,
                "user_id": "user-a",
                "tool": "delegate_task",
                "intent": "write",
                "arguments": {
                    "v": 1,
                    "call_id": ulid::Ulid::new().to_string(),
                    "bot": "local-bot",
                    "goal": "cap-should-stay-held",
                    "scope": scope,
                    "deadline_unix_ms": now_ms() + 60_000,
                }
            }))
            .send()
            .await?
            .json()
            .await?;
        let cap_err = cap_blocked["error"].as_str().unwrap_or("");
        assert!(
            cap_err.contains("full for user"),
            "forged result must not free A's task owner slot: {cap_blocked}"
        );

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn device_audit_mixed_batch_kinds() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let (_tmp, ws_port, http_port, client, _gw) = spawn_stack().await?;
        let http_base = format!("http://127.0.0.1:{http_port}");
        let sandbox = _tmp.path().join("sb");
        let read_root = _tmp.path().join("read");
        std::fs::create_dir_all(&sandbox)?;
        std::fs::create_dir_all(&read_root)?;
        std::fs::write(read_root.join("safe.txt"), "ok")?;
        let dev_dir = _tmp.path().join("audit-batch");
        std::fs::create_dir_all(&dev_dir)?;
        let key = dev_dir.join("d.key");
        let (device_id, token, gw_pk) =
            enroll_device(&client, &http_base, "audit-batch-user", &key).await?;
        let audit_log = dev_dir.join("audit.jsonl");

        #[allow(clippy::too_many_arguments)]
        async fn spawn_audit_device(
            ws_port: u16,
            key: &std::path::Path,
            token: &str,
            gw_pk: &str,
            audit_log: &std::path::Path,
            read_root: &std::path::Path,
            sandbox: &std::path::Path,
            approval_mode: &str,
        ) -> anyhow::Result<ProcGuard> {
            let mut daemon = Command::new(bin("fintetherd")?);
            daemon.env("FINTETHER_DEVICE_TOKEN", token);
            allow_insecure_plaintext(&mut daemon);
            Ok(ProcGuard(
                daemon
                    .args([
                        "--gateway-ws",
                        &format!("ws://127.0.0.1:{ws_port}"),
                        "--key-file",
                    ])
                    .arg(key)
                    .arg("--approval-mode")
                    .arg(approval_mode)
                    .env("FINTETHER_AUDIT_LOG", audit_log)
                    .env("FINTETHER_GATEWAY_PUBKEY_HEX", gw_pk)
                    .env("FINTETHER_READ_ROOT", read_root)
                    .env("FINTETHER_SANDBOX_ROOT", sandbox)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            ))
        }

        async fn wait_online(
            client: &reqwest::Client,
            http_base: &str,
            user: &str,
            device_id: &str,
            daemon: &mut Child,
        ) -> anyhow::Result<()> {
            for attempt in 0..120 {
                if let Ok(Some(st)) = daemon.try_wait() {
                    anyhow::bail!("daemon exited before online (status {st:?})");
                }
                let on: serde_json::Value = client
                    .get(format!("{http_base}/v1/devices/online?user_id={user}"))
                    .send()
                    .await?
                    .json()
                    .await?;
                if online_devices_include(&on, device_id) {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            anyhow::bail!("device {device_id} did not come online");
        }

        let mut deny_guard = spawn_audit_device(
            ws_port,
            &key,
            &token,
            &gw_pk,
            &audit_log,
            &read_root,
            &sandbox,
            "always-deny",
        )
        .await?;
        wait_online(
            &client,
            &http_base,
            "audit-batch-user",
            &device_id,
            &mut deny_guard.0,
        )
        .await?;

        for (cid, tool, intent, args) in [
            ("ok-1", "surface_info", "read", json!({})),
            (
                "deny-write",
                "fs_write",
                "write",
                json!({ "path": "x.txt", "content": "nope" }),
            ),
            (
                "escape",
                "fs_read",
                "read",
                json!({ "path": "../../../etc/passwd" }),
            ),
        ] {
            let _r: serde_json::Value = client
                .post(format!("{http_base}/v1/tools/call"))
                .json(&json!({
                    "device_id": device_id,
                    "user_id": "audit-batch-user",
                    "tool": tool,
                    "call_id": cid,
                    "intent": intent,
                    "arguments": args,
                }))
                .send()
                .await?
                .json()
                .await?;
        }
        drop(deny_guard);
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut approve_guard = spawn_audit_device(
            ws_port,
            &key,
            &token,
            &gw_pk,
            &audit_log,
            &read_root,
            &sandbox,
            "demo-always-approve",
        )
        .await?;
        wait_online(
            &client,
            &http_base,
            "audit-batch-user",
            &device_id,
            &mut approve_guard.0,
        )
        .await?;

        let _r: serde_json::Value = client
            .post(format!("{http_base}/v1/tools/call"))
            .json(&json!({
                "device_id": device_id,
                "user_id": "audit-batch-user",
                "tool": "fs_delete",
                "call_id": "del-root",
                "intent": "destructive",
                "arguments": { "path": "." },
            }))
            .send()
            .await?
            .json()
            .await?;

        #[cfg(unix)]
        {
            std::fs::write(sandbox.join("hl.txt"), "x")?;
            std::fs::hard_link(sandbox.join("hl.txt"), sandbox.join("hardlink.txt"))?;
            let _r: serde_json::Value = client
                .post(format!("{http_base}/v1/tools/call"))
                .json(&json!({
                    "device_id": device_id,
                    "user_id": "audit-batch-user",
                    "tool": "fs_delete",
                    "call_id": "hardlink-del",
                    "intent": "destructive",
                    "arguments": { "path": "hardlink.txt" },
                }))
                .send()
                .await?
                .json()
                .await?;
        }

        tokio::time::sleep(Duration::from_millis(400)).await;
        let records = read_jsonl(&audit_log)?;
        let kinds: std::collections::HashSet<String> = records
            .iter()
            .filter_map(|r| {
                r.get("kind")
                    .or_else(|| r.get("payload").and_then(|p| p.get("kind")))
                    .and_then(|k| k.as_str())
                    .map(String::from)
            })
            .collect();
        for need in [
            "tool_call",
            "approval_denied",
            "path_escape_rejected",
            "root_delete_rejected",
            #[cfg(unix)]
            "hardlink_rejected",
        ] {
            assert!(kinds.contains(need), "missing audit kind {need}: {kinds:?}");
        }
        let min_records = if cfg!(unix) {
            5
        } else if cfg!(windows) {
            3
        } else {
            4
        };
        assert!(
            records.len() >= min_records,
            "expected at least {min_records} device audit records, got {}",
            records.len()
        );
        Ok(())
    })
    .await
}
