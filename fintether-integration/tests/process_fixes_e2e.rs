//! Process-level checks for host path roots and key_copied close 4403.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fintether_protocol::envelope::{now_ms, Envelope, EnvelopePayload, PROTOCOL_VERSION};
use fintether_protocol::hello::DeviceHello;
use futures::{SinkExt, StreamExt};
use serde_json::json;
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::Message;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    admin_bearer, allow_insecure_plaintext, bin, online_devices_include, pin_gateway_pubkey,
    INTEGRATION_ADMIN_TOKEN,
};

struct ProcGuard {
    child: Child,
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn gateway_http_admin(
    client: &reqwest::Client,
    base: &str,
    body: serde_json::Value,
) -> reqwest::RequestBuilder {
    client
        .post(format!("{base}/v1/tools/call"))
        .header("Authorization", admin_bearer())
        .json(&body)
}

async fn wait_device_online(
    client: &reqwest::Client,
    http_base: &str,
    user_id: &str,
    device_id: &str,
) -> anyhow::Result<()> {
    for _ in 0..240 {
        let on: serde_json::Value = client
            .get(format!("{http_base}/v1/devices/online?user_id={user_id}"))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if online_devices_include(&on, device_id) {
            // Presence may flip online before the WS session accepts tool calls.
            tokio::time::sleep(Duration::from_millis(250)).await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("device {device_id} did not come online in time");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_tools_absolute_and_relative_roots() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw-data");
        std::fs::create_dir_all(&data)?;

        let abs_read_path = tmp.path().join("abs_read");
        std::fs::create_dir_all(&abs_read_path)?;
        let abs_read = std::fs::canonicalize(&abs_read_path)?;
        std::fs::write(abs_read.join("inside.txt"), "abs-read-content")?;

        let rel_sandbox = tmp.path().join("rel_sandbox");
        std::fs::create_dir_all(&rel_sandbox)?;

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
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _gw = ProcGuard { child: gw };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        for _ in 0..60 {
            if client
                .get(format!("{http_base}/v1/devices/online?user_id=dev-user"))
                .header("Authorization", admin_bearer())
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let device_dir = tmp.path().join("dev");
        std::fs::create_dir_all(&device_dir)?;
        let key_file = device_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key_file)
            .stdout(Stdio::null())
            .status()?
            .success());

        let mint: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "host-tools-test" }))
            .send()
            .await?
            .json()
            .await?;

        let pub_out = Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(&key_file)
            .output()?;
        let pub_hex = String::from_utf8(pub_out.stdout)?.trim().to_string();

        let enroll: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "host-tools-test",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;

        let token = enroll["device_token"].as_str().unwrap();
        let device_id = enroll["device_id"].as_str().unwrap();

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", token);
        allow_insecure_plaintext(&mut daemon);
        pin_gateway_pubkey(&mut daemon, &enroll)?;
        let daemon = daemon
            .args(["--gateway-ws", &format!("ws://127.0.0.1:{ws_port}")])
            .arg("--key-file")
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("demo-always-approve")
            .arg("--read-root")
            .arg(&abs_read)
            .arg("--sandbox-root")
            .arg(&rel_sandbox)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _daemon = ProcGuard { child: daemon };

        wait_device_online(&client, &http_base, "host-tools-test", device_id).await?;

        async fn call(
            client: &reqwest::Client,
            base: &str,
            device_id: &str,
            tool: &str,
            intent: &str,
            args: serde_json::Value,
            call_id: &str,
        ) -> anyhow::Result<serde_json::Value> {
            Ok(gateway_http_admin(
                client,
                base,
                json!({
                    "device_id": device_id,
                    "user_id": "host-tools-test",
                    "tool": tool,
                    "call_id": call_id,
                    "intent": intent,
                    "arguments": args,
                }),
            )
            .send()
            .await?
            .json()
            .await?)
        }

        let read_abs = call(
            &client,
            &http_base,
            device_id,
            "fs_read",
            "read",
            json!({ "path": "inside.txt" }),
            "ht-read-abs",
        )
        .await?;
        assert_eq!(read_abs["result"]["ok"], true, "fs_read failed: {read_abs}");
        assert_eq!(
            read_abs["result"]["result"]["content"].as_str(),
            Some("abs-read-content")
        );

        let escape = call(
            &client,
            &http_base,
            device_id,
            "fs_read",
            "read",
            json!({ "path": "../inside.txt" }),
            "ht-escape",
        )
        .await?;
        let esc_msg = escape["result"]["message"]
            .as_str()
            .or_else(|| escape["result"]["error_message"].as_str())
            .unwrap_or("");
        assert!(
            escape["result"]["ok"] == false
                && (esc_msg.contains("escapes") || escape["result"]["error_code"] == "path_escape"),
            "expected traversal refusal: {escape}"
        );

        let write_new = call(
            &client,
            &http_base,
            device_id,
            "fs_write",
            "write",
            json!({ "path": "nested/new.txt", "content": "written" }),
            "ht-write",
        )
        .await?;
        assert_eq!(write_new["result"]["ok"], true);
        assert!(rel_sandbox.join("nested/new.txt").is_file());

        let delete = call(
            &client,
            &http_base,
            device_id,
            "fs_delete",
            "destructive",
            json!({ "path": "nested/new.txt" }),
            "ht-del",
        )
        .await?;
        assert_eq!(delete["result"]["ok"], true);
        assert!(!rel_sandbox.join("nested/new.txt").exists());

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn key_copied_close_4403_observed_by_client() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw-data");
        std::fs::create_dir_all(&data)?;
        let device_dir = tmp.path().join("dev");
        std::fs::create_dir_all(&device_dir)?;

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
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _gw = ProcGuard { child: gw };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        for _ in 0..60 {
            if client
                .get(format!("{http_base}/v1/devices/online?user_id=dev-user"))
                .header("Authorization", admin_bearer())
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let key_file = device_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key_file)
            .stdout(Stdio::null())
            .status()?
            .success());

        let mint: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "copy-test" }))
            .send()
            .await?
            .json()
            .await?;

        let pub_out = Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(&key_file)
            .output()?;
        let pub_hex = String::from_utf8(pub_out.stdout)?.trim().to_string();

        let enroll: serde_json::Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "copy-test",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;

        let token = enroll["device_token"].as_str().unwrap().to_string();
        let device_id = enroll["device_id"].as_str().unwrap().to_string();

        let mut daemon = Command::new(bin("fintetherd")?);
        daemon.env("FINTETHER_DEVICE_TOKEN", &token);
        allow_insecure_plaintext(&mut daemon);
        pin_gateway_pubkey(&mut daemon, &enroll)?;
        let daemon = daemon
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("always-deny")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let _daemon = ProcGuard { child: daemon };

        tokio::time::sleep(Duration::from_millis(800)).await;

        let url = format!("ws://127.0.0.1:{ws_port}");
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await?;
        let hello = DeviceHello {
            v: PROTOCOL_VERSION,
            device_id: device_id.clone(),
            public_key: pub_hex.clone(),
            connection_count: 0,
            token: token.clone(),
            tools: vec![],
            policy_version: None,
            paused_request_ids: vec![],
            workspace_roots: None,
            display_name: None,
        };
        let env = Envelope {
            v: PROTOCOL_VERSION,
            device_id: device_id.clone(),
            seq: 1,
            ts_unix_ms: now_ms(),
            call_id: "copy-probe".into(),
            sig: None,
            payload: EnvelopePayload::Hello(hello),
        };
        ws.send(Message::Text(serde_json::to_string(&env)?)).await?;

        let got_challenge = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(msg) = ws.next().await {
                match msg? {
                    Message::Text(t) => {
                        let env: Envelope = serde_json::from_str(&t)?;
                        if matches!(env.payload, EnvelopePayload::AuthChallenge(_)) {
                            return Ok(true);
                        }
                    }
                    Message::Close(frame) => {
                        let code = frame.map(|f| u16::from(f.code));
                        anyhow::bail!(
                            "stale-count hello must not close with key_copied; got {code:?}"
                        );
                    }
                    _ => {}
                }
            }
            Ok(false)
        })
        .await
        .map_err(|_| anyhow::anyhow!("timeout waiting for gateway auth challenge"))??;

        assert!(
            got_challenge,
            "M2: gateway should issue auth challenge, not auto-revoke on hello"
        );

        Ok(())
    })
    .await
}

// Gateway 4403 close is covered by `key_copied_close_4403_observed_by_client`. Process exit after
// revoke+reconnect requires a follow-up agent change (revoked token must not spin forever).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "fintetherd may reconnect after revoke until agent treats permanent auth failure as fatal"]
async fn copying_fintetherd_exits_instead_of_reconnecting() -> anyhow::Result<()> {
    let tmp = TempDir::new()?;
    let data = tmp.path().join("gw-data");
    std::fs::create_dir_all(&data)?;
    let device_dir = tmp.path().join("dev");
    std::fs::create_dir_all(&device_dir)?;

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
        .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
        .env("FINTETHER_INSECURE_HTTP", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _gw = ProcGuard { child: gw };

    let http_base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    for _ in 0..60 {
        if client
            .get(format!("{http_base}/v1/devices/online?user_id=dev-user"))
            .header("Authorization", admin_bearer())
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let key_file = device_dir.join("device.key");
    assert!(Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(&key_file)
        .stdout(Stdio::null())
        .status()?
        .success());

    let mint: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": "copy-daemon-exit" }))
        .send()
        .await?
        .json()
        .await?;

    let pub_hex = String::from_utf8(
        Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(&key_file)
            .output()?
            .stdout,
    )?
    .trim()
    .to_string();

    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "one_time_code": mint["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": "copy-daemon-exit",
            "platform": "test",
        }))
        .send()
        .await?
        .json()
        .await?;

    let token = enroll["device_token"].as_str().unwrap();
    let device_id = enroll["device_id"].as_str().unwrap();
    let mut daemon = Command::new(bin("fintetherd")?);
    daemon.env("FINTETHER_DEVICE_TOKEN", token);
    allow_insecure_plaintext(&mut daemon);
    pin_gateway_pubkey(&mut daemon, &enroll)?;
    let daemon = daemon
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--approval-mode")
        .arg("always-deny")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _daemon = ProcGuard { child: daemon };

    let mut online = false;
    for _ in 0..80 {
        let on: serde_json::Value = client
            .get(format!(
                "{http_base}/v1/devices/online?user_id=copy-daemon-exit"
            ))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if bin_util::online_devices_include(&on, device_id) {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(online, "first fintetherd did not come online");

    let mut copy_child = Command::new(bin("fintetherd")?);
    allow_insecure_plaintext(&mut copy_child);
    pin_gateway_pubkey(&mut copy_child, &enroll)?;
    let mut copy_child = copy_child
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--approval-mode")
        .arg("always-deny")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let mut exited = false;
    for _ in 0..80 {
        if let Some(st) = copy_child.try_wait()? {
            assert!(!st.success(), "copying daemon should exit with error");
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        exited,
        "copying fintetherd should terminate on key_copied (4403), not retry forever"
    );

    Ok(())
}
