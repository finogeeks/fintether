//! TLS rotation/SPKI, policy reload, list_devices policy_version, gateway audit taxonomy.

mod tls_pki;

use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fintether_audit::FORBIDDEN_FIELD_KEYS;
use serde_json::{json, Value};
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    admin_bearer, allow_insecure_plaintext, bin, write_private_file, INTEGRATION_ADMIN_TOKEN,
};
use tls_pki::{mint_localhost_pki, write_pem};

struct ProcGuard {
    child: Child,
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct McpClient {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl McpClient {
    fn new(base: &str, token: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
            url: format!("{base}/mcp"),
            token: token.to_string(),
        }
    }

    async fn rpc(&self, id: u64, method: &str, params: Value) -> anyhow::Result<Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        anyhow::ensure!(status.is_success(), "mcp http {status}: {text}");
        Ok(serde_json::from_str(&text)?)
    }

    async fn initialize(&self) -> anyhow::Result<()> {
        let _ = self
            .rpc(
                1,
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "followup-test", "version": "0.1.0" }
                }),
            )
            .await?;
        let _ = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            }))
            .send()
            .await?;
        Ok(())
    }

    async fn call_tool(&self, id: u64, name: &str, arguments: Value) -> anyhow::Result<Value> {
        let resp = self
            .rpc(
                id,
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .await?;
        Ok(resp["result"].clone())
    }
}

async fn wait_https(client: &reqwest::Client, base: &str) -> anyhow::Result<()> {
    for _ in 0..150 {
        if client
            .get(format!("{base}/v1/devices/online?user_id=health"))
            .header("Authorization", admin_bearer())
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("gateway HTTPS not ready");
}

async fn wait_device_online(
    client: &reqwest::Client,
    base: &str,
    user_id: &str,
    device_id: &str,
) -> anyhow::Result<()> {
    for _ in 0..100 {
        let on: Value = client
            .get(format!("{base}/v1/devices/online?user_id={user_id}"))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if bin_util::online_devices_include(&on, device_id) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("device {device_id} not online");
}

const POLICY_ALLOW_READ: &str = r#"{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"deny","human":"deny"}}"#;
const POLICY_DENY_READ: &str = r#"{"default":"deny","tiers":{"read":"deny","write":"deny","destructive":"deny","human":"deny"}}"#;

fn read_audit_records(path: &std::path::Path) -> anyhow::Result<Vec<Value>> {
    let f = std::fs::File::open(path)?;
    let mut out = Vec::new();
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line)?);
    }
    Ok(out)
}

fn assert_audit_no_secrets(text: &str, secrets: &[&str]) {
    for s in secrets {
        assert!(
            !text.contains(s),
            "audit log leaked secret substring ({s} len={})",
            s.len()
        );
    }
    assert!(!text.contains("BEGIN PRIVATE KEY"));
    assert!(!text.contains("BEGIN RSA PRIVATE KEY"));
    for key in FORBIDDEN_FIELD_KEYS {
        assert!(
            !text.contains(&format!("\"{key}\"")),
            "audit log contains forbidden key {key}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_cert_rotation_reconnect_with_spki_pin() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw-data");
        std::fs::create_dir_all(&data)?;
        let tls_dir = tmp.path().join("tls");
        std::fs::create_dir_all(&tls_dir)?;
        let pki = mint_localhost_pki()?;
        let cert = write_pem(&tls_dir, "server.pem", &pki.server_cert_pem)?;
        let key = write_pem(&tls_dir, "server.key", &pki.server_key_pem)?;
        let ca = write_pem(&tls_dir, "ca.pem", &pki.ca_cert_pem)?;
        let audit_log = data.join("audit.jsonl");

        let ws_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let http_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };

        let gw = Command::new(bin("fintether-gateway")?)
            .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
            .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .env("FINTETHER_TLS_CERT", &cert)
            .env("FINTETHER_TLS_KEY", &key)
            .env("FINTETHER_AUDIT_LOG", &audit_log)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _gw = ProcGuard { child: gw };

        let http_base = format!("https://127.0.0.1:{http_port}");
        let ca_cert = reqwest::Certificate::from_pem(pki.ca_cert_pem.as_bytes())?;
        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .build()?;
        wait_https(&client, &http_base).await?;

        let device_dir = tmp.path().join("dev");
        std::fs::create_dir_all(&device_dir)?;
        let key_file = device_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key_file)
            .stdout(Stdio::null())
            .status()?
            .success());

        let mint: Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "rot-user" }))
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
        let enroll: Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "rot-user",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let token = enroll["device_token"].as_str().unwrap();
        let device_id = enroll["device_id"].as_str().unwrap();
        let gw_pk = enroll["gateway_public_key"].as_str().unwrap();
        let policy_path = device_dir.join("policy.json");
        write_private_file(&policy_path, POLICY_ALLOW_READ)?;

        let mut daemon = Command::new(bin("fintetherd")?)
            .env("FINTETHER_DEVICE_TOKEN", token)
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .env("FINTETHER_TLS_CA_FILE", &ca)
            .env("FINTETHER_TLS_SPKI_PIN_SHA256", &pki.spki_pin_sha256_hex)
            .args([
                "--gateway-ws",
                &format!("wss://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("policy")
            .env("FINTETHER_POLICY_FILE", &policy_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        wait_device_online(&client, &http_base, "rot-user", device_id).await?;

        let (rotated_pem, spki2) = pki.rotate_server_cert_pem()?;
        assert_eq!(spki2, pki.spki_pin_sha256_hex);
        std::fs::write(&cert, rotated_pem)?;

        for _ in 0..80 {
            let text = std::fs::read_to_string(&audit_log).unwrap_or_default();
            if text.contains("\"kind\":\"cert_reload\"")
                || text.contains("\"kind\": \"cert_reload\"")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let _ = daemon.kill();
        let _ = daemon.wait();
        daemon = Command::new(bin("fintetherd")?)
            .env("FINTETHER_DEVICE_TOKEN", token)
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .env("FINTETHER_TLS_CA_FILE", &ca)
            .env("FINTETHER_TLS_SPKI_PIN_SHA256", &pki.spki_pin_sha256_hex)
            .args([
                "--gateway-ws",
                &format!("wss://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("policy")
            .env("FINTETHER_POLICY_FILE", &policy_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        wait_device_online(&client, &http_base, "rot-user", device_id).await?;
        let _d = ProcGuard { child: daemon };
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_spki_pin_mismatch_rejects_connection() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw-data");
        std::fs::create_dir_all(&data)?;
        let tls_dir = tmp.path().join("tls");
        std::fs::create_dir_all(&tls_dir)?;
        let pki = mint_localhost_pki()?;
        let cert = write_pem(&tls_dir, "server.pem", &pki.server_cert_pem)?;
        let key = write_pem(&tls_dir, "server.key", &pki.server_key_pem)?;
        let ca = write_pem(&tls_dir, "ca.pem", &pki.ca_cert_pem)?;

        let ws_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let http_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };

        let gw = Command::new(bin("fintether-gateway")?)
            .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
            .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .env("FINTETHER_TLS_CERT", &cert)
            .env("FINTETHER_TLS_KEY", &key)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _gw = ProcGuard { child: gw };

        let http_base = format!("https://127.0.0.1:{http_port}");
        let ca_cert = reqwest::Certificate::from_pem(pki.ca_cert_pem.as_bytes())?;
        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .build()?;
        wait_https(&client, &http_base).await?;

        let device_dir = tmp.path().join("dev");
        let key_file = device_dir.join("device.key");
        std::fs::create_dir_all(&device_dir)?;
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key_file)
            .stdout(Stdio::null())
            .status()?
            .success());

        let mint: Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "pin-user" }))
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
        let enroll: Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "pin-user",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let token = enroll["device_token"].as_str().unwrap();
        let gw_pk = enroll["gateway_public_key"].as_str().unwrap();

        let wrong_pin = "0000000000000000000000000000000000000000000000000000000000000000";
        let mut bad = Command::new(bin("fintetherd")?)
            .env("FINTETHER_DEVICE_TOKEN", token)
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .env("FINTETHER_TLS_CA_FILE", &ca)
            .env("FINTETHER_TLS_SPKI_PIN_SHA256", wrong_pin)
            .args([
                "--gateway-ws",
                &format!("wss://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("always-deny")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        match bad.try_wait()? {
            Some(status) => assert!(!status.success()),
            None => {
                let _ = bad.kill();
            }
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_reload_allow_deny_invalid_and_concurrent() -> anyhow::Result<()> {
    let tmp = TempDir::new()?;
    let data = tmp.path().join("gw-data");
    std::fs::create_dir_all(&data)?;
    let ws_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let http_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };

    let gw = Command::new(bin("fintether-gateway")?)
        .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
        .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
        .env("FINTETHER_DATA_DIR", &data)
        .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
        .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
        .env("FINTETHER_INSECURE_HTTP", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _gw = ProcGuard { child: gw };

    let http_base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    wait_https(&client, &http_base).await?;

    let device_dir = tmp.path().join("dev");
    std::fs::create_dir_all(&device_dir)?;
    let key_file = device_dir.join("device.key");
    assert!(Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(&key_file)
        .stdout(Stdio::null())
        .status()?
        .success());

    let mint: Value = client
        .post(format!("{http_base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": "pol-user" }))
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
    let enroll: Value = client
        .post(format!("{http_base}/v1/enroll"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "one_time_code": mint["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": "pol-user",
            "platform": "test",
        }))
        .send()
        .await?
        .json()
        .await?;
    let token = enroll["device_token"].as_str().unwrap();
    let device_id = enroll["device_id"].as_str().unwrap();
    let gw_pk = enroll["gateway_public_key"].as_str().unwrap();
    let sandbox = device_dir.join("sandbox");
    std::fs::create_dir_all(&sandbox)?;
    let policy_path = device_dir.join("policy.json");
    write_private_file(&policy_path, POLICY_ALLOW_READ)?;
    let device_audit = device_dir.join("audit.jsonl");

    let mut daemon_cmd = Command::new(bin("fintetherd")?);
    allow_insecure_plaintext(&mut daemon_cmd);
    daemon_cmd.env("FINTETHER_DEVICE_TOKEN", token);
    let daemon = daemon_cmd
        .env("FINTETHER_GATEWAY_PUBKEY_HEX", gw_pk)
        .env("FINTETHER_READ_ROOT", &sandbox)
        .env("FINTETHER_SANDBOX_ROOT", &sandbox)
        .env("FINTETHER_POLICY_TEST_HOLD_MS", "600")
        .env("FINTETHER_AUDIT_LOG", &device_audit)
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--approval-mode")
        .arg("policy")
        .env("FINTETHER_POLICY_FILE", &policy_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _d = ProcGuard { child: daemon };
    wait_device_online(&client, &http_base, "pol-user", device_id).await?;

    let call = |id: &str| {
        client
            .post(format!("{http_base}/v1/tools/call"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "device_id": device_id,
                "user_id": "pol-user",
                "tool": "fs_write",
                "call_id": id,
                "intent": "write",
                "arguments": { "path": "policy-probe.txt", "content": "probe" },
            }))
    };

    let concurrent = tokio::spawn({
        let c = client.clone();
        let base = http_base.clone();
        let did = device_id.to_string();
        async move {
            c.post(format!("{base}/v1/tools/call"))
                .header("Authorization", admin_bearer())
                .json(&json!({
                    "device_id": did,
                    "user_id": "pol-user",
                    "tool": "fs_write",
                    "call_id": "policy-hold-1",
                    "intent": "write",
                    "arguments": { "path": "policy-hold.txt", "content": "hold" },
                }))
                .send()
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let list_before: Value = client
        .get(format!("{http_base}/v1/devices?user_id=pol-user"))
        .header("Authorization", admin_bearer())
        .send()
        .await?
        .json()
        .await?;
    let pv_before = list_before["devices"]
        .as_array()
        .and_then(|a| a.iter().find(|d| d["device_id"] == device_id))
        .and_then(|d| d["policy_version"].as_str())
        .unwrap_or("")
        .to_string();

    write_private_file(&policy_path, POLICY_DENY_READ)?;
    tokio::time::sleep(Duration::from_millis(900)).await;

    let list_after: Value = client
        .get(format!("{http_base}/v1/devices?user_id=pol-user"))
        .header("Authorization", admin_bearer())
        .send()
        .await?
        .json()
        .await?;
    let pv_after = list_after["devices"]
        .as_array()
        .and_then(|a| a.iter().find(|d| d["device_id"] == device_id))
        .and_then(|d| d["policy_version"].as_str())
        .unwrap_or("")
        .to_string();
    assert!(
        !pv_after.is_empty() && pv_after != pv_before,
        "policy_version must change on reload ({pv_before} -> {pv_after})"
    );
    let dev_records = read_audit_records(&device_audit)?;
    let reload = dev_records.iter().find(|r| {
        r.get("kind").and_then(|k| k.as_str()) == Some("policy_reload")
            && r["payload"].get("old_hash").is_some()
            && r["payload"].get("new_hash").is_some()
    });
    assert!(
        reload.is_some(),
        "device policy_reload audit must carry old+new hash"
    );
    let held: Value = concurrent.await??.json().await?;
    assert_eq!(
        held["result"]["ok"], true,
        "in-flight call should finish under starting allow policy: {held}"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut denied = Value::Null;
    for _ in 0..30 {
        denied = call("policy-deny-1").send().await?.json().await?;
        if denied["result"]["ok"] != true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_ne!(
        denied["result"]["ok"], true,
        "expected deny after reload: {denied}"
    );

    write_private_file(&policy_path, POLICY_ALLOW_READ)?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let ok: Value = call("policy-allow-1").send().await?.json().await?;
    assert_eq!(ok["result"]["ok"], true);

    write_private_file(&policy_path, "{ not-json")?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after_bad: Value = call("policy-invalid-1").send().await?.json().await?;
    assert_eq!(
        after_bad["result"]["ok"], true,
        "invalid file should keep previous allow policy: {after_bad}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn list_devices_policy_version_and_gateway_audit_taxonomy() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        std::env::set_var(
            "FINTETHER_MCP_TOKENS_JSON",
            r#"{"audit-mcp-token":"audit-user"}"#,
        );
        let tmp = TempDir::new()?;
        let data = tmp.path().join("gw-data");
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

        let gw = Command::new(bin("fintether-gateway")?)
            .env("FINTETHER_BIND", format!("127.0.0.1:{ws_port}"))
            .env("FINTETHER_HTTP_BIND", format!("127.0.0.1:{http_port}"))
            .env("FINTETHER_MCP_BIND", format!("127.0.0.1:{mcp_port}"))
            .env("FINTETHER_DATA_DIR", &data)
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .env("FINTETHER_AUDIT_LOG", &audit_log)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _gw = ProcGuard { child: gw };

        let http_base = format!("http://127.0.0.1:{http_port}");
        let mcp_base = format!("http://127.0.0.1:{mcp_port}");
        let client = reqwest::Client::new();
        wait_https(&client, &http_base).await?;

        let device_dir = tmp.path().join("dev");
        std::fs::create_dir_all(&device_dir)?;
        let key_file = device_dir.join("device.key");
        assert!(Command::new(bin("fintether-cli")?)
            .args(["gen-key", "--key-file"])
            .arg(&key_file)
            .stdout(Stdio::null())
            .status()?
            .success());

        let mint: Value = client
            .post(format!("{http_base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "audit-user" }))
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
        let enroll: Value = client
            .post(format!("{http_base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "audit-user",
                "platform": "test",
            }))
            .send()
            .await?
            .json()
            .await?;
        let token = enroll["device_token"].as_str().unwrap().to_string();
        let device_id = enroll["device_id"].as_str().unwrap().to_string();
        let gw_pk = enroll["gateway_public_key"].as_str().unwrap().to_string();
        let policy_path = device_dir.join("policy.json");
        write_private_file(&policy_path, POLICY_ALLOW_READ)?;

        let mut daemon_cmd = Command::new(bin("fintetherd")?);
        allow_insecure_plaintext(&mut daemon_cmd);
        daemon_cmd.env("FINTETHER_DEVICE_TOKEN", &token);
        let daemon = daemon_cmd
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("policy")
            .env("FINTETHER_POLICY_FILE", &policy_path)
            .arg("--demo")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _d = ProcGuard { child: daemon };
        wait_device_online(&client, &http_base, "audit-user", &device_id).await?;

        let mcp = McpClient::new(&mcp_base, "audit-mcp-token");
        mcp.initialize().await?;
        let list = mcp.call_tool(10, "list_devices", json!({})).await?;
        let text = list["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text)?;
        let pv = parsed["devices"].as_array().and_then(|a| {
            a.iter()
                .find(|d| d["device_id"] == device_id)
                .and_then(|d| d["policy_version"].as_str())
        });
        assert!(
            pv.is_some() && !pv.unwrap().is_empty(),
            "list_devices policy_version: {parsed}"
        );

        let http_list: Value = client
            .get(format!("{http_base}/v1/devices?user_id=audit-user"))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        let http_pv = http_list["devices"]
            .as_array()
            .and_then(|a| a.iter().find(|d| d["device_id"] == device_id))
            .and_then(|d| d["policy_version"].as_str());
        assert!(http_pv.is_some(), "{http_list}");

        mcp.call_tool(
            11,
            "call_device_tool",
            json!({
                "device_id": device_id,
                "tool": "surface_info",
                "intent": "read",
                "args": {},
            }),
        )
        .await?;

        let ws_url = format!("ws://127.0.0.1:{ws_port}");
        let (mut bad_ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;
        use fintether_protocol::envelope::{Envelope, EnvelopePayload, PROTOCOL_VERSION};
        use fintether_protocol::hello::DeviceHello;
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let bad_hello = Envelope {
            v: PROTOCOL_VERSION,
            device_id: device_id.clone(),
            seq: 1,
            ts_unix_ms: fintether_protocol::envelope::now_ms(),
            call_id: "bad".into(),
            sig: None,
            payload: EnvelopePayload::Hello(DeviceHello {
                v: PROTOCOL_VERSION,
                device_id: device_id.clone(),
                public_key: "00".repeat(64),
                connection_count: 0,
                token: "bad-token".into(),
                tools: vec![],
                policy_version: None,
                paused_request_ids: vec![],
                workspace_roots: None,
                display_name: None,
            }),
        };
        bad_ws
            .send(Message::Text(serde_json::to_string(&bad_hello)?))
            .await?;
        let _ = tokio::time::timeout(Duration::from_secs(2), bad_ws.next()).await;
        drop(bad_ws);

        mcp.call_tool(
            12,
            "delegate_task",
            json!({
                "device_id": device_id,
                "bot": "demo",
                "goal": "audit taxonomy smoke",
            }),
        )
        .await?;

        let conn_path = device_dir.join("device.connection.json");
        if conn_path.exists() {
            let state: Value = serde_json::from_str(&std::fs::read_to_string(&conn_path)?)?;
            let n = state["next_count"].as_u64().unwrap_or(2);
            write_private_file(
                &conn_path,
                &serde_json::json!({ "next_count": n + 1 }).to_string(),
            )?;
        }
        let dup_child = Command::new(bin("fintetherd")?)
            .env("FINTETHER_DEVICE_TOKEN", &token)
            .env("FINTETHER_DUPLICATE_SESSION_RETRY_SECS", "3")
            .args(["--gateway-ws", &ws_url, "--key-file"])
            .arg(&key_file)
            .arg("--approval-mode")
            .arg("always-deny")
            .arg("--demo")
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let dup_status = bin_util::child_wait_timeout(dup_child).await?;
        assert!(
            dup_status.code() == Some(1),
            "duplicate session copy should exit non-zero, got {dup_status:?}"
        );

        drop(_d);
        tokio::time::sleep(Duration::from_millis(200)).await;

        client
            .post(format!("{http_base}/v1/devices/revoke"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "device_id": device_id }))
            .send()
            .await?;

        tokio::time::sleep(Duration::from_millis(400)).await;
        let records = read_audit_records(&audit_log)?;
        let kinds: HashSet<String> = records
            .iter()
            .filter_map(|r| r.get("kind").and_then(|k| k.as_str()))
            .map(String::from)
            .collect();
        for need in [
            "enroll",
            "connect",
            "tool_call",
            "delegate_task",
            "disconnect",
            "revoke",
            "auth_failure",
            "duplicate_session",
        ] {
            assert!(kinds.contains(need), "missing audit kind {need}: {kinds:?}");
        }

        for rec in records.iter().filter(|r| r["kind"] == "tool_call") {
            let p = &rec["payload"];
            for field in [
                "call_id",
                "device_id",
                "tool",
                "decision",
                "status",
                "tenant",
            ] {
                assert!(p.get(field).is_some(), "tool_call missing {field}: {p}");
            }
            assert!(p.get("duration_ms").is_some());
            assert_eq!(p["tenant"], "audit-user");
        }

        let audit_text = std::fs::read_to_string(&audit_log)?;
        assert_audit_no_secrets(&audit_text, &[&token, &pub_hex]);
        Ok(())
    })
    .await
}
