//! Blocker regression tests (token expiry reconnect, policy rename, session restart, revoke).

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    admin_bearer, allow_insecure_plaintext, apply_device_token, bin, write_private_file,
    INTEGRATION_ADMIN_TOKEN,
};

struct ProcGuard(Child);
impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_http(client: &reqwest::Client, base: &str) -> anyhow::Result<()> {
    for _ in 0..80 {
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
    anyhow::bail!("gateway HTTP not ready");
}

async fn wait_online(
    client: &reqwest::Client,
    base: &str,
    user: &str,
    device_id: &str,
) -> anyhow::Result<()> {
    for _ in 0..80 {
        let on: Value = client
            .get(format!("{base}/v1/devices/online?user_id={user}"))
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

/// Wait until a replacement daemon is actually serving after a half-open
/// session, not merely until the device id is listed online.
///
/// The gateway evicts a silent authenticated session after the 95s idle
/// timeout (`fintether-server/src/gateway.rs`). Reject-newer
/// (`owner_web/device_ws.rs`) refuses a second daemon until then, or until
/// an earlier TCP drop. The replacement daemon retries close 4404 for the
/// same 95s window (`duplicate_session_retry_window`), with reconnect
/// backoff capped at 30s. A fixed 65s sleep plus an 8s `wait_online` can
/// miss both the idle eviction and the post-eviction backoff, and
/// `wait_online` alone can return while the SIGSTOP'd session is still
/// listed. Poll a short `surface_info` probe instead.
async fn wait_recovered_after_half_open(
    client: &reqwest::Client,
    base: &str,
    user: &str,
    device_id: &str,
) -> anyhow::Result<()> {
    let budget = Duration::from_secs(145); // 95s idle + 30s backoff + margin for probe/setup
                                           // Nominal product ceiling is 95s idle eviction + 30s max reconnect backoff (125s).
                                           // Allow a few seconds beyond that for CI scheduling and sub-second poll jitter.
    let success_within = Duration::from_secs(130);
    let started = tokio::time::Instant::now();
    let deadline = started + budget;
    let mut last = format!("device {device_id} never listed online");
    loop {
        match probe_surface_if_online(client, base, user, device_id).await {
            Ok(()) => {
                let elapsed = started.elapsed();
                anyhow::ensure!(
                    elapsed <= success_within,
                    "device {device_id} recovered in {:.1}s, slower than {:.0}s test ceiling (nominal product bound 125s idle+backoff)",
                    elapsed.as_secs_f64(),
                    success_within.as_secs_f64()
                );
                return Ok(());
            }
            Err(e) => last = e.to_string(),
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "device {device_id} not recovered after half-open within {}s: {last}",
                budget.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn probe_surface_if_online(
    client: &reqwest::Client,
    base: &str,
    user: &str,
    device_id: &str,
) -> anyhow::Result<()> {
    let on: Value = client
        .get(format!("{base}/v1/devices/online?user_id={user}"))
        .header("Authorization", admin_bearer())
        .send()
        .await?
        .json()
        .await?;
    anyhow::ensure!(
        bin_util::online_devices_include(&on, device_id),
        "device {device_id} not online"
    );
    let probe: Value = client
        .post(format!("{base}/v1/tools/call"))
        .header("Authorization", admin_bearer())
        .timeout(Duration::from_secs(5))
        .json(&json!({
            "device_id": device_id,
            "user_id": user,
            "tool": "surface_info",
            "call_id": format!(
                "half-open-probe-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or_default()
            ),
            "intent": "read",
            "arguments": {},
        }))
        .send()
        .await?
        .json()
        .await?;
    anyhow::ensure!(
        probe.get("error").is_none(),
        "device must stay active after half-open recovery: {probe}"
    );
    Ok(())
}

async fn enroll(
    client: &reqwest::Client,
    base: &str,
    user: &str,
    key: &std::path::Path,
) -> anyhow::Result<(String, String, String)> {
    assert!(Command::new(bin("fintether-cli")?)
        .args(["gen-key", "--key-file"])
        .arg(key)
        .stdout(Stdio::null())
        .status()?
        .success());
    let mint: Value = client
        .post(format!("{base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": user }))
        .send()
        .await?
        .json()
        .await?;
    let pub_hex = String::from_utf8(
        Command::new(bin("fintether-cli")?)
            .args(["pubkey-from-key", "--key-file"])
            .arg(key)
            .output()?
            .stdout,
    )?
    .trim()
    .to_string();
    let enroll: Value = client
        .post(format!("{base}/v1/enroll"))
        .header("Authorization", admin_bearer())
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
    Ok((
        enroll["device_id"].as_str().unwrap().to_string(),
        enroll["device_token"].as_str().unwrap().to_string(),
        enroll["gateway_public_key"].as_str().unwrap().to_string(),
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_after_expired_device_token_succeeds() -> anyhow::Result<()> {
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
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .env("FINTETHER_DEVICE_TOKEN_TTL_SECS", "2")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    wait_http(&client, &base).await?;
    let dev = tmp.path().join("dev");
    std::fs::create_dir_all(&dev)?;
    let key = dev.join("d.key");
    let (device_id, token, gw_pk) = enroll(&client, &base, "exp-user", &key).await?;
    let policy = dev.join("policy.json");
    write_private_file(
        &policy,
        r#"{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"deny","human":"deny"}}"#,
    )?;

    let spawn_daemon = || -> std::io::Result<Child> {
        let mut cmd = Command::new(bin("fintetherd").map_err(std::io::Error::other)?);
        apply_device_token(&mut cmd, &token);
        cmd.args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key)
        .arg("--approval-mode")
        .arg("policy")
        .env("FINTETHER_POLICY_FILE", &policy)
        .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
        .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    };

    let mut first = spawn_daemon()?;
    wait_online(&client, &base, "exp-user", &device_id).await?;
    let _ = first.kill();
    let _ = first.wait();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let _d2 = ProcGuard(spawn_daemon()?);
    wait_online(&client, &base, "exp-user", &device_id).await?;
    Ok(())

    }).await
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_restarts_within_idle_after_half_open_session() -> anyhow::Result<()> {
    // Default e2e wall (180s) is too tight for 95s idle + 30s backoff + setup.
    tokio::time::timeout(Duration::from_secs(300), async move {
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
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        wait_http(&client, &base).await?;
        let dev = tmp.path().join("dev");
        std::fs::create_dir_all(&dev)?;
        let key = dev.join("d.key");
        let (device_id, token, gw_pk) = enroll(&client, &base, "restart-user", &key).await?;

        let mut d1 = Command::new(bin("fintetherd")?)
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
        wait_online(&client, &base, "restart-user", &device_id).await?;
        #[cfg(unix)]
        {
            unsafe {
                libc::kill(d1.id() as i32, libc::SIGSTOP);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = d1.kill();
            let _ = d1.wait();
        }

        let _d2 = ProcGuard(
            Command::new(bin("fintetherd")?)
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
                .spawn()?,
        );

        wait_recovered_after_half_open(&client, &base, "restart-user", &device_id).await?;
        #[cfg(unix)]
        {
            unsafe {
                libc::kill(d1.id() as i32, libc::SIGCONT);
            }
            let _ = d1.kill();
            let _ = d1.wait();
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|_| panic!("e2e test exceeded 300s wall clock"))
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_kicks_session_and_refuses_tool_call() -> anyhow::Result<()> {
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
            .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
            .env("FINTETHER_INSECURE_HTTP", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    wait_http(&client, &base).await?;
    let dev = tmp.path().join("dev");
    std::fs::create_dir_all(&dev)?;
    let key = dev.join("d.key");
    let (device_id, token, gw_pk) = enroll(&client, &base, "rev-user", &key).await?;
    let policy = dev.join("policy.json");
    write_private_file(
        &policy,
        r#"{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"deny","human":"deny"}}"#,
    )?;

    let _d = ProcGuard(
        Command::new(bin("fintetherd")?)
            .env("FINTETHER_DEVICE_TOKEN", &token)
            .env("FINTETHER_DEVICE_TOKEN", &token)
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("policy")
            .env("FINTETHER_POLICY_FILE", &policy)
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    wait_online(&client, &base, "rev-user", &device_id).await?;

    client
        .post(format!("{base}/v1/devices/revoke"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "device_id": device_id }))
        .send()
        .await?;

    tokio::time::sleep(Duration::from_millis(400)).await;
    let on: Value = client
        .get(format!("{base}/v1/devices/online?user_id=rev-user"))
        .header("Authorization", admin_bearer())
        .send()
        .await?
        .json()
        .await?;
    assert!(
        !bin_util::online_devices_include(&on, &device_id),
        "revoked device must be offline: {on}"
    );

    let resp: Value = client
        .post(format!("{base}/v1/tools/call"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "device_id": device_id,
            "user_id": "rev-user",
            "tool": "surface_info",
            "call_id": "revoke-probe",
            "intent": "read",
            "arguments": {},
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(
        resp.get("error").is_some() || resp["result"].get("error_code").is_some(),
        "tool call after revoke must fail: {resp}"
    );
    Ok(())

    }).await
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_tools_call_rejects_cross_tenant_user_id() -> anyhow::Result<()> {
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
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        wait_http(&client, &base).await?;
        let dev = tmp.path().join("dev");
        std::fs::create_dir_all(&dev)?;
        let key = dev.join("d.key");
        let (device_id, token, gw_pk) = enroll(&client, &base, "owner-a", &key).await?;
        let _d = ProcGuard(
            Command::new(bin("fintetherd")?)
                .env("FINTETHER_DEVICE_TOKEN", &token)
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
                .spawn()?,
        );
        wait_online(&client, &base, "owner-a", &device_id).await?;

        let resp: Value = client
            .post(format!("{base}/v1/tools/call"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "device_id": device_id,
                "user_id": "other-user",
                "tool": "surface_info",
                "call_id": "cross-tenant",
                "intent": "read",
                "arguments": {},
            }))
            .send()
            .await?
            .json()
            .await?;
        let err = resp["error"].as_str().unwrap_or("");
        assert!(
            err.contains("forbidden") || err.contains("scope") || err.contains("unknown device"),
            "expected cross-tenant rejection, got {resp}"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_device_http_enroll_returns_explicit_error() -> anyhow::Result<()> {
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
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        wait_http(&client, &base).await?;
        let dev = tmp.path().join("dev");
        std::fs::create_dir_all(&dev)?;
        let key = dev.join("d.key");
        let (device_id, _token, _gw_pk) = enroll(&client, &base, "rev-re", &key).await?;
        client
            .post(format!("{base}/v1/devices/revoke"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "device_id": device_id }))
            .send()
            .await?;

        let mint: Value = client
            .post(format!("{base}/v1/enroll/mint"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "user_id": "rev-re" }))
            .send()
            .await?
            .json()
            .await?;
        let pub_hex = String::from_utf8(
            Command::new(bin("fintether-cli")?)
                .args(["pubkey-from-key", "--key-file"])
                .arg(&key)
                .output()?
                .stdout,
        )?
        .trim()
        .to_string();
        let enroll_resp = client
            .post(format!("{base}/v1/enroll"))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "one_time_code": mint["one_time_code"],
                "public_key_hex": pub_hex,
                "user_id": "rev-re",
                "platform": "test",
            }))
            .send()
            .await?;
        assert_eq!(enroll_resp.status(), 403);
        let body: Value = enroll_resp.json().await?;
        assert!(
            body["error"]
                .as_str()
                .unwrap_or("")
                .contains("re-enrollment denied"),
            "expected explicit enroll error, got {body}"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_device_hello_ws_4405_fintetherd_exits_fast() -> anyhow::Result<()> {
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
                .env("FINTETHER_ADMIN_TOKEN", INTEGRATION_ADMIN_TOKEN)
                .env("FINTETHER_INSECURE_HTTP", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let base = format!("http://127.0.0.1:{http_port}");
        let client = reqwest::Client::new();
        wait_http(&client, &base).await?;
        let dev = tmp.path().join("dev");
        std::fs::create_dir_all(&dev)?;
        let key = dev.join("d.key");
        let (device_id, token, gw_pk) = enroll(&client, &base, "rev-ws", &key).await?;
        client
            .post(format!("{base}/v1/devices/revoke"))
            .header("Authorization", admin_bearer())
            .json(&json!({ "device_id": device_id }))
            .send()
            .await?;

        let started = std::time::Instant::now();
        let mut child = Command::new(bin("fintetherd")?);
        child.env("FINTETHER_DEVICE_TOKEN", &token);
        allow_insecure_plaintext(&mut child);
        let mut child = child
            .env("FINTETHER_GATEWAY_PUBKEY_HEX", &gw_pk)
            .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
            .args([
                "--gateway-ws",
                &format!("ws://127.0.0.1:{ws_port}"),
                "--key-file",
            ])
            .arg(&key)
            .arg("--approval-mode")
            .arg("always-deny")
            .arg("--demo")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stderr"))?;
        let status = bin_util::child_wait_timeout(child).await?;
        let mut err_text = String::new();
        let _ = std::io::Read::read_to_string(&mut stderr, &mut err_text);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "revoked daemon must not sit in reconnect loop: {:?} stderr={err_text}",
            started.elapsed()
        );
        assert_eq!(
            status.code(),
            Some(1),
            "expected exit 1 on revoked hello, stderr={err_text}"
        );
        assert!(
            err_text.contains("4405") || err_text.contains("re-enrollment denied"),
            "stderr should mention 4405 / revoke reason, got {err_text:?}"
        );
        Ok(())
    })
    .await
}
