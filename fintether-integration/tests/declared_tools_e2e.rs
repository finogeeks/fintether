//! Declared tools (`tools.toml`) process e2e: command, mcp_stdio, long_running, delegate alias.
#![allow(clippy::too_many_arguments)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;

#[path = "harness/bin_util.rs"]
mod bin_util;
use bin_util::{
    admin_bearer, allow_insecure_plaintext, bin, path_for_toml, pin_gateway_pubkey,
    write_private_file,
};

/// Process/stack e2e shares real binaries; serialize to avoid cross-test races on some hosts.
static DECLARED_E2E_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn declared_e2e_serial() -> tokio::sync::MutexGuard<'static, ()> {
    DECLARED_E2E_SERIAL.lock().await
}

struct ProcGuard(Child);
impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Stack {
    #[allow(dead_code)]
    _tmp: TempDir,
    client: reqwest::Client,
    http_base: String,
    device_id: String,
    _gw: ProcGuard,
    #[allow(dead_code)]
    _daemon: ProcGuard,
    device_dir: PathBuf,
    audit_path: PathBuf,
}

fn tools_toml_echo(ftest: &Path) -> String {
    format!(
        r#"
[[tools]]
name = "echo_read"
description = "Echo argv (read)"
kind = "command"
intent = "read"
command = "{exe}"
args_template = ["{{{{payload}}}}"]
input_schema = {{ type = "object", properties = {{ payload = {{ type = "string" }} }}, required = ["payload"] }}
timeout_secs = 10
max_output_bytes = 65536

[[tools]]
name = "echo_write"
description = "Echo argv (write)"
kind = "command"
intent = "write"
command = "{exe}"
args_template = ["{{{{payload}}}}"]
input_schema = {{ type = "object", properties = {{ payload = {{ type = "string" }} }}, required = ["payload"] }}
timeout_secs = 10

[[tools]]
name = "local-bot"
description = "Long-running agent stub"
kind = "command"
intent = "write"
long_running = true
command = "{exe}"
args_template = ["bot:{{{{goal}}}}"]
input_schema = {{ type = "object", properties = {{ goal = {{ type = "string" }} }}, required = ["goal"] }}
timeout_secs = 30

[[tools]]
name = "destructive_rm"
description = "Destructive echo"
kind = "command"
intent = "destructive"
command = "{exe}"
args_template = ["rm-{{{{x}}}}"]
input_schema = {{ type = "object", properties = {{ x = {{ type = "string" }} }}, required = ["x"] }}
timeout_secs = 5
"#,
        exe = path_for_toml(ftest)
    )
}

async fn start_stack(tools_body: &str, approval: &str) -> anyhow::Result<Stack> {
    let tmp = TempDir::new()?;
    let data = tmp.path().join("gw-data");
    std::fs::create_dir_all(&data)?;
    let device_dir = tmp.path().join("dev");
    std::fs::create_dir_all(&device_dir)?;
    let tools_path = device_dir.join("tools.toml");
    write_private_file(&tools_path, tools_body)?;
    let policy_path = device_dir.join("policy.json");
    write_private_file(&policy_path, approval)?;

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
        .env("FINTETHER_ADMIN_TOKEN", bin_util::INTEGRATION_ADMIN_TOKEN)
        .env("FINTETHER_INSECURE_HTTP", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let http_base = format!("http://127.0.0.1:{http_port}");
    let client = reqwest::Client::new();
    for _ in 0..80 {
        if client
            .get(format!("{http_base}/v1/devices/online?user_id=dt-user"))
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
        .stderr(Stdio::null())
        .status()?
        .success());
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
        .post(format!("{http_base}/v1/enroll/mint"))
        .header("Authorization", admin_bearer())
        .json(&json!({ "user_id": "dt-user" }))
        .send()
        .await?
        .json()
        .await?;
    let enroll: serde_json::Value = client
        .post(format!("{http_base}/v1/enroll"))
        .header("Authorization", admin_bearer())
        .json(&json!({
            "one_time_code": enroll["one_time_code"],
            "public_key_hex": pub_hex,
            "user_id": "dt-user",
            "platform": "desktop",
        }))
        .send()
        .await?
        .json()
        .await?;
    let device_token = enroll["device_token"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("enroll missing device_token (response: {enroll})"))?;
    write_private_file(&device_dir.join("token"), device_token)?;
    let device_id = enroll["device_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("enroll missing device_id (response: {enroll})"))?
        .to_string();

    let audit_path = device_dir.join("audit.jsonl");
    let mut daemon = Command::new(bin("fintetherd")?);
    allow_insecure_plaintext(&mut daemon);
    pin_gateway_pubkey(&mut daemon, &enroll)?;
    let daemon = daemon
        .args([
            "--gateway-ws",
            &format!("ws://127.0.0.1:{ws_port}"),
            "--key-file",
        ])
        .arg(&key_file)
        .arg("--audit-log")
        .arg(&audit_path)
        .arg("--device-token-file")
        .arg(device_dir.join("token"))
        .arg("--approval-mode")
        .arg("policy")
        .arg("--policy-file")
        .arg(&policy_path)
        .arg("--tools-file")
        .arg(&tools_path)
        .arg("--read-root")
        .arg(device_dir.join("read_root"))
        .arg("--sandbox-root")
        .arg(device_dir.join("sandbox"))
        .env("FINTETHER_ALLOW_INSECURE_PLAINTEXT", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let mut online = false;
    for _ in 0..200 {
        let n: serde_json::Value = client
            .get(format!("{http_base}/v1/devices/online?user_id=dt-user"))
            .header("Authorization", admin_bearer())
            .send()
            .await?
            .json()
            .await?;
        if bin_util::online_devices_include(&n, &device_id) {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !online {
        anyhow::bail!("fintetherd never appeared online (device_id={device_id})");
    }

    Ok(Stack {
        _tmp: tmp,
        client,
        http_base,
        device_id,
        _gw: ProcGuard(gw),
        _daemon: ProcGuard(daemon),
        device_dir,
        audit_path,
    })
}

async fn call_tool(
    stack: &Stack,
    tool: &str,
    intent: &str,
    args: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let body = json!({
        "device_id": stack.device_id,
        "user_id": "dt-user",
        "tool": tool,
        "intent": intent,
        "arguments": args,
    });
    let v: serde_json::Value = stack
        .client
        .post(format!("{}/v1/tools/call", stack.http_base))
        .header("Authorization", admin_bearer())
        .json(&body)
        .send()
        .await?
        .json()
        .await?;
    Ok(v)
}

const POLICY: &str = r#"{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"prompt","human":"prompt"}}"#;
const POLICY_DENY_DESTRUCTIVE: &str = r#"{"default":"deny","tiers":{"read":"allow","write":"allow","destructive":"deny","human":"deny"}}"#;

#[tokio::test(flavor = "multi_thread")]
async fn declared_command_happy_path_and_shell_injection() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest = bin("ftest_echo")?;
        let stack = start_stack(&tools_toml_echo(&ftest), POLICY).await?;
        let inj = "; rm -rf / | $(echo pwn) `ticks`";
        let r = call_tool(&stack, "echo_read", "read", json!({ "payload": inj })).await?;
        assert_eq!(
            r.get("result")
                .and_then(|x| x.get("ok"))
                .and_then(|x| x.as_bool()),
            Some(true)
        );
        let stdout = r["result"]["result"]["stdout"].as_str().unwrap_or("");
        assert!(
            stdout.contains(inj),
            "injection payload passed literally: {stdout}"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn declared_schema_rejection() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest = bin("ftest_echo")?;
        let stack = start_stack(&tools_toml_echo(&ftest), POLICY).await?;
        let r = call_tool(&stack, "echo_read", "read", json!({})).await?;
        assert_ne!(
            r.get("result")
                .and_then(|x| x.get("ok"))
                .and_then(|x| x.as_bool()),
            Some(true)
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn declared_timeout_and_output_cap() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest_large = bin("ftest_large")?;
        let body = format!(
            r#"
[[tools]]
name = "huge"
description = "huge"
kind = "command"
intent = "read"
command = "{large}"
args_template = ["2097152"]
timeout_secs = 10
max_output_bytes = 4096
"#,
            large = path_for_toml(&ftest_large),
        );
        let stack = start_stack(&body, POLICY).await?;
        let huge = call_tool(&stack, "huge", "read", json!({})).await?;
        let inner = &huge["result"]["result"];
        let stdout = inner["stdout"].as_str().unwrap_or("");
        assert!(
            inner["truncated"].as_bool() == Some(true) || stdout.len() <= 4096,
            "stdout not capped: len={} {huge}",
            stdout.len()
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn delegate_task_alias_and_get_task() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest = bin("ftest_echo")?;
        let stack = start_stack(&tools_toml_echo(&ftest), POLICY).await?;
        let call_id = ulid::Ulid::new().to_string();
        let accepted: serde_json::Value = stack
            .client
            .post(format!("{}/v1/tools/call", stack.http_base))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "call_id": call_id,
                "device_id": stack.device_id,
                "user_id": "dt-user",
                "tool": "local-bot",
                "intent": "write",
                "arguments": { "goal": "docker-style goal" },
            }))
            .send()
            .await?
            .json()
            .await?;
        assert!(
            accepted["result"]["status"].as_str() == Some("accepted")
                || accepted["result"]["call_id"].is_string(),
            "long_running not accepted: {accepted}"
        );
        let call_id = accepted["call_id"]
            .as_str()
            .or_else(|| accepted["result"]["call_id"].as_str())
            .unwrap_or(&call_id);
        let mut status = String::new();
        // 30s budget: this poll was 8s (80x100ms) and flake-failed once under
        // catalogue load with status still `accepted`; 10/10 clean reruns.
        for _ in 0..300 {
            let task: serde_json::Value = stack
                .client
                .get(format!(
                    "{}/v1/tasks/{}?device_id={}&user_id=dt-user",
                    stack.http_base, call_id, stack.device_id
                ))
                .header("Authorization", admin_bearer())
                .send()
                .await?
                .json()
                .await?;
            status = task
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();
            if status == "succeeded" || status == "failed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(status, "succeeded");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn destructive_declared_tool_requires_confirm() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest = bin("ftest_echo")?;
        let stack = start_stack(&tools_toml_echo(&ftest), POLICY).await?;
        let r = call_tool(
            &stack,
            "destructive_rm",
            "destructive",
            json!({ "x": "file" }),
        )
        .await?;
        let code = r["result"]["error_code"].as_str().unwrap_or("");
        assert!(
            code.contains("destructive")
                || code.contains("Destructive")
                || r["result"]["ok"] == false,
            "{r}"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn declared_audit_fields_present() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest = bin("ftest_echo")?;
        let stack = start_stack(&tools_toml_echo(&ftest), POLICY).await?;
        let reply = call_tool(&stack, "echo_read", "read", json!({ "payload": "hi" })).await?;
        let ok = reply
            .get("result")
            .and_then(|result| result.get("ok"))
            .and_then(|value| value.as_bool());
        anyhow::ensure!(ok == Some(true), "echo_read did not succeed: {reply}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let audit = std::fs::read_to_string(&stack.audit_path).unwrap_or_default();
            if audit.contains("exit_code") || audit.contains("args_hash") {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!("audit missing exit_code/args_hash: {audit}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_toml_hot_reload() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest = bin("ftest_echo")?;
        let stack = start_stack(&tools_toml_echo(&ftest), POLICY).await?;
        let tools_path = stack.device_dir.join("tools.toml");
        let mut body = tools_toml_echo(&ftest);
        body.push_str("\n[[tools]]\nname = \"after_reload\"\ndescription = \"r\"\nkind = \"command\"\nintent = \"read\"\n");
        body.push_str(&format!(
            "command = \"{}\"\nargs_template = [\"reloaded\"]\n",
            path_for_toml(&ftest)
        ));
        let tmp = stack.device_dir.join("tools.toml.tmp");
        write_private_file(&tmp, &body)?;
        std::fs::rename(&tmp, &tools_path)?;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let r = call_tool(&stack, "after_reload", "read", json!({})).await;
            if r.is_ok() && r?["result"]["ok"].as_bool() == Some(true) {
                return Ok(());
            }
        }
        anyhow::bail!("after_reload tool never appeared");
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn delegate_destructive_under_deny_is_rejected_and_audited() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let ftest = bin("ftest_echo")?;
        let stack = start_stack(&tools_toml_echo(&ftest), POLICY_DENY_DESTRUCTIVE).await?;
        let call_id = ulid::Ulid::new().to_string();
        let resp: serde_json::Value = stack
            .client
            .post(format!("{}/v1/tools/call", stack.http_base))
            .header("Authorization", admin_bearer())
            .json(&json!({
                "call_id": call_id,
                "device_id": stack.device_id,
                "user_id": "dt-user",
                "tool": "delegate_task",
                "intent": "destructive",
                "arguments": {
                    "v": 1,
                    "call_id": call_id,
                    "bot": "destructive_rm",
                    "goal": "try delete",
                    "scope": {
                        "intent_max": "destructive",
                        "tools_allow": ["destructive_rm"]
                    },
                    "deadline_unix_ms": fintether_protocol::envelope::now_ms() + 60_000,
                }
            }))
            .send()
            .await?
            .json()
            .await?;
        let status = resp["result"]["status"].as_str().unwrap_or("");
        let err = resp["result"]["error_code"].as_str().unwrap_or("");
        let summary = resp["result"]["summary"].as_str().unwrap_or("");
        assert!(
            status == "denied"
                || err.contains("destructive")
                || err.contains("deny")
                || err.contains("Approval")
                || summary.contains("destructive"),
            "expected deny, got {resp}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        let audit = std::fs::read_to_string(&stack.audit_path)?;
        assert!(
            audit.contains("approval_denied") || audit.contains("destructive_rm"),
            "audit missing denial: {audit}"
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_stdio_proxy_echo() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let tiny = bin("tiny_mcp_stdio")?;
        let body = format!(
            r#"
[[tools]]
name = "tk"
description = "testkit mcp"
kind = "mcp_stdio"
intent = "read"
command = "{exe}"
args_template = []
include_tools = ["echo"]
"#,
            exe = path_for_toml(&tiny),
        );
        let ftest = bin("ftest_echo")?;
        let combined = format!("{}\n{}", tools_toml_echo(&ftest), body);
        let stack = start_stack(&combined, POLICY).await?;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let r = call_tool(&stack, "tk.echo", "read", json!({ "text": "hello" })).await;
            if let Ok(v) = r {
                if v["result"]["ok"].as_bool() == Some(true) {
                    let s = serde_json::to_string(&v["result"]["result"])?;
                    assert!(s.contains("mcp:hello"), "{s}");
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        anyhow::bail!("mcp tool never succeeded");
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[cfg(unix)]
async fn mcp_stdio_respawns_after_server_killed() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async {
        let _serial = declared_e2e_serial().await;
        let tiny = bin("tiny_mcp_stdio")?;
        let body = format!(
            r#"
[[tools]]
name = "tk"
description = "testkit mcp"
kind = "mcp_stdio"
intent = "read"
command = "{exe}"
args_template = []
include_tools = ["echo"]
"#,
            exe = path_for_toml(&tiny),
        );
        let ftest = bin("ftest_echo")?;
        let combined = format!("{}\n{}", tools_toml_echo(&ftest), body);
        let stack = start_stack(&combined, POLICY).await?;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let r = call_tool(&stack, "tk.echo", "read", json!({ "text": "warm" })).await;
            if r.is_ok() && r.unwrap()["result"]["ok"].as_bool() == Some(true) {
                break;
            }
        }
        #[cfg(unix)]
        {
            let out = std::process::Command::new("pgrep")
                .arg("-f")
                .arg("tiny_mcp_stdio")
                .output()?;
            if out.status.success() {
                for line in std::str::from_utf8(&out.stdout)?.lines() {
                    if let Ok(pid) = line.trim().parse::<i32>() {
                        let _ = std::process::Command::new("kill")
                            .args(["-KILL", &pid.to_string()])
                            .status();
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        for _ in 0..30 {
            let r = call_tool(&stack, "tk.echo", "read", json!({ "text": "after" })).await;
            if let Ok(v) = r {
                if v["result"]["ok"].as_bool() == Some(true) {
                    let s = serde_json::to_string(&v["result"]["result"])?;
                    assert!(s.contains("mcp:after"), "{s}");
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        anyhow::bail!("mcp tool call after kill never succeeded");
    })
    .await
}
