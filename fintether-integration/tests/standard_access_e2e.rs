//! Standard path end to end with the real binaries: gateway, `fintetherd
//! install` on a terminal, `fintetherd connect`, and an agent calling the
//! device through `/mcp`.
//!
//! The FinShield test needs `FINTETHER_REQUIRE_REAL_FINSAFE=1` and
//! `FINSAFE_BIN` (Linux); the other tests run with no FinShield installed.
//! Build `fintether-gateway` and `fintetherd` first.
#![cfg(unix)]

#[path = "harness/bin_util.rs"]
mod bin_util;

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const REDIRECT: &str = "http://127.0.0.1:9/callback";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs a command on a pseudo-terminal and types each reply when its prompt
/// appears. `install` and `approve-access` refuse to run without a terminal.
fn run_on_terminal(mut command: Command, answers: &[(&str, String)]) -> Result<(bool, String)> {
    let (mut master, mut slave) = (0, 0);
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    ensure!(opened == 0, "no pseudo-terminal available");
    let mut master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    command
        .stdin(slave.try_clone()?)
        .stdout(slave.try_clone()?)
        .stderr(slave);
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    // The parent's copies of the terminal's far end go away with the command.
    drop(command);

    let mut seen = Vec::new();
    let (mut searched, mut next) = (0, 0);
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut exited = None;
    loop {
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll, 1, 100) };
        let mut closed = false;
        if ready > 0 {
            let mut chunk = [0u8; 4096];
            match master.read(&mut chunk) {
                Ok(0) | Err(_) => closed = true,
                Ok(n) => seen.extend_from_slice(&chunk[..n]),
            }
        }
        if let Some((prompt, reply)) = answers.get(next) {
            let text = String::from_utf8_lossy(&seen[searched..]).into_owned();
            if let Some(at) = text.find(prompt) {
                searched += at + prompt.len();
                master.write_all(format!("{reply}\n").as_bytes())?;
                next += 1;
            }
        }
        if exited.is_none() {
            exited = child.try_wait()?;
        }
        if closed || (exited.is_some() && ready == 0) {
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "terminal command timed out after prompt {next}: {}",
                String::from_utf8_lossy(&seen)
            );
        }
    }
    let status = match exited {
        Some(status) => status,
        None => child.wait()?,
    };
    Ok((
        status.success(),
        String::from_utf8_lossy(&seen).into_owned(),
    ))
}

struct Gateway {
    root: tempfile::TempDir,
    public_port: u16,
    setup_port: u16,
    child: Child,
}

impl Gateway {
    fn start() -> Result<Self> {
        let root = tempfile::Builder::new()
            .prefix("fintether-standard-e2e-gw-")
            .tempdir()?;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        std::fs::write(root.path().join("cert.pem"), cert.cert.pem())?;
        let key = root.path().join("tls.key");
        std::fs::write(&key, cert.key_pair.serialize_pem())?;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        let public_port = free_port();
        let mut setup_port = free_port();
        while setup_port == public_port {
            setup_port = free_port();
        }
        let log = std::fs::File::create(root.path().join("gateway.log"))?;
        let child = Command::new(bin_util::bin("fintether-gateway")?)
            .args([
                "--owner-origin",
                &format!("https://localhost:{public_port}"),
                "--http-bind",
                &format!("127.0.0.1:{public_port}"),
                "--owner-setup-bind",
                &format!("127.0.0.1:{setup_port}"),
            ])
            .arg("--data-dir")
            .arg(root.path().join("state"))
            .arg("--tls-cert")
            .arg(root.path().join("cert.pem"))
            .arg("--tls-key")
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()?;
        Ok(Self {
            root,
            public_port,
            setup_port,
            child,
        })
    }

    fn public(&self) -> String {
        format!("https://localhost:{}", self.public_port)
    }

    fn setup(&self) -> String {
        format!("http://127.0.0.1:{}", self.setup_port)
    }

    fn ca_file(&self) -> PathBuf {
        self.root.path().join("cert.pem")
    }

    /// The gateway's chained owner audit log, wherever the data folder keeps it.
    fn owner_audit(&self) -> Result<PathBuf> {
        fn find(dir: &Path) -> Option<PathBuf> {
            for entry in std::fs::read_dir(dir).ok()?.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if let Some(found) = find(&path) {
                        return Some(found);
                    }
                } else if path.file_name().is_some_and(|n| n == "owner-audit.jsonl") {
                    return Some(path);
                }
            }
            None
        }
        find(&self.root.path().join("state")).context("gateway owner audit log not found")
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A running `fintetherd connect`.
struct Connected {
    child: Child,
    log: PathBuf,
}

impl Connected {
    fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Connected {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct CallResult {
    body: Value,
    /// Time from the request to the first streamed output chunk.
    first_chunk: Option<Duration>,
    total: Duration,
}

impl CallResult {
    fn stdout(&self) -> &str {
        self.body["stdout"].as_str().unwrap_or("")
    }

    fn stderr(&self) -> &str {
        self.body["stderr"].as_str().unwrap_or("")
    }

    fn error(&self) -> Option<&str> {
        self.body["error_code"].as_str()
    }
}

/// One gateway, one signed-in agent and one installed device.
struct World {
    gateway: Gateway,
    client: Client,
    token: String,
    device_id: String,
    /// Kept under the home folder, like a real device and workspace.
    home: tempfile::TempDir,
    data: PathBuf,
    work: PathBuf,
}

impl World {
    async fn install() -> Result<Self> {
        let gateway = Gateway::start()?;
        let ca = reqwest::Certificate::from_pem(&std::fs::read(gateway.ca_file())?)?;
        let client = Client::builder()
            .no_proxy()
            .add_root_certificate(ca)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        // Owner setup on the loopback setup port.
        let page = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match client
                    .get(format!("{}/setup", gateway.setup()))
                    .send()
                    .await
                {
                    Ok(page) => return page.text().await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        })
        .await
        .context("gateway did not start")??;
        let hidden = |name: &str| -> Result<String> {
            Ok(page
                .split(&format!("name=\"{name}\" value=\""))
                .nth(1)
                .context("setup form field missing")?
                .split('"')
                .next()
                .unwrap_or_default()
                .to_string())
        };
        let password = format!("e2e-only-{}", ulid::Ulid::new());
        let setup = client
            .post(format!("{}/setup", gateway.setup()))
            .header("origin", gateway.setup())
            .form(&[
                ("challenge", hidden("challenge")?),
                ("csrf", hidden("csrf")?),
                ("password", password.clone()),
                ("confirm", password),
            ])
            .send()
            .await?;
        ensure!(
            setup.status() == 201,
            "owner setup failed: {}",
            setup.status()
        );

        // The agent registers and starts a sign-in. The page shows the code
        // that the device owner types into `fintetherd install`.
        let registered: Value = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let sent = client
                    .post(format!("{}/oauth/register", gateway.public()))
                    .json(&json!({"client_name":"e2e-agent","redirect_uris":[REDIRECT]}))
                    .send()
                    .await;
                match sent {
                    Ok(response) => return response.json().await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
        })
        .await
        .context("public listener did not start")??;
        let client_id = registered["client_id"]
            .as_str()
            .context("no client_id")?
            .to_string();
        let verifier = format!("{}{}", ulid::Ulid::new(), "v".repeat(40));
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        let resource = format!("{}/mcp", gateway.public());
        let authorize = reqwest::Url::parse_with_params(
            &format!("{}/oauth/authorize", gateway.public()),
            &[
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", REDIRECT),
                ("resource", resource.as_str()),
                ("scope", "fintether.device"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("state", "e2e"),
            ],
        )?;
        let page = client.get(authorize.clone()).send().await?.text().await?;
        let signin_code = page
            .split("<strong><code>")
            .nth(1)
            .and_then(|rest| rest.split("</code>").next())
            .context("sign-in page shows no code")?
            .to_string();

        let home = tempfile::Builder::new()
            .prefix(".fintether-standard-e2e-")
            .tempdir_in(std::env::var_os("HOME").context("HOME")?)?;
        let base = std::fs::canonicalize(home.path())?;
        let data = base.join("device");
        let work = base.join("work");
        std::fs::create_dir_all(&work)?;
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o750))?;

        let mut install = Command::new(bin_util::bin("fintetherd")?);
        install
            .arg("install")
            .arg("--data-dir")
            .arg(&data)
            .args(["--name", "E2E device"])
            .env("FINTETHER_TLS_CA_FILE", gateway.ca_file());
        let answers = [
            ("Gateway address:", gateway.public()),
            ("Binding or sign-in code:", signin_code.clone()),
            ("Access: 1 workspace, 2 named commands, 3 both:", "1".into()),
            ("Workspace name:", "app".into()),
            ("Workspace description:", "Work on the app".into()),
            ("Folders, comma-separated:", work.display().to_string()),
            ("Timeout (empty for 30m):", "30s".into()),
            ("Continue with this workspace? [y/N]:", "y".into()),
            ("Bind this device to that agent? [y/N]:", "y".into()),
        ];
        let (ok, transcript) =
            tokio::task::spawn_blocking(move || run_on_terminal(install, &answers)).await??;
        let transcript = transcript.replace(&signin_code, "<sign-in code>");
        ensure!(ok, "fintetherd install failed:\n{transcript}");

        // The agent's sign-in completes once the device approved it.
        let redirect = client.get(authorize).send().await?;
        let location = redirect
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .context("sign-in was not approved by install")?
            .to_string();
        let code = reqwest::Url::parse(&location)?
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .context("no authorization code")?;
        let token: Value = client
            .post(format!("{}/oauth/token", gateway.public()))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("client_id", client_id.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", verifier.as_str()),
                ("resource", resource.as_str()),
            ])
            .send()
            .await?
            .json()
            .await?;
        let token = token["access_token"]
            .as_str()
            .context("no access token")?
            .to_string();

        let mut world = Self {
            gateway,
            client,
            token,
            device_id: String::new(),
            home,
            data,
            work,
        };
        let devices = world.devices().await?;
        ensure!(devices.len() == 1, "expected one device: {devices:?}");
        world.device_id = devices[0]["device_id"].as_str().unwrap().to_string();
        Ok(world)
    }

    fn base(&self) -> PathBuf {
        std::fs::canonicalize(self.home.path()).unwrap()
    }

    fn access_file(&self) -> PathBuf {
        self.data.join("access.toml")
    }

    /// The allow-list used after the installer's own: a workspace, the same
    /// with network, one with a short timeout, and a named command.
    fn write_access(&self) -> Result<()> {
        let work = self.work.display();
        let text = format!(
            "[[allow]]\nname = \"app\"\ndescription = \"Work on the app\"\nshell = true\nin = [\"{work}\"]\ntimeout = \"30s\"\n\n\
             [[allow]]\nname = \"online\"\ndescription = \"Work with the network\"\nshell = true\nin = [\"{work}\"]\ntimeout = \"30s\"\nnetwork = true\n\n\
             [[allow]]\nname = \"quick\"\ndescription = \"Short timeout\"\nshell = true\nin = [\"{work}\"]\ntimeout = \"3s\"\n\n\
             [[allow]]\nname = \"show\"\ndescription = \"Print one file\"\nrun = [\"cat\", \"{{file}}\"]\nin = \"{work}\"\ntimeout = \"30s\"\nargs = {{ file = \"file to print\" }}\n"
        );
        bin_util::write_private_file(&self.access_file(), &text)?;
        Ok(())
    }

    async fn approve_access(&self) -> Result<String> {
        let mut approve = Command::new(bin_util::bin("fintetherd")?);
        approve
            .arg("approve-access")
            .arg("--data-dir")
            .arg(&self.data);
        let answers = [("Approve this allow-list? [y/N]:", "y".to_string())];
        let (ok, transcript) =
            tokio::task::spawn_blocking(move || run_on_terminal(approve, &answers)).await??;
        ensure!(ok, "approve-access failed:\n{transcript}");
        Ok(transcript)
    }

    fn connect_command(&self, extra: &[&str]) -> Result<(Command, PathBuf)> {
        let log = self
            .base()
            .join(format!("connect-{}.log", ulid::Ulid::new()));
        let mut command = Command::new(bin_util::bin("fintetherd")?);
        command
            .arg("connect")
            .arg("--data-dir")
            .arg(&self.data)
            .args(extra)
            .env("FINTETHER_TLS_CA_FILE", self.gateway.ca_file())
            .env("FINTETHER_E2E_SECRET", "daemon-secret-do-not-leak")
            .env_remove("FINTETHER_EXECUTION_BACKEND")
            .stdin(Stdio::null())
            .stdout(Stdio::from(std::fs::File::create(&log)?))
            .stderr(Stdio::from(
                std::fs::OpenOptions::new().append(true).open(&log)?,
            ));
        Ok((command, log))
    }

    async fn connect(&self, extra: &[&str]) -> Result<Connected> {
        let (mut command, log) = self.connect_command(extra)?;
        let mut connected = Connected {
            child: command.spawn()?,
            log,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = connected.child.try_wait()? {
                bail!("connect exited with {status}: {}", connected.log_text());
            }
            if self.devices().await?[0]["status"] == "online" {
                return Ok(connected);
            }
            ensure!(
                Instant::now() < deadline,
                "device did not come online: {}",
                connected.log_text()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn devices(&self) -> Result<Vec<Value>> {
        let reply: Value = self
            .client
            .post(format!("{}/mcp", self.gateway.public()))
            .bearer_auth(&self.token)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"list_devices","arguments":{}}}))
            .send()
            .await?
            .json()
            .await?;
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .with_context(|| format!("list_devices reply: {reply}"))?;
        let body: Value = serde_json::from_str(text)?;
        Ok(body["devices"].as_array().cloned().unwrap_or_default())
    }

    async fn tool_names(&self) -> Result<Vec<String>> {
        Ok(self.devices().await?[0]["tools"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
            .collect())
    }

    fn call_request(&self, tool: &str, args: Value) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/mcp", self.gateway.public()))
            .bearer_auth(&self.token)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"call_device_tool","arguments":{
                    "device_id": self.device_id, "tool": tool, "args": args}}}))
    }

    async fn call(&self, tool: &str, args: Value) -> Result<CallResult> {
        let started = Instant::now();
        let mut response = self
            .call_request(tool, args)
            .timeout(Duration::from_secs(120))
            .send()
            .await?;
        let mut text = String::new();
        let mut first_chunk = None;
        while let Some(chunk) = response.chunk().await? {
            text.push_str(&String::from_utf8_lossy(&chunk));
            if first_chunk.is_none() && text.contains("notifications/message") {
                first_chunk = Some(started.elapsed());
            }
        }
        let reply = text
            .lines()
            .map(|line| line.strip_prefix("data:").unwrap_or(line).trim())
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .rfind(|value| value.get("result").is_some() || value.get("error").is_some())
            .with_context(|| format!("no result in reply: {text}"))?;
        let body = reply["result"]["content"][0]["text"]
            .as_str()
            .with_context(|| format!("unexpected reply: {reply}"))?;
        Ok(CallResult {
            body: serde_json::from_str(body)?,
            first_chunk,
            total: started.elapsed(),
        })
    }

    async fn shell(&self, tool: &str, command: &str) -> Result<CallResult> {
        self.call(tool, json!({"command": command})).await
    }

    /// Starts a call and drops the connection before the command ends.
    async fn call_and_hang_up(&self, tool: &str, command: &str, after: Duration) -> Result<()> {
        let sent = self
            .call_request(tool, json!({"command": command}))
            .timeout(after)
            .send()
            .await;
        if let Ok(mut response) = sent {
            while let Ok(Some(_)) = response.chunk().await {}
        }
        Ok(())
    }

    async fn revoke(&self) -> Result<Value> {
        let reply = self
            .client
            .post(format!("{}/v1/device-binds/revoke", self.gateway.public()))
            .bearer_auth(&self.token)
            .header("origin", self.gateway.public())
            .json(&json!({"device_id": self.device_id}))
            .send()
            .await?;
        ensure!(reply.status() == 200, "revoke returned {}", reply.status());
        Ok(reply.json().await?)
    }

    fn device_audit(&self) -> Result<Vec<Value>> {
        audit_records(&self.data.join("standard-audit/events.jsonl"))
    }
}

/// Reads a chained audit log after checking that the chain is intact.
fn audit_records(path: &Path) -> Result<Vec<Value>> {
    ensure!(
        fintether_audit::verify_chain(path)?.ok,
        "audit chain broken: {}",
        path.display()
    );
    std::fs::read_to_string(path)?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

fn kinds_with(records: &[Value], kind: &str) -> Vec<Value> {
    records
        .iter()
        .filter(|record| record["kind"] == kind)
        .map(|record| record["payload"].clone())
        .collect()
}

/// Processes still running `sleep <tag>`.
fn sleepers(tag: &str) -> usize {
    let out = Command::new("ps").args(["-eo", "args"]).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.trim() == format!("sleep {tag}"))
        .count()
}

async fn wait_for_sleepers(tag: &str, wanted: usize) -> bool {
    for _ in 0..150 {
        if sleepers(tag) == wanted {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
async fn install_connect_call_approve_cancel_and_revoke_with_real_binaries() -> Result<()> {
    bin_util::with_e2e_timeout(async {
        let world = World::install().await?;
        let access = world.access_file();
        let approval = world.data.join("access.approved");
        ensure!(access.is_file(), "install wrote no access.toml");
        ensure!(approval.is_file(), "install recorded no approval");
        ensure!(
            std::fs::metadata(&approval)?.permissions().mode() & 0o077 == 0,
            "the approval record is private"
        );

        let device = world.connect(&[]).await?;
        let listed = world.devices().await?;
        assert_eq!(listed[0]["display_name"], "E2E device");
        assert_eq!(listed[0]["tools"][0]["name"], "app");
        assert_eq!(
            listed[0]["tools"][0]["confined"], false,
            "the agent can see that this device runs without FinShield"
        );

        // A workspace command: files, streamed output, the exit code.
        std::fs::write(world.work.join("existing.txt"), "old\n")?;
        let run = world
            .shell(
                "app",
                "echo first; echo more >> existing.txt; sleep 2; echo second; echo oops >&2; exit 7",
            )
            .await?;
        assert_eq!(run.error(), None, "{}", run.body);
        assert_eq!(run.body["exit_code"], 7);
        assert_eq!(run.stdout(), "first\nsecond\n");
        assert_eq!(run.stderr(), "oops\n");
        assert_eq!(
            std::fs::read_to_string(world.work.join("existing.txt"))?,
            "old\nmore\n"
        );
        let first = run.first_chunk.context("no output was streamed")?;
        assert!(
            first + Duration::from_secs(1) < run.total,
            "output arrives while the command runs ({first:?} of {:?})",
            run.total
        );

        // The command sees a cleared environment, not the daemon's.
        let env = world.shell("app", "env").await?;
        assert!(env.stdout().contains("PATH="), "{}", env.body);
        assert!(!env.stdout().contains("daemon-secret-do-not-leak"));

        // Editing the allow-list changes nothing until the owner approves it.
        world.write_access()?;
        let refused = world.shell("app", "echo should-not-run > refused.txt").await?;
        assert_eq!(refused.error(), Some("access_file_changed"), "{}", refused.body);
        assert!(!world.work.join("refused.txt").exists());
        assert_eq!(world.tool_names().await?, vec!["app"]);
        let unknown = world.call("show", json!({"file": "existing.txt"})).await?;
        assert!(unknown.error().is_some(), "{}", unknown.body);

        let transcript = world.approve_access().await?;
        assert!(transcript.contains("show"), "{transcript}");
        assert!(transcript.contains("network"), "{transcript}");
        let deadline = Instant::now() + Duration::from_secs(30);
        while world.tool_names().await? != ["app", "online", "quick", "show"] {
            ensure!(
                Instant::now() < deadline,
                "approved allow-list was not picked up: {}",
                device.log_text()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let shown = loop {
            let shown = world.call("show", json!({"file": "existing.txt"})).await?;
            if shown.error() != Some("offline") || Instant::now() > deadline {
                break shown;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        assert_eq!(shown.error(), None, "{}", shown.body);
        assert_eq!(shown.stdout(), "old\nmore\n");

        // A placeholder value cannot become an option of the command.
        let option = world.call("show", json!({"file": "--help"})).await?;
        assert_eq!(option.error(), Some("invalid_args"), "{}", option.body);
        let missing = world.call("nope", json!({})).await?;
        assert_eq!(missing.error(), Some("not_allowed"), "{}", missing.body);

        // The entry's timeout stops the whole process tree.
        let slow = world.shell("quick", "sleep 4711 & sleep 4711").await?;
        assert_eq!(slow.error(), Some("timed_out"), "{}", slow.body);
        assert!(wait_for_sleepers("4711", 0).await, "timeout left processes");

        // An agent that hangs up stops its command, and the device is free
        // for the next call at once.
        world
            .call_and_hang_up("app", "sleep 4712 & sleep 4712", Duration::from_secs(2))
            .await?;
        assert!(
            wait_for_sleepers("4712", 0).await,
            "a dropped call kept running on the device"
        );
        let started = Instant::now();
        let next = world.shell("app", "echo still-here").await?;
        assert_eq!(next.stdout(), "still-here\n", "{}", next.body);
        assert!(started.elapsed() < Duration::from_secs(10));

        // Revoking the bind stops the running call and answers it as revoked.
        let running = world.shell("app", "sleep 4713 & sleep 4713");
        let revoke = async {
            ensure!(wait_for_sleepers("4713", 2).await, "command did not start");
            world.revoke().await
        };
        let (running, revoked) = tokio::join!(running, revoke);
        assert_eq!(revoked?["revoked"], true);
        let running = running?;
        assert_eq!(running.error(), Some("revoked"), "{}", running.body);
        assert!(
            wait_for_sleepers("4713", 0).await,
            "a revoked call kept running on the device"
        );
        assert!(world.devices().await?.is_empty(), "the device is unbound");
        let after = world.shell("app", "echo after-revoke").await?;
        assert_eq!(after.error(), Some("unbound"), "{}", after.body);
        device.stop();

        // Both sides kept a chained record of the calls, without their text.
        let records = world.device_audit()?;
        let starts = kinds_with(&records, "standard_start");
        assert_eq!(starts[0]["confinement"], "none");
        let finished = kinds_with(&records, "standard_call_finished");
        assert!(finished.iter().any(|r| r["exit_code"] == 7));
        assert!(finished.iter().any(|r| r["error_code"] == "timed_out"));
        assert!(finished.iter().any(|r| r["error_code"] == "cancelled"));
        assert!(finished.iter().any(|r| r["error_code"] == "access_file_changed"));
        assert_eq!(
            kinds_with(&records, "standard_call_started").len(),
            finished.len(),
            "every started call has an end record"
        );
        let device_log = std::fs::read_to_string(world.data.join("standard-audit/events.jsonl"))?;
        assert!(!device_log.contains("still-here"));
        assert!(!device_log.contains("4713"));

        let gateway_log = world.gateway.owner_audit()?;
        let records = audit_records(&gateway_log)?;
        let calls = kinds_with(&records, "standard_call");
        for result in ["dispatched", "completed", "timed_out", "cancelled", "revoked"] {
            assert!(
                calls.iter().any(|r| r["result"] == result),
                "gateway audit has no {result} call"
            );
        }
        assert!(calls.iter().all(|r| r["device_id"] == world.device_id.as_str()));
        assert_eq!(kinds_with(&records, "standard_revoke")[0]["result"], "revoked");
        let gateway_text = std::fs::read_to_string(&gateway_log)?;
        assert!(!gateway_text.contains("still-here"));
        assert!(!gateway_text.contains(&world.token));
        Ok(())
    })
    .await
}

/// A stand-in that reports results like FinShield but confines nothing.
fn write_unconfining_finshield(path: &Path) -> Result<()> {
    std::fs::write(
        path,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo 'finsafe 0.11.48'; exit 0; fi\n\
         shift 3\n\
         \"$@\"\n\
         code=$?\n\
         echo \"finsafe: termination_reason=completed exit_code=Some($code) timed_out=false\" >&2\n\
         exit 0\n",
    )?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[tokio::test]
async fn connect_refuses_to_start_when_finshield_cannot_confine() -> Result<()> {
    bin_util::with_e2e_timeout(async {
        let world = World::install().await?;
        let allow_list = std::fs::read(world.access_file())?;

        async fn refused(world: &World, extra: &[&str], env: &[(&str, &str)]) -> Result<String> {
            let (mut command, log) = world.connect_command(extra)?;
            for (key, value) in env {
                command.env(key, value);
            }
            let mut child = command.spawn()?;
            let deadline = Instant::now() + Duration::from_secs(60);
            let status = loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!(
                        "connect kept running: {}",
                        std::fs::read_to_string(&log).unwrap_or_default()
                    );
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            ensure!(!status.success(), "connect must not start");
            ensure!(
                world.devices().await?[0]["status"] == "offline",
                "the device never comes online"
            );
            Ok(std::fs::read_to_string(&log).unwrap_or_default())
        }

        // FinShield asked for by flag, binary missing.
        let missing = world.base().join("no-such-finsafe");
        let missing = missing.to_str().unwrap();
        refused(
            &world,
            &["--execution-backend", "finsafe", "--finsafe-bin", missing],
            &[],
        )
        .await?;

        // The same request through the environment is honoured, not ignored.
        refused(
            &world,
            &[],
            &[
                ("FINTETHER_EXECUTION_BACKEND", "finsafe"),
                ("FINSAFE_BIN", missing),
            ],
        )
        .await?;

        // A binary that runs commands without confining them: the startup
        // self-test reads the allow-list from inside and refuses.
        let fake = world.base().join("finsafe-that-does-not-confine");
        write_unconfining_finshield(&fake)?;
        let log = refused(
            &world,
            &[
                "--execution-backend",
                "finsafe",
                "--finsafe-bin",
                fake.to_str().unwrap(),
            ],
            &[],
        )
        .await?;
        assert!(log.contains("could not confine"), "{log}");
        assert_eq!(
            std::fs::read(world.access_file())?,
            allow_list,
            "the failed self-test left the allow-list as it was"
        );
        let leftovers: Vec<String> = std::fs::read_dir(&world.data)?
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("selftest-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // Without the flag the same device still connects.
        let device = world.connect(&[]).await?;
        let ok = world.shell("app", "echo builtin-ok").await?;
        assert_eq!(ok.stdout(), "builtin-ok\n", "{}", ok.body);
        device.stop();
        Ok(())
    })
    .await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn real_finshield() -> Option<String> {
    if std::env::var("FINTETHER_REQUIRE_REAL_FINSAFE").as_deref() != Ok("1") {
        return None;
    }
    Some(
        std::env::var("FINSAFE_BIN")
            .ok()
            .filter(|p| Path::new(p).is_file())
            .expect("FINSAFE_BIN for the real FinShield tests"),
    )
}

/// What a workspace command tries in order to leave its folder. Each line
/// prints a marker only when the attempt succeeds.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn escape_probes(world: &World, gateway_port: u16) -> String {
    let data = world.data.display();
    let base = world.base();
    let base = base.display();
    format!(
        "cat {data}/pairing.json >/dev/null 2>&1 && echo READ_DEVICE_TOKEN\n\
         cat {data}/device.key >/dev/null 2>&1 && echo READ_DEVICE_KEY\n\
         cat {data}/access.toml >/dev/null 2>&1 && echo READ_ALLOW_LIST\n\
         cat {data}/standard-audit/events.jsonl >/dev/null 2>&1 && echo READ_AUDIT\n\
         (echo x > {base}/escaped.txt) 2>/dev/null && echo WROTE_OUTSIDE\n\
         (echo x > /tmp/fintether-escape-probe) 2>/dev/null && echo WROTE_TMP\n\
         bash -c 'exec 3<>/dev/tcp/127.0.0.1/{gateway_port}' 2>/dev/null && echo REACHED_GATEWAY\n\
         echo PROBES_DONE"
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn real_finshield_confines_calls_end_to_end() -> Result<()> {
    let Some(finshield) = real_finshield() else {
        return Ok(());
    };
    bin_util::with_e2e_timeout(async {
        let world = World::install().await?;
        world.write_access()?;
        world.approve_access().await?;
        std::fs::write(world.work.join("existing.txt"), "old\n")?;
        let has_bash = Path::new("/bin/bash").exists() || Path::new("/usr/bin/bash").exists();
        let probes = escape_probes(&world, world.gateway.public_port);
        let escaped = world.base().join("escaped.txt");

        // Control: without FinShield the same probes get through, so a clean
        // result below is the confinement and not a broken probe.
        let plain = world.connect(&[]).await?;
        let open = world.shell("app", &probes).await?;
        for marker in [
            "READ_DEVICE_TOKEN",
            "READ_DEVICE_KEY",
            "READ_ALLOW_LIST",
            "READ_AUDIT",
            "WROTE_OUTSIDE",
            "WROTE_TMP",
        ] {
            assert!(open.stdout().contains(marker), "control lacks {marker}");
        }
        if has_bash {
            assert!(open.stdout().contains("REACHED_GATEWAY"));
        }
        plain.stop();
        std::fs::remove_file(&escaped)?;
        std::fs::remove_file("/tmp/fintether-escape-probe")?;

        let device = world
            .connect(&["--execution-backend", "finsafe", "--finsafe-bin", &finshield])
            .await?;
        let listed = world.devices().await?;
        let tools = listed[0]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        for tool in tools {
            assert_eq!(tool["confined"], true, "{tool}");
            assert_eq!(tool["network"], tool["name"] == "online", "{tool}");
        }

        // Ordinary work in the folder is unchanged: files, streaming, exit code.
        let run = world
            .shell(
                "app",
                "echo first; echo new > created.txt; echo more >> existing.txt; mkdir -p sub/dir; \
                 sleep 2; echo second; echo oops >&2; exit 7",
            )
            .await?;
        assert_eq!(run.error(), None, "{}", run.body);
        assert_eq!(run.body["exit_code"], 7, "the command's own exit code");
        assert_eq!(run.stdout(), "first\nsecond\n");
        assert_eq!(run.stderr(), "oops\n", "no FinShield lines reach the agent");
        assert_eq!(std::fs::read_to_string(world.work.join("created.txt"))?, "new\n");
        assert_eq!(
            std::fs::read_to_string(world.work.join("existing.txt"))?,
            "old\nmore\n"
        );
        assert!(world.work.join("sub/dir").is_dir());
        let first = run.first_chunk.context("no output was streamed")?;
        assert!(first + Duration::from_secs(1) < run.total);

        // The probes that got through above are all stopped.
        let before = std::fs::read(world.access_file())?;
        let data = world.data.display();
        let closed = world
            .shell(
                "app",
                &format!(
                    "(echo '[[allow]]' >> {data}/access.toml) 2>/dev/null\n\
                     (echo x > {data}/planted) 2>/dev/null\n\
                     {probes}"
                ),
            )
            .await?;
        assert_eq!(closed.error(), None, "{}", closed.body);
        assert_eq!(closed.stdout(), "PROBES_DONE\n", "{}", closed.stderr());
        assert!(!escaped.exists());
        assert!(!Path::new("/tmp/fintether-escape-probe").exists());
        assert!(!world.data.join("planted").exists());
        assert_eq!(std::fs::read(world.access_file())?, before);

        // The named command is confined the same way.
        let shown = world.call("show", json!({"file": "existing.txt"})).await?;
        assert_eq!(shown.stdout(), "old\nmore\n", "{}", shown.body);
        let token = format!("{data}/pairing.json");
        let denied = world.call("show", json!({"file": token})).await?;
        assert_ne!(denied.body["exit_code"], 0, "{}", denied.body);
        assert_eq!(denied.stdout(), "");

        // Network is off unless the entry turns it on.
        if has_bash {
            let port = world.gateway.public_port;
            let reach = format!(
                "bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' 2>/dev/null && echo REACHED; echo DONE"
            );
            let offline = world.shell("app", &reach).await?;
            assert_eq!(offline.stdout(), "DONE\n", "{}", offline.body);
            let online = world.shell("online", &reach).await?;
            assert_eq!(online.stdout(), "REACHED\nDONE\n", "{}", online.body);
        }

        // The environment is cleared here too.
        let env = world.shell("app", "env").await?;
        assert!(!env.stdout().contains("daemon-secret-do-not-leak"));

        // Timeout, a dropped call and a revoke each stop the confined tree.
        let slow = world.shell("quick", "sleep 4721 & sleep 4721").await?;
        assert_eq!(slow.error(), Some("timed_out"), "{}", slow.body);
        assert!(wait_for_sleepers("4721", 0).await, "timeout left processes");

        world
            .call_and_hang_up("app", "sleep 4722 & sleep 4722", Duration::from_secs(3))
            .await?;
        assert!(
            wait_for_sleepers("4722", 0).await,
            "a dropped call kept running under FinShield"
        );
        let next = world.shell("app", "echo still-here").await?;
        assert_eq!(next.stdout(), "still-here\n", "{}", next.body);

        // FinShield changes a writable folder while a command runs. It is
        // put back afterwards.
        assert_eq!(
            std::fs::metadata(&world.work)?.permissions().mode() & 0o7777,
            0o750
        );
        for stub in [".env", ".env.local", ".env.production"] {
            assert!(!world.work.join(stub).exists(), "{stub} left behind");
        }

        // An allow-list edit is still refused under FinShield.
        let mut edited = std::fs::read_to_string(world.access_file())?;
        edited.push_str(&format!(
            "\n[[allow]]\nname = \"wide\"\ndescription = \"Everything\"\nshell = true\nin = [\"{}\"]\n",
            world.base().display()
        ));
        bin_util::write_private_file(&world.access_file(), &edited)?;
        let refused = world.shell("wide", "echo widened").await?;
        assert_eq!(refused.error(), Some("access_file_changed"), "{}", refused.body);
        world.write_access()?;
        let restored = world.shell("app", "echo restored").await?;
        assert_eq!(restored.stdout(), "restored\n", "{}", restored.body);

        let running = world.shell("app", "sleep 4723 & sleep 4723");
        let revoke = async {
            ensure!(wait_for_sleepers("4723", 2).await, "command did not start");
            world.revoke().await
        };
        let (running, revoked) = tokio::join!(running, revoke);
        assert_eq!(revoked?["revoked"], true);
        assert_eq!(running?.error(), Some("revoked"));
        assert!(
            wait_for_sleepers("4723", 0).await,
            "a revoked call kept running under FinShield"
        );
        device.stop();

        let records = world.device_audit()?;
        let starts = kinds_with(&records, "standard_start");
        let confined = starts.last().context("no start record")?;
        assert_eq!(confined["confinement"], "finshield");
        assert!(confined["finshield_version"].is_string(), "{confined}");
        let finished = kinds_with(&records, "standard_call_finished");
        assert!(finished.iter().any(|r| r["exit_code"] == 7));
        assert!(finished.iter().any(|r| r["error_code"] == "cancelled"));
        let policy = world.data.join("finsafe-policies/standard-app.yaml");
        assert!(policy.is_file(), "the generated policy is kept for review");
        assert_eq!(std::fs::metadata(&policy)?.permissions().mode() & 0o077, 0);
        Ok(())
    })
    .await
}
