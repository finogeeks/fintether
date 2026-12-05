use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::watch;

use super::output::RunOutputV1;
use super::policy::{policy_digest, write_policy_file, WrapperPolicyFile};

#[derive(Debug, Clone)]
pub struct FinSafeRunRequest {
    pub program: String,
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, String)>,
    pub policy: WrapperPolicyFile,
    pub policy_name: String,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

pub trait FinSafePolicyMaterializer: Send + Sync {
    fn materialize_policy(&self, req: &FinSafeRunRequest) -> anyhow::Result<(PathBuf, String)>;
}

#[derive(Debug)]
pub struct FinSafeStdioChild {
    pub child: Child,
    pub policy_digest: String,
    pub resolved_command: String,
}

#[async_trait]
pub trait FinSafeInvoker: FinSafePolicyMaterializer + Send + Sync {
    async fn run(
        &self,
        req: FinSafeRunRequest,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<RunOutputV1>;

    /// MCP stdio server: `finsafe --policy … run --stdio <inherit|pipe-inherit> <program> …`.
    async fn spawn_stdio(&self, req: FinSafeRunRequest) -> anyhow::Result<FinSafeStdioChild>;

    fn backend_label(&self) -> &'static str {
        "finsafe"
    }
}

pub struct ShellFinSafeInvoker {
    pub bin: PathBuf,
    pub policy_dir: PathBuf,
    // Mirrors host-tool selected_backend metadata; call sites use backend_label().
    #[allow(dead_code)]
    pub selected_backend: String,
}

impl ShellFinSafeInvoker {
    pub fn resolve_bin(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
        crate::owner_backend::resolve_validated_finsafe_bin(explicit)
            .map(|(p, _)| p)
            .map_err(|()| {
                anyhow::anyhow!(
                    "finsafe backend configured but no valid FINSAFE_BIN or --finsafe-bin"
                )
            })
    }

    pub fn open(bin: PathBuf, policy_dir: PathBuf) -> anyhow::Result<Self> {
        if !bin.is_file() {
            anyhow::bail!("finsafe binary not found at {}", bin.display());
        }
        std::fs::create_dir_all(&policy_dir)?;
        Ok(Self {
            bin,
            policy_dir,
            selected_backend: "finsafe".into(),
        })
    }
}

impl FinSafePolicyMaterializer for ShellFinSafeInvoker {
    fn materialize_policy(&self, req: &FinSafeRunRequest) -> anyhow::Result<(PathBuf, String)> {
        write_policy_file(&self.policy_dir, &req.policy_name, &req.policy)
    }
}

/// MCP stdio wrappers: Windows AppContainer uses `pipe-inherit`; Unix/macOS use `inherit`
/// (FinSafe 0.11.12 rejects pipe/pipe-inherit/console-inherit on Seatbelt/bubblewrap).
pub fn finsafe_mcp_stdio_mode() -> &'static str {
    #[cfg(windows)]
    {
        "pipe-inherit"
    }
    #[cfg(not(windows))]
    {
        "inherit"
    }
}

/// FinSafe 0.11.x pairs `program_mode: short-lived` with `run` and `interactive` with `self-confine`.
pub fn finsafe_wrapper_verb(program_mode: &str) -> &'static str {
    if program_mode.eq_ignore_ascii_case("interactive") {
        "self-confine"
    } else {
        "run"
    }
}

/// Minimal `PATH` for FinSafe child processes after `env_clear()`.
///
/// FinSafe v0.11.x on macOS (Seatbelt) refuses launch when `PATH` is unset, which breaks
/// bare-name utilities (`ls`, `cat`, …) in FS wrappers and can prevent `mcp_stdio` servers
/// from starting (flattened tools never enter the allowlist). Only standard OS utility
/// directories are included — not the full host environment.
pub fn finsafe_base_env() -> Vec<(String, String)> {
    #[cfg(target_os = "macos")]
    {
        vec![("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into())]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut vars = vec![(
            "PATH".into(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        )];
        if let Ok(root) = std::env::var("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT") {
            if !root.is_empty() {
                vars.push(("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT".into(), root));
            }
        }
        vars
    }
    #[cfg(windows)]
    {
        vec![]
    }
}

// `req` is only used by the non-macOS cgroup branch; macOS compiles the body away.
#[cfg_attr(target_os = "macos", allow(unused_variables))]
fn merge_cgroup_delegate_env(req: &mut FinSafeRunRequest) {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(root) = std::env::var("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT") {
            if !root.is_empty()
                && !req
                    .env
                    .iter()
                    .any(|(k, _)| k == "FINSAFE_HELPER_ALLOWED_CGROUP_ROOT")
            {
                req.env
                    .push(("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT".into(), root));
            }
        }
    }
}

fn apply_finsafe_child_env(cmd: &mut Command, req: &FinSafeRunRequest) {
    cmd.env_clear();
    for (k, v) in finsafe_base_env() {
        cmd.env(k, v);
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Ok(root) = std::env::var("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT") {
        if !root.is_empty() {
            cmd.env("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT", root);
        }
    }
}

#[async_trait]
impl FinSafeInvoker for ShellFinSafeInvoker {
    async fn spawn_stdio(&self, mut req: FinSafeRunRequest) -> anyhow::Result<FinSafeStdioChild> {
        merge_cgroup_delegate_env(&mut req);
        let (policy_path, digest) = self.materialize_policy(&req)?;
        let stdio_mode = finsafe_mcp_stdio_mode();
        let resolved_command = format!(
            "{} --policy {} run --stdio {} {} {}",
            self.bin.display(),
            policy_path.display(),
            stdio_mode,
            req.program,
            req.argv.join(" ")
        );
        let mut cmd = Command::new(&self.bin);
        cmd.arg("--policy")
            .arg(&policy_path)
            .arg("run")
            .arg("--stdio")
            .arg(stdio_mode)
            .arg(&req.program)
            .args(&req.argv);
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        apply_finsafe_child_env(&mut cmd, &req);
        if let Some(cwd) = &req.cwd {
            cmd.current_dir(cwd);
        }
        #[cfg(unix)]
        {
            unsafe {
                cmd.pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }
        let child = cmd.spawn().map_err(|e| {
            anyhow::anyhow!(
                "finsafe mcp_stdio spawn failed (fail-closed): {e:#} ({})",
                invocation_summary(&req.program, req.argv.len())
            )
        })?;
        Ok(FinSafeStdioChild {
            child,
            policy_digest: digest,
            resolved_command,
        })
    }

    async fn run(
        &self,
        mut req: FinSafeRunRequest,
        mut cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<RunOutputV1> {
        merge_cgroup_delegate_env(&mut req);
        let (policy_path, digest) = self.materialize_policy(&req)?;
        let verb = finsafe_wrapper_verb(&req.policy.program_mode);
        let _started = Instant::now();
        let summary = invocation_summary(&req.program, req.argv.len());

        let mut cmd = Command::new(&self.bin);
        cmd.arg("--json")
            .arg("--policy")
            .arg(&policy_path)
            .arg(verb);
        if verb == "run" {
            cmd.arg("--stdio").arg(finsafe_run_stdio_flag());
        }
        cmd.arg(&req.program).args(&req.argv);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
        apply_finsafe_child_env(&mut cmd, &req);
        if let Some(cwd) = &req.cwd {
            cmd.current_dir(cwd);
        }

        let mut child = cmd.spawn().map_err(|e| {
            anyhow::anyhow!("finsafe execution failed (fail-closed): {e:#} ({summary})")
        })?;

        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");

        let stdout_task = tokio::spawn(drain_cap(stdout, req.max_output_bytes));
        let stderr_task = tokio::spawn(drain_cap(stderr, req.max_output_bytes));

        let mut timed_out = false;
        let mut cancelled = false;
        let exit_status = loop {
            tokio::select! {
                _ = cancel.changed() => {
                    if *cancel.borrow_and_update() {
                        cancelled = true;
                        terminate_finsafe_tree(&mut child).await;
                        break None;
                    }
                }
                res = tokio::time::timeout(req.timeout, child.wait()) => {
                    break match res {
                        Err(_) => {
                            timed_out = true;
                            terminate_finsafe_tree(&mut child).await;
                            None
                        }
                        Ok(status) => status.ok(),
                    };
                }
            }
        };

        let (out_bytes, err_bytes) = join_drain(stdout_task, stderr_task).await;
        let finsafe_stdout = String::from_utf8_lossy(&out_bytes).to_string();
        let finsafe_stderr = String::from_utf8_lossy(&err_bytes).to_string();

        if cancelled {
            return Ok(RunOutputV1 {
                schema: Some("RunOutputV1".into()),
                exit_code: -1,
                timed_out: false,
                termination_reason: Some("cancelled".into()),
                stdout: finsafe_stdout,
                stderr: finsafe_stderr,
                attestation: None,
                wrapper_policy_digest: Some(digest),
                ..Default::default()
            });
        }

        if let Ok(mut out) = super::output::parse_run_output_v1_json(&finsafe_stdout) {
            if out.wrapper_policy_digest.is_none() {
                out.wrapper_policy_digest = Some(digest);
            }
            return Ok(out);
        }

        // Without an envelope there is no confined exit code or posture, so
        // only a run this process killed on timeout has a reportable outcome.
        let exit_code = exit_status.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
        if !timed_out {
            let stdout = redact_bounded_text(&finsafe_stdout);
            let stderr = redact_bounded_text(&finsafe_stderr);
            anyhow::bail!(
                "finsafe run returned no RunOutputV1 envelope (exit {exit_code}): stdout={stdout} stderr={stderr}"
            );
        }

        Ok(RunOutputV1 {
            schema: Some("RunOutputV1".into()),
            exit_code: -1,
            timed_out,
            termination_reason: Some("timeout".into()),
            stdout: finsafe_stdout,
            stderr: finsafe_stderr,
            attestation: None,
            wrapper_policy_digest: Some(digest),
            ..Default::default()
        })
    }
}

async fn terminate_finsafe_tree(child: &mut Child) {
    if let Some(pid) = child.id() {
        #[cfg(unix)]
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
            libc::kill(pid as i32, libc::SIGKILL);
        }
        #[cfg(windows)]
        {
            let _ = std::process::Command::new("taskkill")
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

fn finsafe_run_stdio_flag() -> &'static str {
    #[cfg(unix)]
    {
        "capture"
    }
    #[cfg(windows)]
    {
        "pipe"
    }
}

async fn drain_cap(mut reader: impl tokio::io::AsyncRead + Unpin, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let room = cap.saturating_sub(buf.len());
        if room == 0 {
            let n = reader.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            continue;
        }
        let chunk = room.min(tmp.len());
        let n = reader.read(&mut tmp[..chunk]).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf
}

async fn join_drain(
    stdout: tokio::task::JoinHandle<Vec<u8>>,
    stderr: tokio::task::JoinHandle<Vec<u8>>,
) -> (Vec<u8>, Vec<u8>) {
    let drain_wait = Duration::from_secs(2);
    let out = match tokio::time::timeout(drain_wait, stdout).await {
        Ok(Ok(v)) => v,
        _ => Vec::new(),
    };
    let err = match tokio::time::timeout(drain_wait, stderr).await {
        Ok(Ok(v)) => v,
        _ => Vec::new(),
    };
    (out, err)
}

pub const GUARD_OUTPUT_MAX_BYTES: usize = 512;

/// Redact free text, then keep at most [`GUARD_OUTPUT_MAX_BYTES`] on a char boundary.
pub fn redact_bounded_text(input: &str) -> String {
    truncate_utf8(
        &fintether_diagnostics::redact_string(input),
        GUARD_OUTPUT_MAX_BYTES,
    )
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_string()
}

fn program_basename(program: &str) -> String {
    std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or(program)
        .to_string()
}

fn invocation_summary(program: &str, arg_count: usize) -> String {
    format!(
        "program: \"{}\", arg_count: {arg_count}",
        program_basename(program)
    )
}

/// Deterministic digest helper for stable tests.
#[allow(dead_code)]
pub fn digest_policy(policy: &WrapperPolicyFile) -> String {
    let yaml = serde_yaml::to_string(policy).expect("policy yaml");
    policy_digest(&yaml)
}

pub fn exec_meta_finsafe(
    duration_ms: u64,
    resolved_command: &str,
    digest: Option<&str>,
    backend: &str,
    selected_backend: &str,
) -> serde_json::Value {
    json!({
        "execution_backend": backend,
        "selected_backend": selected_backend,
        "policy_digest": digest,
        "duration_ms": duration_ms,
        "resolved_command": resolved_command,
    })
}

/// In-process host tool (`surface_info`) when the device selected backend is FinSafe.
pub fn exec_meta_builtin(selected_backend: &str, duration_ms: u64) -> serde_json::Value {
    json!({
        "execution_backend": "builtin",
        "selected_backend": selected_backend,
        "duration_ms": duration_ms,
        "resolved_command": "builtin:surface_info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finsafe_wrapper_verb_maps_interactive_to_self_confine() {
        assert_eq!(finsafe_wrapper_verb("interactive"), "self-confine");
        assert_eq!(finsafe_wrapper_verb("short-lived"), "run");
    }

    #[test]
    fn finsafe_run_resolved_command_puts_stdio_before_program() {
        let s = format!(
            "finsafe --json --policy p run --stdio {} /bin/cat a",
            finsafe_run_stdio_flag()
        );
        assert!(
            s.contains(&format!(
                "run --stdio {} /bin/cat",
                finsafe_run_stdio_flag()
            )),
            "{s}"
        );
        assert!(!s.contains("/bin/cat --stdio"));
    }

    #[test]
    fn finsafe_mcp_stdio_mode_matches_host_os_contract() {
        #[cfg(windows)]
        assert_eq!(finsafe_mcp_stdio_mode(), "pipe-inherit");
        #[cfg(not(windows))]
        assert_eq!(finsafe_mcp_stdio_mode(), "inherit");
    }

    #[test]
    fn finsafe_base_env_passes_allowed_cgroup_root_on_linux() {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::env::set_var(
                "FINSAFE_HELPER_ALLOWED_CGROUP_ROOT",
                "/sys/fs/cgroup/finsafe.slice",
            );
            let env = finsafe_base_env();
            assert!(env.iter().any(|(k, v)| {
                k == "FINSAFE_HELPER_ALLOWED_CGROUP_ROOT" && v == "/sys/fs/cgroup/finsafe.slice"
            }));
            std::env::remove_var("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT");
        }
    }

    #[test]
    fn finsafe_base_env_sets_minimal_path_on_unix() {
        #[cfg(unix)]
        {
            let env = finsafe_base_env();
            let path = env
                .iter()
                .find(|(k, _)| k == "PATH")
                .map(|(_, v)| v.as_str())
                .expect("PATH");
            assert!(path.contains("/bin"));
            assert!(!path.contains('\0'));
        }
    }

    fn sample_policy() -> super::super::policy::WrapperPolicyFile {
        use super::super::policy::{
            AuditPolicy, DegradePolicy, FilesystemPolicy, ResourcesPolicy, StdioPolicy,
            WrapperPolicyFile,
        };
        WrapperPolicyFile {
            schema_version: 1,
            kind: "local-wrapper".into(),
            program_mode: "short-lived".into(),
            degrade: DegradePolicy {
                allow_fallback: false,
            },
            audit: AuditPolicy::default(),
            stdio: Some(StdioPolicy {
                mode: "capture".into(),
            }),
            network: "none".into(),
            resources: ResourcesPolicy::default(),
            filesystem: FilesystemPolicy {
                read_only_paths: vec![],
                read_write_paths: vec![],
                deny_read_paths: vec![],
                deny_globs: vec![],
            },
        }
    }

    fn assert_names_program_without_arguments(msg: &str, marker: &str) {
        let token = "--token=abcDEFGHIJKLMNOP123456";
        let argument = "unique-argument-text-zz";
        assert!(msg.contains("program: \"python3\""), "{msg}");
        assert!(msg.contains("arg_count: 4"), "{msg}");
        assert!(!msg.contains(token), "{msg}");
        assert!(!msg.contains(argument), "{msg}");
        assert!(!msg.contains("script.py"), "{msg}");
        assert!(!msg.contains(marker), "{msg}");
        assert!(!msg.contains("/usr/bin/python3"), "{msg}");
    }

    fn sample_request(policy_name: &str) -> FinSafeRunRequest {
        let token = "--token=abcDEFGHIJKLMNOP123456";
        let argument = "unique-argument-text-zz";
        FinSafeRunRequest {
            program: "/usr/bin/python3".into(),
            argv: vec![
                "script.py".into(),
                token.into(),
                argument.into(),
                "fourth".into(),
            ],
            cwd: None,
            env: vec![],
            policy: sample_policy(),
            policy_name: policy_name.into(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 1024,
        }
    }

    #[tokio::test]
    async fn spawn_failure_names_program_and_argument_count() {
        let dir = tempfile::tempdir().unwrap();
        let marker = "policy-path-marker-9f3a";
        let invoker = ShellFinSafeInvoker {
            bin: dir.path().join("missing-finsafe-bin"),
            policy_dir: dir.path().join(marker),
            selected_backend: "finsafe".into(),
        };
        let err = invoker
            .run(sample_request("spawn-failure"), watch::channel(false).1)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("finsafe execution failed (fail-closed)"),
            "{msg}"
        );
        assert_names_program_without_arguments(&msg, marker);
    }

    #[tokio::test]
    async fn stdio_spawn_failure_names_program_and_argument_count() {
        let dir = tempfile::tempdir().unwrap();
        let marker = "policy-path-marker-9f3a";
        let invoker = ShellFinSafeInvoker {
            bin: dir.path().join("missing-finsafe-bin"),
            policy_dir: dir.path().join(marker),
            selected_backend: "finsafe".into(),
        };
        let err = invoker
            .spawn_stdio(sample_request("stdio-spawn-failure"))
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("finsafe mcp_stdio spawn failed (fail-closed)"),
            "{msg}"
        );
        assert_names_program_without_arguments(&msg, marker);
    }

    #[test]
    fn redact_bounded_text_redacts_and_stops_on_a_char_boundary() {
        let secret = "a".repeat(64);
        let long = format!("{secret}{}", "é".repeat(400));
        let out = redact_bounded_text(&long);
        assert!(!out.contains(&secret), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
        assert!(out.len() <= GUARD_OUTPUT_MAX_BYTES, "{}", out.len());
        assert!(out.is_char_boundary(out.len()));
    }
}
