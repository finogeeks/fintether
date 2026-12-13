use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

use super::config::ToolDecl;
#[cfg(windows)]
use super::windows_job::ProcessJob;
use crate::finsafe::{
    exec_meta_finsafe, policy_for_declared_tool, policy_for_environment_https_fetch,
    policy_for_environment_prep, policy_for_workspace_task, FinSafeInvoker, FinSafeRunRequest,
    PolicyRoots,
};

#[derive(Clone)]
pub struct RunCommandContext {
    pub finsafe: Option<std::sync::Arc<dyn FinSafeInvoker>>,
    pub policy_roots: PolicyRoots,
    /// Use [`policy_for_workspace_task`] instead of declared-tool policy when wrapping via FinSafe.
    pub finsafe_workspace_task: bool,
    /// Use [`policy_for_environment_prep`] for frozen recipe install/probe commands.
    pub finsafe_environment_prep: bool,
    /// Use [`policy_for_environment_https_fetch`] for pinned HTTPS package fetches.
    pub finsafe_environment_https_fetch: bool,
    /// Owner choice for workspace-task network: `none` or `host`.
    pub finsafe_task_network: String,
}

impl RunCommandContext {
    pub fn builtin(roots: PolicyRoots) -> Self {
        Self {
            finsafe: None,
            policy_roots: roots,
            finsafe_workspace_task: false,
            finsafe_environment_prep: false,
            finsafe_environment_https_fetch: false,
            finsafe_task_network: "none".into(),
        }
    }
}

pub struct ExecResult {
    pub value: Value,
    pub exit_code: i32,
    #[allow(dead_code)]
    pub output_bytes: u64,
    #[allow(dead_code)]
    pub duration_ms: u64,
    pub timed_out: bool,
    #[allow(dead_code)]
    pub resolved_command: String,
    /// Executable path as launched. Traces record only its basename.
    pub program: String,
    /// Number of arguments passed to `program`, not including the program itself.
    pub arg_count: usize,
}

/// Drop execution metadata before a tool value is returned to the caller.
pub fn without_exec_meta(mut value: Value) -> Value {
    if let Some(obj) = value.as_object_mut() {
        obj.remove("__fintether_exec");
    }
    value
}

/// Caller-visible execution summary: executable basename and argument count.
pub fn execution_summary(program: &str, arg_count: usize) -> String {
    let base = std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or(program);
    format!("{base} arg_count={arg_count}")
}

fn is_whole_placeholder(part: &str) -> bool {
    let t = part.trim();
    t.starts_with("{{") && t.ends_with("}}")
}

fn value_to_string(v: &Value) -> anyhow::Result<String> {
    Ok(match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => serde_json::to_string(v)?,
    })
}

fn substitute_embedded(part: &str, arguments: &Value) -> anyhow::Result<String> {
    let mut out = String::new();
    let mut rest = part;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end_rel) = after.find("}}") else {
            anyhow::bail!("unclosed {{ placeholder in arg");
        };
        let key = after[..end_rel].trim();
        let v = arguments
            .get(key)
            .ok_or_else(|| anyhow::anyhow!("missing argument {key}"))?;
        out.push_str(&value_to_string(v)?);
        rest = &after[end_rel + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn resolve_argv(template: &[String], arguments: &Value) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::with_capacity(template.len());
    for part in template {
        if is_whole_placeholder(part) {
            let inner = part
                .trim()
                .strip_prefix("{{")
                .and_then(|s| s.strip_suffix("}}"));
            let key = inner.map(str::trim).unwrap_or("");
            let v = arguments
                .get(key)
                .ok_or_else(|| anyhow::anyhow!("missing argument {key}"))?;
            out.push(value_to_string(v)?);
        } else if part.contains("{{") {
            out.push(substitute_embedded(part, arguments)?);
        } else {
            out.push(part.clone());
        }
    }
    Ok(out)
}

async fn drain_pipe(mut reader: impl tokio::io::AsyncRead + Unpin, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut truncated = false;
    loop {
        let room = cap.saturating_sub(buf.len());
        if room == 0 {
            let n = reader.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            truncated = true;
            continue;
        }
        let chunk = room.min(tmp.len());
        let n = reader.read(&mut tmp[..chunk]).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    (buf, truncated)
}

async fn join_drain(
    stdout: tokio::task::JoinHandle<(Vec<u8>, bool)>,
    stderr: tokio::task::JoinHandle<(Vec<u8>, bool)>,
) -> ((Vec<u8>, bool), (Vec<u8>, bool)) {
    let drain_wait = Duration::from_secs(2);
    let out = match tokio::time::timeout(drain_wait, stdout).await {
        Ok(Ok(v)) => v,
        _ => (Vec::new(), false),
    };
    let err = match tokio::time::timeout(drain_wait, stderr).await {
        Ok(Ok(v)) => v,
        _ => (Vec::new(), false),
    };
    (out, err)
}

pub async fn run_command_tool(
    decl: &ToolDecl,
    argv: Vec<String>,
    mut cancel: watch::Receiver<bool>,
    ctx: &RunCommandContext,
) -> anyhow::Result<ExecResult> {
    anyhow::ensure!(!*cancel.borrow(), "cancelled before process launch");
    let started = Instant::now();
    let program = decl.command.clone();
    let arg_count = argv.len();
    let resolved_command = format!("{} {}", decl.command, argv.join(" "));
    if let Some(invoker) = &ctx.finsafe {
        return run_via_finsafe(
            decl,
            argv,
            cancel,
            invoker,
            &ctx.policy_roots,
            started,
            resolved_command,
            ctx.finsafe_workspace_task,
            ctx.finsafe_environment_prep,
            ctx.finsafe_environment_https_fetch,
            &ctx.finsafe_task_network,
        )
        .await;
    }
    let cwd = decl
        .cwd
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let mut cmd = Command::new(&decl.command);
    cmd.args(&argv);
    cmd.current_dir(cwd);
    cmd.kill_on_drop(true);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.env_clear();
    for pair in &decl.env {
        cmd.env(&pair.key, &pair.value);
    }
    #[cfg(unix)]
    {
        // Process-group leadership via posix_spawn. A pre_exec hook forces
        // fork(), which on macOS can block a multithreaded daemon long enough
        // for the gateway call timeout to win before an audit line is written.
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
    }

    #[cfg(windows)]
    let mut job = Some(ProcessJob::new().map_err(|e| anyhow::anyhow!("windows job object: {e}"))?);
    let mut child = cmd.spawn()?;
    #[cfg(windows)]
    {
        let pid = child.id().expect("child pid");
        job.as_ref()
            .expect("job")
            .assign_process_id(pid)
            .map_err(|e| anyhow::anyhow!("assign process to job: {e}"))?;
        super::windows_job::resume_process_threads(pid)
            .map_err(|e| anyhow::anyhow!("resume suspended child: {e}"))?;
    }
    let pid = child.id();
    #[cfg(unix)]
    let mut unfinished_tree = UnfinishedTree(pid);

    let timeout = Duration::from_secs(decl.timeout_secs.max(1));
    let max_bytes = decl.max_output_bytes.max(1024);

    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");

    let stdout_task = tokio::spawn(drain_pipe(stdout, max_bytes));
    let stderr_task = tokio::spawn(drain_pipe(stderr, max_bytes));

    let mut timed_out = false;
    let mut cancelled = false;

    let exit_status = loop {
        tokio::select! {
            _ = cancel.changed() => {
                if *cancel.borrow_and_update() {
                    cancelled = true;
                    #[cfg(unix)]
                    kill_tree(pid);
                    #[cfg(windows)]
                    {
                        if let Some(j) = job.take() {
                            j.terminate_all();
                            drop(j);
                        }
                    }
                    let _ = child.wait().await;
                    break None;
                }
            }
            res = tokio::time::timeout(timeout, wait_owned_child(&mut child, pid)) => {
                break match res {
                    Err(_) => {
                        timed_out = true;
                        #[cfg(unix)]
                        kill_tree(pid);
                        #[cfg(windows)]
                        {
                            if let Some(j) = job.take() {
                                j.terminate_all();
                                drop(j);
                            }
                        }
                        let _ = child.wait().await;
                        None
                    }
                    Ok(status) => status.ok(),
                };
            }
        }
    };

    #[cfg(unix)]
    {
        unfinished_tree.0 = None;
    }
    let ((out_bytes, out_trunc), (err_bytes, err_trunc)) =
        join_drain(stdout_task, stderr_task).await;

    let output_bytes = (out_bytes.len() + err_bytes.len()) as u64;
    let duration_ms = started.elapsed().as_millis() as u64;
    let exit_code = if cancelled {
        -1
    } else {
        exit_status.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1)
    };

    let truncated = out_trunc || err_trunc;
    let stdout_s = String::from_utf8_lossy(&out_bytes).to_string();
    let stderr_s = String::from_utf8_lossy(&err_bytes).to_string();

    let value = json!({
        "stdout": stdout_s,
        "stderr": stderr_s,
        "truncated": truncated,
        "cancelled": cancelled,
        "__fintether_exec": {
            "exit_code": exit_code,
            "output_bytes": output_bytes,
            "duration_ms": duration_ms,
            "timed_out": timed_out,
            "resolved_command": resolved_command,
        }
    });
    Ok(ExecResult {
        value,
        exit_code,
        output_bytes,
        duration_ms,
        timed_out,
        resolved_command,
        program,
        arg_count,
    })
}

/// Observe exit without reaping first, so the child PID still pins its owned
/// process group while descendants are stopped. Killing a group after wait()
/// has reaped its leader could otherwise target a newly reused identifier.
#[cfg(unix)]
fn probe_child_exited(pid: u32) -> std::io::Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    // macOS reports the exited child in si_pid and may leave si_signo at 0.
    Ok(unsafe { info.si_pid() } != 0 || info.si_signo != 0)
}

#[cfg(unix)]
async fn wait_owned_child(
    child: &mut tokio::process::Child,
    pid: Option<u32>,
) -> std::io::Result<std::process::ExitStatus> {
    let Some(pid) = pid else {
        return child.wait().await;
    };
    loop {
        // waitid can ignore WNOHANG on macOS. Keep that syscall off the
        // runtime so the tool timeout can still kill the process group.
        let exited = tokio::task::spawn_blocking(move || probe_child_exited(pid))
            .await
            .map_err(|err| std::io::Error::other(err))??;
        if exited {
            kill_tree(Some(pid));
            return child.wait().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
#[cfg(windows)]
async fn wait_owned_child(
    child: &mut tokio::process::Child,
    _pid: Option<u32>,
) -> std::io::Result<std::process::ExitStatus> {
    child.wait().await
}

async fn run_via_finsafe(
    decl: &ToolDecl,
    argv: Vec<String>,
    cancel: watch::Receiver<bool>,
    invoker: &std::sync::Arc<dyn FinSafeInvoker>,
    roots: &PolicyRoots,
    started: Instant,
    _resolved_command: String,
    workspace_task: bool,
    environment_prep: bool,
    environment_https_fetch: bool,
    task_network: &str,
) -> anyhow::Result<ExecResult> {
    let policy = if workspace_task {
        policy_for_workspace_task(roots, &decl.command, decl.timeout_secs, task_network)
    } else if environment_https_fetch {
        policy_for_environment_https_fetch(roots, &decl.command, decl.timeout_secs)
    } else if environment_prep {
        policy_for_environment_prep(roots, &decl.command, decl.timeout_secs)
    } else {
        policy_for_declared_tool(roots, decl, decl.long_running)
    };
    let env: Vec<(String, String)> = decl
        .env
        .iter()
        .map(|p| (p.key.clone(), p.value.clone()))
        .collect();
    let cwd = decl.cwd.as_ref().map(std::path::PathBuf::from);
    let timeout = Duration::from_secs(decl.timeout_secs.max(1));
    let verb = crate::finsafe::finsafe_wrapper_verb(&policy.program_mode);
    let program = decl.command.clone();
    let arg_count = argv.len();
    let finsafe_resolved = format!("finsafe {verb} {} {}", decl.command, argv.join(" "));
    let out = invoker
        .run(
            FinSafeRunRequest {
                program: decl.command.clone(),
                argv,
                cwd,
                env,
                policy,
                policy_name: format!("tool-{}", decl.name),
                timeout,
                max_output_bytes: decl.max_output_bytes.max(1024),
            },
            cancel,
        )
        .await
        .map_err(|e| anyhow::anyhow!("finsafe_invoke_failed: {e:#}"))?;
    if out.wrapper_exit_code.is_some_and(|code| code != 0) {
        anyhow::bail!(
            "finsafe_wrap_mismatch: wrapper exit {} inner {}",
            out.wrapper_exit_code.unwrap_or(-1),
            out.exit_code
        );
    }
    let duration_ms = started.elapsed().as_millis() as u64;
    let cancelled = out.termination_reason.as_deref() == Some("cancelled");
    let timed_out = out.timed_out;
    let exit_code = out.exit_code;
    let output_bytes = (out.stdout.len() + out.stderr.len()) as u64;
    let exec = exec_meta_finsafe(
        duration_ms,
        &finsafe_resolved,
        out.wrapper_policy_digest.as_deref(),
        invoker.backend_label(),
        "finsafe",
    );
    let (mut value, _) = out.into_tool_value(exec, decl.max_output_bytes.max(1024));
    if let Some(obj) = value.as_object_mut() {
        obj.insert("cancelled".into(), cancelled.into());
    }
    Ok(ExecResult {
        value,
        exit_code,
        output_bytes,
        duration_ms,
        timed_out,
        resolved_command: finsafe_resolved,
        program,
        arg_count,
    })
}

pub fn kill_tree(pid: Option<u32>) {
    let Some(pid) = pid else { return };
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
            libc::kill(pid as i32, libc::SIGKILL);
        }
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

// A dropped provisioning future (timeout, shutdown) must not leave its owned
// Unix process group running. Disarm immediately after wait, before any yield,
// so a later reused process-group ID cannot be targeted by this guard.
#[cfg(unix)]
struct UnfinishedTree(Option<u32>);
#[cfg(unix)]
impl Drop for UnfinishedTree {
    fn drop(&mut self) {
        if self.0.is_some() {
            kill_tree(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::declared_tools::config::{ToolDecl, ToolKind};
    use fintether_protocol::tool::ToolIntent;
    use tokio::sync::watch;

    fn noop_ctx() -> RunCommandContext {
        let root = std::env::temp_dir().join("fintether-process-test");
        RunCommandContext::builtin(PolicyRoots {
            read_root: root.join("read"),
            sandbox_root: root.join("sandbox"),
            data_dir: root.join("data"),
            policy_dir: root.join("policies"),
            protected: Vec::new(),
            readable: Vec::new(),
        })
    }

    fn ftest_sleep_bin() -> std::path::PathBuf {
        if let Ok(p) = std::env::var("CARGO_BIN_EXE_ftest_sleep") {
            let path = std::path::PathBuf::from(&p);
            if path.is_file() {
                return path;
            }
        }
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target = std::env::var("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| manifest.join("..").join("target"));
        #[cfg(windows)]
        let name = "ftest_sleep.exe";
        #[cfg(not(windows))]
        let name = "ftest_sleep";
        let profile = std::env::var("CARGO_PROFILE").unwrap_or_else(|_| "debug".into());
        for sub in [profile.as_str(), "debug", "release"] {
            let p = target.join(sub).join(name);
            if p.is_file() {
                return p;
            }
        }
        panic!(
            "ftest_sleep binary not found (build with `cargo build -p fintether-testkit --bin ftest_sleep` \
             or set CARGO_BIN_EXE_ftest_sleep)"
        );
    }

    #[tokio::test]
    async fn concurrent_drain_large_stdout_exits_ok() {
        let large = std::env::var("CARGO_BIN_EXE_ftest_large").ok();
        let large = large
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| {
                let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
                manifest.join("..").join("target").join("debug").join({
                    #[cfg(windows)]
                    {
                        "ftest_large.exe"
                    }
                    #[cfg(not(windows))]
                    {
                        "ftest_large"
                    }
                })
            });
        if !large.is_file() {
            eprintln!("skip: ftest_large not built");
            return;
        }
        let decl = ToolDecl {
            name: "huge".into(),
            description: "huge".into(),
            kind: ToolKind::Command,
            intent: ToolIntent::Read,
            long_running: false,
            command: large.to_string_lossy().into(),
            args_template: vec!["2097152".into()],
            input_schema: json!({}),
            cwd: None,
            env: vec![],
            timeout_secs: 30,
            max_output_bytes: 4096,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let (_tx, cancel) = watch::channel(false);
        let res = run_command_tool(&decl, vec!["2097152".into()], cancel, &noop_ctx())
            .await
            .expect("run");
        assert!(
            !res.timed_out,
            "large stdout must not be reported as timed_out"
        );
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.value["truncated"].as_bool(), Some(true));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn successful_parent_cannot_leave_a_child_writing_artifacts() {
        let decl = ToolDecl {
            name: "background_fixture".into(),
            description: "Native child ownership regression".into(),
            kind: ToolKind::Command,
            intent: ToolIntent::Write,
            long_running: false,
            command: "/bin/sh".into(),
            args_template: vec![],
            input_schema: json!({}),
            cwd: None,
            env: vec![],
            timeout_secs: 5,
            max_output_bytes: 4096,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let (_tx, rx) = watch::channel(false);
        let result = run_command_tool(
            &decl,
            vec!["-c".into(), "/bin/sleep 30 & echo $!".into()],
            rx,
            &noop_ctx(),
        )
        .await
        .unwrap();
        assert_eq!(result.exit_code, 0);
        let pid = result.value["stdout"]
            .as_str()
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap();
        let mut live = true;
        for _ in 0..20 {
            let status = std::process::Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "stat="])
                .output()
                .unwrap();
            let state = String::from_utf8_lossy(&status.stdout);
            if state.trim().is_empty() || state.trim().starts_with('Z') {
                live = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if live {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        assert!(!live, "Owned descendant survived the successful parent");
        assert!(
            result.duration_ms < 4000,
            "Pipe drain waited for a detached child"
        );
    }

    #[test]
    fn embedded_placeholder_substitution() {
        let args = json!({ "goal": "hello" });
        let argv = resolve_argv(&["bot:{{goal}}".into()], &args).unwrap();
        assert_eq!(argv, vec!["bot:hello"]);
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn windows_job_object_kills_child_tree_on_timeout() {
        let tree = ftest_tree_bin();
        let decl = ToolDecl {
            name: "tree".into(),
            description: "tree".into(),
            kind: ToolKind::Command,
            intent: ToolIntent::Read,
            long_running: false,
            command: tree.to_string_lossy().into(),
            args_template: vec!["parent".into(), "120".into()],
            input_schema: json!({}),
            cwd: None,
            env: vec![],
            timeout_secs: 2,
            max_output_bytes: 4096,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let (_tx, cancel) = watch::channel(false);
        let res = run_command_tool(
            &decl,
            vec!["parent".into(), "120".into()],
            cancel,
            &noop_ctx(),
        )
        .await
        .expect("run");
        assert!(res.timed_out);
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let out = std::process::Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq ftest_tree.exe", "/NH"])
            .output()
            .expect("tasklist");
        let listing = String::from_utf8_lossy(&out.stdout);
        assert!(
            !listing.contains("ftest_tree.exe"),
            "child tree still running: {listing}"
        );
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn windows_job_object_kills_child_tree_on_cancel() {
        let tree = ftest_tree_bin();
        let decl = ToolDecl {
            name: "tree".into(),
            description: "tree".into(),
            kind: ToolKind::Command,
            intent: ToolIntent::Read,
            long_running: false,
            command: tree.to_string_lossy().into(),
            args_template: vec!["parent".into(), "120".into()],
            input_schema: json!({}),
            cwd: None,
            env: vec![],
            timeout_secs: 120,
            max_output_bytes: 4096,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let run = tokio::spawn(async move {
            run_command_tool(
                &decl,
                vec!["parent".into(), "120".into()],
                cancel_rx,
                &noop_ctx(),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let _ = cancel_tx.send(true);
        let res = run.await.expect("join").expect("run");
        assert_eq!(res.value["cancelled"].as_bool(), Some(true));
        let mut listing = String::new();
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let out = std::process::Command::new("tasklist")
                .args(["/FI", "IMAGENAME eq ftest_tree.exe", "/NH"])
                .output()
                .expect("tasklist");
            listing = String::from_utf8_lossy(&out.stdout).into_owned();
            if !listing.contains("ftest_tree.exe") {
                return;
            }
        }
        panic!("child tree still running after cancel: {listing}");
    }

    fn ftest_tree_bin() -> std::path::PathBuf {
        if let Ok(p) = std::env::var("CARGO_BIN_EXE_ftest_tree") {
            let path = std::path::PathBuf::from(&p);
            if path.is_file() {
                return path;
            }
        }
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target = std::env::var("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| manifest.join("..").join("target"));
        #[cfg(windows)]
        let name = "ftest_tree.exe";
        #[cfg(not(windows))]
        let name = "ftest_tree";
        let debug = target.join("debug").join(name);
        if debug.is_file() {
            return debug;
        }
        panic!(
            "ftest_tree binary not found (build with `cargo build -p fintether-testkit --bin ftest_tree` \
             or set CARGO_BIN_EXE_ftest_tree)"
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn unix_pgroup_kills_child_tree_on_timeout() {
        let tree = ftest_tree_bin();
        let decl = ToolDecl {
            name: "tree".into(),
            description: "tree".into(),
            kind: ToolKind::Command,
            intent: ToolIntent::Read,
            long_running: false,
            command: tree.to_string_lossy().into(),
            args_template: vec!["parent".into(), "120".into()],
            input_schema: json!({}),
            cwd: None,
            env: vec![],
            timeout_secs: 2,
            max_output_bytes: 4096,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let (_tx, cancel) = watch::channel(false);
        let res = run_command_tool(
            &decl,
            vec!["parent".into(), "120".into()],
            cancel,
            &noop_ctx(),
        )
        .await
        .expect("run");
        assert!(res.timed_out);
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let out = std::process::Command::new("pgrep")
            .arg("-f")
            .arg("ftest_tree")
            .output()
            .expect("pgrep");
        assert!(
            !out.status.success() || out.stdout.is_empty(),
            "ftest_tree survivors: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropped_runner_stops_its_owned_parent_and_child() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("owned-pids");
        let decl = ToolDecl {
            name: "drop-tree".into(),
            description: "drop-tree".into(),
            kind: ToolKind::Command,
            intent: ToolIntent::Read,
            long_running: false,
            command: ftest_tree_bin().to_string_lossy().into_owned(),
            args_template: vec![],
            input_schema: json!({}),
            cwd: None,
            env: vec![],
            timeout_secs: 120,
            max_output_bytes: 1024,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let args = vec![
            "parent".into(),
            "120".into(),
            file.to_string_lossy().into_owned(),
        ];
        let (_tx, rx) = watch::channel(false);
        let task =
            tokio::spawn(async move { run_command_tool(&decl, args, rx, &noop_ctx()).await });
        let pids = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&file) {
                    let pids: Vec<i32> = text.lines().filter_map(|v| v.parse().ok()).collect();
                    if pids.len() == 2 {
                        return pids;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("owned helper started");
        task.abort();
        match task.await {
            Err(e) => assert!(e.is_cancelled()),
            Ok(_) => panic!("execution was not aborted"),
        };
        for pid in pids {
            let mut stopped = false;
            for _ in 0..50 {
                if unsafe { libc::kill(pid, 0) } != 0 {
                    stopped = true;
                    break;
                }
                let status = std::process::Command::new("ps")
                    .args(["-o", "stat=", "-p", &pid.to_string()])
                    .output()
                    .unwrap();
                if String::from_utf8_lossy(&status.stdout)
                    .trim_start()
                    .starts_with('Z')
                {
                    stopped = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                stopped,
                "owned process {pid} survived dropping its execution future"
            );
        }
    }

    #[tokio::test]
    async fn declared_command_times_out() {
        let sleep = ftest_sleep_bin();
        let decl = ToolDecl {
            name: "sleep".into(),
            description: "sleep".into(),
            kind: ToolKind::Command,
            intent: ToolIntent::Read,
            long_running: false,
            command: sleep.to_string_lossy().into(),
            args_template: vec!["5".into()],
            input_schema: json!({}),
            cwd: None,
            env: vec![],
            timeout_secs: 1,
            max_output_bytes: 1024,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let (_tx, cancel) = watch::channel(false);
        let res = run_command_tool(&decl, vec!["5".into()], cancel, &noop_ctx())
            .await
            .expect("run");
        assert!(res.timed_out);
    }
}
