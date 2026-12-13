//! Boundary checks for guarded workspace execution using `finsafe_fake`.
//! The fake enforces wrapper deny globs; it is not an OS sandbox.

use super::*;
use crate::declared_tools::{
    config::{ToolDecl, ToolKind},
    process::run_command_tool,
};
use crate::finsafe::ShellFinSafeInvoker;
use std::time::Duration;

fn write_mode_policy(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn fake_binary_name() -> &'static str {
    if cfg!(windows) {
        "finsafe_fake.exe"
    } else {
        "finsafe_fake"
    }
}

fn profile_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CARGO_TARGET_DIR") {
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        return PathBuf::from(dir).join(profile);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace")
        .join("target")
        .join(if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        })
}

fn finsafe_fake_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_finsafe_fake") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return path;
        }
    }
    let dir = profile_dir();
    let candidate = dir.join(fake_binary_name());
    if candidate.is_file() {
        return candidate;
    }
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace")
        .to_path_buf();
    let mut cmd =
        std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.args(["build", "-p", "fintether-testkit", "--bin", "finsafe_fake"])
        .current_dir(&workspace);
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    let status = cmd.status().expect("build finsafe_fake");
    assert!(status.success(), "cargo build finsafe_fake failed");
    assert!(
        candidate.is_file(),
        "finsafe_fake missing at {}",
        candidate.display()
    );
    candidate
}

fn command_decl(program: &str, cwd: &Path, timeout_secs: u64) -> ToolDecl {
    ToolDecl {
        name: "guarded_boundary".into(),
        description: "Guarded boundary probe".into(),
        kind: ToolKind::Command,
        intent: fintether_protocol::tool::ToolIntent::Read,
        long_running: false,
        command: program.into(),
        args_template: vec![],
        input_schema: json!({}),
        cwd: Some(cwd.to_string_lossy().into_owned()),
        env: vec![],
        timeout_secs,
        max_output_bytes: 8192,
        max_concurrency: 1,
        include_tools: vec![],
        exclude_tools: vec![],
    }
}

pub(super) fn open_guarded_for_test(root: &Path) -> Service {
    open_guarded(root, "")
}

fn open_guarded(root: &Path, extra: &str) -> Service {
    let path = root.join("policy.json");
    write_mode_policy(
        &path,
        &format!(
            r#"{{"allowed_recipes":["python"],"allow_guarded_workspace":true,"isolation_mode":"finsafe"{extra}}}"#
        ),
    );
    let invoker = Arc::new(
        ShellFinSafeInvoker::open(finsafe_fake_bin(), root.join("finsafe-policies")).unwrap(),
    );
    Service::open(root, path, Some(invoker)).unwrap()
}

#[tokio::test]
async fn unknown_guarded_task_network_refuses_without_fallback() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("policy.json");
    write_mode_policy(
        &path,
        r#"{"allowed_recipes":["python"],"allow_guarded_workspace":true,"isolation_mode":"finsafe","guarded_task_network":"bridge"}"#,
    );
    let err = match Service::open(t.path(), path, None) {
        Err(err) => err,
        Ok(_) => panic!("unknown guarded_task_network must be refused"),
    };
    assert!(err.to_string().contains("guarded_task_network"), "{err}");
}

#[tokio::test]
async fn host_task_network_is_visible_on_isolation_report() {
    if cfg!(windows) {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let service = open_guarded(t.path(), r#","guarded_task_network":"host""#);
    assert_eq!(
        service.isolation_report()["guarded_task_network"],
        json!("host")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn finsafe_fake_denies_data_dir_and_credential_paths() {
    let t = tempfile::tempdir().unwrap();
    let service = open_guarded(t.path(), "");
    let sandbox = service.0.root.join("boundary-sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    let secret = service.0.root.join("outside-secret.txt");
    fs::write(&secret, b"token").unwrap();
    let cred = sandbox.join(".ssh");
    fs::create_dir_all(&cred).unwrap();
    let key = cred.join("id_rsa");
    fs::write(&key, b"key").unwrap();
    let ctx = service.run_command_context_for_snapshot(&sandbox, true, service.loaded_isolation());
    let outside = run_command_tool(
        &command_decl("/bin/cat", &sandbox, 10),
        vec![secret.to_string_lossy().into_owned()],
        watch::channel(false).1,
        &ctx,
    )
    .await
    .unwrap();
    assert_ne!(outside.exit_code, 0, "{:?}", outside.value);
    assert!(
        outside.value["stderr"]
            .as_str()
            .unwrap_or("")
            .contains("denied")
            || outside.exit_code == 126,
        "{:?}",
        outside.value
    );
    let step = execution_trace::workspace_step_record(&service, 0, &outside, false);
    assert_eq!(step["finsafe_wrapped"], json!(true));
    assert_eq!(step["execution"]["execution_backend"], json!("finsafe"));

    let credential = run_command_tool(
        &command_decl("/bin/cat", &sandbox, 10),
        vec![key.to_string_lossy().into_owned()],
        watch::channel(false).1,
        &ctx,
    )
    .await
    .unwrap();
    assert_ne!(credential.exit_code, 0, "{:?}", credential.value);

    let prep =
        service.run_command_context_for_snapshot(&sandbox, false, service.loaded_isolation());
    let ok = run_command_tool(
        &command_decl("/bin/echo", &sandbox, 10),
        vec!["runtime verified".into()],
        watch::channel(false).1,
        &prep,
    )
    .await
    .unwrap();
    assert_eq!(ok.exit_code, 0, "{:?}", ok.value);
    let policy_text =
        fs::read_to_string(t.path().join("finsafe-policies/tool-guarded_boundary.yaml")).unwrap();
    assert!(
        policy_text.contains("allow_fallback: false"),
        "{policy_text}"
    );
    assert!(policy_text.contains("network: none"), "{policy_text}");
}

#[cfg(unix)]
#[tokio::test]
async fn cancellation_kills_the_finsafe_process_group() {
    let t = tempfile::tempdir().unwrap();
    let service = open_guarded(t.path(), "");
    let sandbox = service.0.root.join("cancel-sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    let pidfile = sandbox.join("pid");
    let script = sandbox.join("linger.sh");
    fs::write(
        &script,
        format!("echo $$ > {}\nsleep 30\n", pidfile.display()),
    )
    .unwrap();
    let (tx, rx) = watch::channel(false);
    let ctx = service.run_command_context_for_snapshot(&sandbox, true, service.loaded_isolation());
    let decl = command_decl("/bin/sh", &sandbox, 20);
    let script_arg = script.to_string_lossy().into_owned();
    let run =
        tokio::spawn(async move { run_command_tool(&decl, vec![script_arg], rx, &ctx).await });
    for _ in 0..50 {
        if pidfile.is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(pidfile.is_file(), "child did not record its pid");
    let pid: i32 = fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    tx.send(true).unwrap();
    let result = run.await.unwrap().unwrap();
    assert_eq!(
        result.value["cancelled"].as_bool(),
        Some(true),
        "{:?}",
        result.value
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let still_alive = unsafe { libc::kill(pid, 0) == 0 };
    assert!(!still_alive, "process group descendant {pid} still alive");
}

const ACCOUNT_POLICY: &str = r#"{"allowed_recipes":["python"],"allow_account_permissions":true}"#;
const GUARDED_POLICY: &str = r#"{"allowed_recipes":["python"],"allow_account_permissions":false,"allow_guarded_workspace":true,"isolation_mode":"finsafe"}"#;

fn open_with_fake(root: &Path, body: &str) -> (Service, PathBuf) {
    let path = root.join("policy.json");
    write_mode_policy(&path, body);
    let invoker = Arc::new(
        ShellFinSafeInvoker::open(finsafe_fake_bin(), root.join("finsafe-policies")).unwrap(),
    );
    (
        Service::open(root, path.clone(), Some(invoker)).unwrap(),
        path,
    )
}

fn activate(service: &Service, id: &str, policy_digest: String) -> watch::Receiver<bool> {
    let (cancel, rx) = watch::channel(false);
    service.0.active.lock().insert(
        id.into(),
        Active {
            cancel,
            binding: super::tests::binding("grant-a"),
            plan_digest: "b".repeat(64),
            lease: now_ms() + 60_000,
            policy_digest,
            hard_expiry: i64::MAX,
        },
    );
    rx
}

#[cfg(unix)]
#[tokio::test]
async fn switching_to_guarded_while_connected_wraps_the_next_subprocess() {
    let t = tempfile::tempdir().unwrap();
    let (service, path) = open_with_fake(t.path(), ACCOUNT_POLICY);
    assert!(!service.guarded_workspace_runs());
    let (_, account_digest) = policy(&path).unwrap();
    activate(&service, "admitted-before", account_digest);

    write_mode_policy(&path, GUARDED_POLICY);
    let discovered = super::tests::value(&service, Operation::Discover {});
    assert_eq!(discovered["protection"], json!(GUARDED_MODE));
    assert_eq!(
        discovered["isolation"]["preparation_execution_backend"],
        json!("finsafe")
    );
    let err = service.admitted_isolation("admitted-before").unwrap_err();
    assert_eq!(err.to_string(), "policy_changed");

    let (_, guarded_digest) = policy(&path).unwrap();
    activate(&service, "admitted-after", guarded_digest);
    let isolation = service.admitted_isolation("admitted-after").unwrap();
    assert!(isolation.guarded);
    let sandbox = service.0.root.join("switch-sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    let ctx = service.run_command_context_for_snapshot(&sandbox, false, isolation);
    assert!(ctx.finsafe.is_some());
    let result = run_command_tool(
        &command_decl("/bin/echo", &sandbox, 10),
        vec!["prepared".into()],
        watch::channel(false).1,
        &ctx,
    )
    .await
    .unwrap();
    assert_eq!(result.exit_code, 0, "{:?}", result.value);
    let step = execution_trace::workspace_step_record(&service, 0, &result, false);
    assert_eq!(step["finsafe_wrapped"], json!(true));
}

#[tokio::test]
async fn switching_to_guarded_without_an_invoker_refuses_new_work() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("policy.json");
    write_mode_policy(&path, ACCOUNT_POLICY);
    let service = Service::open(t.path(), path.clone(), None).unwrap();
    let (_, account_digest) = policy(&path).unwrap();
    activate(&service, "running", account_digest);

    write_mode_policy(&path, GUARDED_POLICY);
    for operation in [
        Operation::Discover {},
        Operation::CreateWorkspace {
            idempotency_key: uuid::Uuid::new_v4().to_string(),
        },
    ] {
        let reply = service.handle(&super::tests::call(
            super::tests::binding("grant-a"),
            operation,
        ));
        assert!(reply.value.is_none());
        assert_eq!(
            reply.error_code.as_deref(),
            Some("environment_policy_denied")
        );
    }
    assert!(service.admitted_isolation("running").is_err());
    assert!(!service.guarded_workspace_runs());
}

#[cfg(unix)]
#[tokio::test]
async fn tightening_task_network_applies_to_the_next_task() {
    let t = tempfile::tempdir().unwrap();
    let service = open_guarded(t.path(), r#","guarded_task_network":"host""#);
    let path = t.path().join("policy.json");
    write_mode_policy(
        &path,
        r#"{"allowed_recipes":["python"],"allow_guarded_workspace":true,"isolation_mode":"finsafe","guarded_task_network":"none"}"#,
    );
    let (_, digest) = policy(&path).unwrap();
    activate(&service, "next-task", digest);
    let isolation = service.admitted_isolation("next-task").unwrap();
    assert_eq!(isolation.task_network(), "none");
    assert_eq!(
        service.isolation_report()["guarded_task_network"],
        json!("none")
    );
    let sandbox = service.0.root.join("network-sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    let ctx = service.run_command_context_for_snapshot(&sandbox, true, isolation);
    assert_eq!(ctx.finsafe_task_network, "none");
    run_command_tool(
        &command_decl("/bin/echo", &sandbox, 10),
        vec!["task".into()],
        watch::channel(false).1,
        &ctx,
    )
    .await
    .unwrap();
    let policy_text =
        fs::read_to_string(t.path().join("finsafe-policies/tool-guarded_boundary.yaml")).unwrap();
    assert!(policy_text.contains("network: none"), "{policy_text}");
}

#[tokio::test]
async fn switching_isolation_mode_cancels_running_work() {
    let t = tempfile::tempdir().unwrap();
    let (service, path) = open_with_fake(t.path(), ACCOUNT_POLICY);
    let (_, digest) = policy(&path).unwrap();
    let mut rx = activate(&service, "running", digest);
    write_mode_policy(&path, GUARDED_POLICY);
    tokio::time::timeout(Duration::from_secs(3), rx.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(*rx.borrow());
    assert_eq!(
        service.0.cancel_reasons.lock().get("running").copied(),
        Some("policy_changed")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn guarded_run_without_a_result_envelope_fails() {
    let t = tempfile::tempdir().unwrap();
    let service = open_guarded(t.path(), "");
    let sandbox = service.0.root.join("envelope-sandbox");
    fs::create_dir_all(&sandbox).unwrap();
    let ctx = service.run_command_context_for_snapshot(&sandbox, true, service.loaded_isolation());
    let mut decl = command_decl("/bin/true", &sandbox, 10);
    decl.env.push(crate::declared_tools::config::EnvPair {
        key: "FINSAFE_FAKE_OMIT_ENVELOPE".into(),
        value: "1".into(),
    });
    let Err(err) = run_command_tool(&decl, vec![], watch::channel(false).1, &ctx).await else {
        panic!("a run without a result envelope must fail");
    };
    assert!(
        err.to_string().starts_with("finsafe_invoke_failed"),
        "{err:#}"
    );
    assert_eq!(
        execution_trace::preparation_error_code(&err),
        "finsafe_invoke_failed"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn missing_envelope_redacts_guard_output() {
    let t = tempfile::tempdir().unwrap();
    let service = open_guarded(t.path(), "");
    let sandbox = service.0.root.join("envelope-redact");
    fs::create_dir_all(&sandbox).unwrap();
    let secret = "b".repeat(64);
    let script = sandbox.join("argument-text-not-for-errors.sh");
    fs::write(&script, format!("#!/bin/sh\nprintf '%s\\n' '{secret}'\n")).unwrap();
    let mut decl = command_decl("/bin/sh", &sandbox, 10);
    decl.env.push(crate::declared_tools::config::EnvPair {
        key: "FINSAFE_FAKE_OMIT_ENVELOPE".into(),
        value: "1".into(),
    });
    let token = "--token=abcDEFGHIJKLMNOP123456";
    let ctx = service.run_command_context_for_snapshot(&sandbox, true, service.loaded_isolation());
    let Err(err) = run_command_tool(
        &decl,
        vec![script.to_string_lossy().into_owned(), token.into()],
        watch::channel(false).1,
        &ctx,
    )
    .await
    else {
        panic!("a run without a result envelope must fail");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("finsafe run returned no RunOutputV1 envelope"),
        "{msg}"
    );
    assert!(msg.contains("stdout="), "{msg}");
    assert!(msg.contains("stderr="), "{msg}");
    assert!(msg.contains("<redacted>"), "{msg}");
    assert!(!msg.contains(&secret), "{msg}");
    assert!(!msg.contains(token), "{msg}");
    assert!(!msg.contains("argument-text-not-for-errors"), "{msg}");
    assert!(!msg.contains("finsafe-policies"), "{msg}");

    let ok = run_command_tool(
        &command_decl("/bin/echo", &sandbox, 10),
        vec!["hello".into(), token.into()],
        watch::channel(false).1,
        &ctx,
    )
    .await
    .unwrap();
    let step = execution_trace::workspace_step_record(&service, 0, &ok, false);
    let step_text = step.to_string();
    assert_eq!(step["execution"]["program"], json!("echo"));
    assert_eq!(step["execution"]["arg_count"], json!(2));
    assert!(step["execution"].get("resolved_command").is_none());
    assert!(!step_text.contains(token), "{step_text}");
    assert!(!step_text.contains("hello"), "{step_text}");
}

/// The same boundary against the real FinShield binary. `finsafe_fake` only
/// matches path arguments; these runs show what a program can reach.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod real_finshield {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn real_finshield() -> Option<PathBuf> {
        if std::env::var("FINTETHER_REQUIRE_REAL_FINSAFE").as_deref() != Ok("1") {
            return None;
        }
        Some(
            std::env::var_os("FINSAFE_BIN")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .expect("FINSAFE_BIN for the real FinShield tests"),
        )
    }

    struct Rig {
        _home: tempfile::TempDir,
        base: PathBuf,
        data: PathBuf,
        service: Service,
        sandbox: PathBuf,
    }

    /// A device data folder under the home folder, as on a real device,
    /// with a run folder that already holds a source file.
    fn rig(bin: PathBuf) -> Rig {
        let home = tempfile::Builder::new()
            .prefix("fintether-guarded-")
            .tempdir_in(std::env::var_os("HOME").map(PathBuf::from).unwrap())
            .unwrap();
        let base = fs::canonicalize(home.path()).unwrap();
        let data = base.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(data.join("device.key"), "DEVICE-KEY-CANARY").unwrap();
        fs::write(data.join("pairing.json"), "DEVICE-TOKEN-CANARY").unwrap();
        fs::create_dir_all(data.join("audit")).unwrap();
        fs::write(data.join("audit/events.jsonl"), "AUDIT-CANARY").unwrap();
        let policy = data.join("environment-policy.json");
        write_mode_policy(
            &policy,
            r#"{"allowed_recipes":["python"],"allow_guarded_workspace":true,"isolation_mode":"finsafe"}"#,
        );
        let invoker =
            Arc::new(ShellFinSafeInvoker::open(bin, data.join("finsafe-policies")).unwrap());
        let service = Service::open(&data, policy, Some(invoker)).unwrap();
        let store = service.0.root.clone();
        fs::write(store.join("outside-secret.txt"), "STORE-CANARY").unwrap();
        fs::create_dir_all(store.join("workspaces/other/blobs")).unwrap();
        fs::write(store.join("workspaces/other/blobs/b"), "WORKSPACE-CANARY").unwrap();
        let tool = store.join("runtimes/v1/tool/bin");
        fs::create_dir_all(&tool).unwrap();
        fs::write(tool.join("hello"), "#!/bin/sh\necho runtime-ok\n").unwrap();
        fs::set_permissions(tool.join("hello"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(store.join("snapshots/s1")).unwrap();
        fs::write(store.join("snapshots/s1/lib.txt"), "frozen\n").unwrap();
        let sandbox = store.join("tmp/.execute-real");
        fs::create_dir_all(&sandbox).unwrap();
        fs::write(sandbox.join("main.py"), "print(1)\n").unwrap();
        Rig {
            _home: home,
            base,
            data,
            service,
            sandbox,
        }
    }

    /// The output cap also bounds FinShield's result envelope, so it is set
    /// as the workspace path sets it rather than at the probe default.
    fn shell_decl(sandbox: &Path) -> ToolDecl {
        let mut decl = command_decl("/bin/sh", sandbox, 20);
        decl.max_output_bytes = 1_048_576;
        decl
    }

    async fn sh(rig: &Rig, workspace_task: bool, script: &str) -> (i32, String) {
        let ctx = rig.service.run_command_context_for_snapshot(
            &rig.sandbox,
            workspace_task,
            rig.service.loaded_isolation(),
        );
        let result = run_command_tool(
            &shell_decl(&rig.sandbox),
            vec!["-c".into(), script.into()],
            watch::channel(false).1,
            &ctx,
        )
        .await
        .unwrap();
        let step = execution_trace::workspace_step_record(&rig.service, 0, &result, false);
        assert_eq!(step["finsafe_wrapped"], json!(true));
        (
            result.exit_code,
            result.value["stdout"].as_str().unwrap_or("").to_string(),
        )
    }

    #[tokio::test]
    async fn task_writes_in_its_run_folder_and_cannot_reach_device_data() {
        let Some(bin) = real_finshield() else { return };
        let rig = rig(bin);
        let data = rig.data.display();
        let store = rig.service.0.root.display();
        let base = rig.base.display();
        let script = format!(
            "cat {data}/device.key 2>/dev/null && echo LEAK_KEY\n\
             cat {data}/pairing.json 2>/dev/null && echo LEAK_TOKEN\n\
             cat {data}/audit/events.jsonl 2>/dev/null && echo LEAK_DEVICE_AUDIT\n\
             cat {data}/environment-policy.json >/dev/null 2>&1 && echo LEAK_POLICY\n\
             ls {data}/finsafe-policies/*.yaml >/dev/null 2>&1 && echo LEAK_WRAPPER_POLICY\n\
             cat {store}/outside-secret.txt 2>/dev/null && echo LEAK_STORE\n\
             cat {store}/events.jsonl >/dev/null 2>&1 && echo LEAK_STORE_AUDIT\n\
             cat {store}/workspaces/other/blobs/b 2>/dev/null && echo LEAK_WORKSPACE\n\
             (echo x >> {data}/device.key) 2>/dev/null && echo WROTE_KEY\n\
             (echo x > {data}/planted) 2>/dev/null && echo WROTE_DATA\n\
             (echo x > {store}/snapshots/s1/lib.txt) 2>/dev/null && echo WROTE_SNAPSHOT\n\
             (echo x > {store}/runtimes/v1/tool/bin/hello) 2>/dev/null && echo WROTE_RUNTIME\n\
             (echo x > {base}/escape) 2>/dev/null && echo WROTE_OUTSIDE\n\
             {store}/runtimes/v1/tool/bin/hello\n\
             cat {store}/snapshots/s1/lib.txt\n\
             echo out > result.txt && mkdir -p build/deep && echo '# more' >> main.py && cat result.txt\n\
             exit 0"
        );
        let (code, stdout) = sh(&rig, true, &script).await;
        assert_eq!(code, 0, "{stdout}");
        assert_eq!(stdout, "runtime-ok\nfrozen\nout\n");

        assert_eq!(
            fs::read_to_string(rig.sandbox.join("main.py")).unwrap(),
            "print(1)\n# more\n",
            "a run folder that already holds files stays writable"
        );
        assert!(rig.sandbox.join("build/deep").is_dir());
        assert_eq!(
            fs::read_to_string(rig.data.join("device.key")).unwrap(),
            "DEVICE-KEY-CANARY"
        );
        assert!(!rig.data.join("planted").exists());
        assert!(!rig.base.join("escape").exists());
        assert_eq!(
            fs::read_to_string(rig.service.0.root.join("snapshots/s1/lib.txt")).unwrap(),
            "frozen\n"
        );
    }

    #[tokio::test]
    async fn preparation_steps_get_the_same_boundary() {
        let Some(bin) = real_finshield() else { return };
        let rig = rig(bin);
        let data = rig.data.display();
        let script = format!(
            "cat {data}/device.key 2>/dev/null && echo LEAK_KEY\n\
             echo wheel > installed.txt && cat installed.txt"
        );
        let (code, stdout) = sh(&rig, false, &script).await;
        assert_eq!(code, 0, "{stdout}");
        assert_eq!(stdout, "wheel\n");
        assert!(rig.sandbox.join("installed.txt").is_file());
    }

    #[tokio::test]
    async fn task_network_follows_the_owner_choice() {
        let Some(bin) = real_finshield() else { return };
        if !Path::new("/bin/bash").exists() && !Path::new("/usr/bin/bash").exists() {
            return;
        }
        let rig = rig(bin);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let probe = format!(
            "bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' 2>/dev/null && echo CONNECTED; echo DONE"
        );
        let (_, closed) = sh(&rig, true, &probe).await;
        assert_eq!(closed, "DONE\n");

        let mut ctx = rig.service.run_command_context_for_snapshot(
            &rig.sandbox,
            true,
            rig.service.loaded_isolation(),
        );
        ctx.finsafe_task_network = "host".into();
        let open = run_command_tool(
            &shell_decl(&rig.sandbox),
            vec!["-c".into(), probe],
            watch::channel(false).1,
            &ctx,
        )
        .await
        .unwrap();
        assert_eq!(open.value["stdout"].as_str().unwrap(), "CONNECTED\nDONE\n");
    }
}
