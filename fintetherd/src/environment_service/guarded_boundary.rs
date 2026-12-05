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
    let ctx = service.run_command_context_for_snapshot(&sandbox, true);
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

    let prep = service.run_command_context_for_snapshot(&sandbox, false);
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
    let ctx = service.run_command_context_for_snapshot(&sandbox, true);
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
