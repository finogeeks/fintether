use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::watch;

use crate::safe_fs::RootDir;

use super::invoker::{exec_meta_finsafe, redact_bounded_text, FinSafeInvoker, FinSafeRunRequest};
use super::output::RunOutputV1;
use super::policy::{
    canonicalize_policy_root, policy_for_fs_read, policy_for_fs_sandbox,
    policy_for_fs_sandbox_read, PolicyRoots,
};

pub struct FinSafeFsContext {
    pub invoker: std::sync::Arc<dyn FinSafeInvoker>,
    pub roots: PolicyRoots,
    pub selected_backend: String,
}

struct StagingCleanup {
    root: RootDir,
    rel: String,
}

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        let _ = crate::safe_fs::delete_path(&self.root, &self.rel);
    }
}

impl FinSafeFsContext {
    pub async fn read_file(
        &self,
        read_root: &RootDir,
        rel: &str,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<(String, RunOutputV1)> {
        crate::safe_fs::file_size(read_root, rel)?;
        let abs = read_root.display_path(rel)?;
        let policy = if canonicalize_policy_root(read_root.path())
            == canonicalize_policy_root(&self.roots.sandbox_root)
        {
            policy_for_fs_sandbox_read(&self.roots)
        } else {
            policy_for_fs_read(&self.roots)
        };
        self.run_cat(abs, policy, "fs-read", cancel).await
    }

    pub async fn list_dir(
        &self,
        read_root: &RootDir,
        rel: &str,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<(Vec<String>, RunOutputV1)> {
        crate::safe_fs::list_dir(read_root, rel).map_err(|e| anyhow::anyhow!("{e}"))?;
        let abs = read_root.display_path(rel)?;
        #[cfg(unix)]
        let (program, argv) = (
            "ls".to_string(),
            vec!["-1".to_string(), abs.display().to_string()],
        );
        #[cfg(windows)]
        let (program, argv) = (
            "cmd".to_string(),
            vec![
                "/c".into(),
                "dir".into(),
                "/b".into(),
                abs.display().to_string(),
            ],
        );
        let policy = policy_for_fs_read(&self.roots);
        let out = self
            .invoker
            .run(
                FinSafeRunRequest {
                    program: program.clone(),
                    argv,
                    cwd: None,
                    env: vec![],
                    policy,
                    policy_name: "fs-list".into(),
                    timeout: Duration::from_secs(30),
                    max_output_bytes: 1_048_576,
                },
                cancel,
            )
            .await?;
        if out.exit_code != 0 || out.timed_out {
            anyhow::bail!(
                "finsafe fs list denied or failed: {}",
                redact_bounded_text(&out.stderr)
            );
        }
        let names: Vec<String> = out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        Ok((names, out))
    }

    pub async fn write_file(
        &self,
        sandbox_root: &RootDir,
        rel: &str,
        content: &str,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<RunOutputV1> {
        #[cfg(not(unix))]
        {
            let _ = (sandbox_root, rel, content, cancel);
            anyhow::bail!("finsafe fs write unsupported on this platform");
        }
        #[cfg(unix)]
        {
            let (staging_rel, tmp_abs, dest_abs) =
                crate::safe_fs::finsafe_prepare_write(sandbox_root, rel, content.as_bytes())
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            let _cleanup = StagingCleanup {
                root: sandbox_root.clone(),
                rel: staging_rel,
            };
            let (program, argv) = (
                "/bin/cp".to_string(),
                vec![
                    "-P".to_string(),
                    tmp_abs.display().to_string(),
                    dest_abs.display().to_string(),
                ],
            );
            let policy = policy_for_fs_sandbox(&self.roots);
            let out = self
                .invoker
                .run(
                    FinSafeRunRequest {
                        program,
                        argv,
                        cwd: None,
                        env: vec![],
                        policy,
                        policy_name: "fs-write".into(),
                        timeout: Duration::from_secs(30),
                        max_output_bytes: 65536,
                    },
                    cancel,
                )
                .await?;
            if out.exit_code != 0 || out.timed_out {
                anyhow::bail!(
                    "finsafe fs write denied or failed: {}",
                    redact_bounded_text(&out.stderr)
                );
            }
            Ok(out)
        }
    }

    pub async fn delete_path(
        &self,
        sandbox_root: &RootDir,
        rel: &str,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<RunOutputV1> {
        crate::safe_fs::preflight_delete(sandbox_root, rel).map_err(|e| anyhow::anyhow!("{e}"))?;
        let abs = sandbox_root.display_path(rel)?;
        #[cfg(unix)]
        let (program, argv) = ("rm".into(), vec!["-f".into(), abs.display().to_string()]);
        #[cfg(windows)]
        let (program, argv) = (
            "cmd".into(),
            vec![
                "/c".into(),
                "del".into(),
                "/f".into(),
                abs.display().to_string(),
            ],
        );
        let policy = policy_for_fs_sandbox(&self.roots);
        let out = self
            .invoker
            .run(
                FinSafeRunRequest {
                    program,
                    argv,
                    cwd: None,
                    env: vec![],
                    policy,
                    policy_name: "fs-delete".into(),
                    timeout: Duration::from_secs(30),
                    max_output_bytes: 4096,
                },
                cancel,
            )
            .await?;
        if out.exit_code != 0 || out.timed_out {
            anyhow::bail!(
                "finsafe fs delete denied or failed: {}",
                redact_bounded_text(&out.stderr)
            );
        }
        Ok(out)
    }

    async fn run_cat(
        &self,
        abs: PathBuf,
        policy: super::policy::WrapperPolicyFile,
        name: &str,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<(String, RunOutputV1)> {
        #[cfg(unix)]
        let (program, argv) = ("cat".into(), vec![abs.display().to_string()]);
        #[cfg(windows)]
        let (program, argv) = (
            "cmd".into(),
            vec!["/c".into(), "type".into(), abs.display().to_string()],
        );
        let out = self
            .invoker
            .run(
                FinSafeRunRequest {
                    program,
                    argv,
                    cwd: None,
                    env: vec![],
                    policy,
                    policy_name: name.into(),
                    timeout: Duration::from_secs(30),
                    max_output_bytes: 1_048_576,
                },
                cancel,
            )
            .await?;
        if out.exit_code != 0 {
            anyhow::bail!(
                "finsafe fs read denied or failed: {}",
                redact_bounded_text(&out.stderr)
            );
        }
        Ok((out.stdout.clone(), out))
    }

    pub fn attach_exec(
        &self,
        value: &mut Value,
        out: &RunOutputV1,
        resolved: &str,
        duration_ms: u64,
    ) {
        let exec = exec_meta_finsafe(
            duration_ms,
            resolved,
            out.wrapper_policy_digest.as_deref(),
            "finsafe",
            &self.selected_backend,
        );
        if let Some(obj) = value.as_object_mut() {
            obj.insert(
                "__fintether_exec".into(),
                serde_json::to_value(exec).unwrap_or(json!({})),
            );
        }
    }
}

#[cfg(all(test, unix))]
mod security_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tempfile::TempDir;
    use tokio::sync::watch;

    use crate::safe_fs::RootDir;

    fn finsafe_fake_bin() -> std::path::PathBuf {
        if let Ok(p) = std::env::var("CARGO_BIN_EXE_finsafe_fake") {
            let path = std::path::PathBuf::from(&p);
            assert!(
                path.is_file(),
                "CARGO_BIN_EXE_finsafe_fake points to missing file: {}",
                path.display()
            );
            return path;
        }
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| manifest.parent().expect("workspace").join("target"));
        let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
        let direct = target.join(&profile).join("finsafe_fake");
        if direct.is_file() {
            return direct;
        }
        let build_pkg = target
            .join(&profile)
            .join("build")
            .join("fintether-testkit");
        if let Ok(entries) = std::fs::read_dir(build_pkg) {
            for ent in entries.flatten() {
                let candidate = ent.path().join("out").join("finsafe_fake");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        panic!(
            "finsafe_fake binary required for security tests: \
             build with `cargo build -p fintether-testkit --bin finsafe_fake` \
             (CARGO_BIN_EXE_finsafe_fake unset)"
        );
    }

    fn open_fake_ctx(tmp: &TempDir, sandbox: &std::path::Path) -> FinSafeFsContext {
        let policy_dir = tmp.path().join("policy-dir");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::set_permissions(&policy_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bin = finsafe_fake_bin();
        FinSafeFsContext {
            invoker: Arc::new(crate::finsafe::ShellFinSafeInvoker::open(bin, policy_dir).unwrap()),
            roots: PolicyRoots::from_daemon_paths(
                sandbox.to_path_buf(),
                sandbox.to_path_buf(),
                tmp.path().join("data"),
                tmp.path().join("policies"),
            ),
            selected_backend: "finsafe".into(),
        }
    }

    #[tokio::test]
    async fn finsafe_write_inner_exit_surfaces_failure() {
        let tmp = TempDir::new().unwrap();
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&sandbox).unwrap();
        std::fs::create_dir_all(sandbox.join("dest.txt")).unwrap();
        let root = RootDir::open(&sandbox).unwrap();
        let ctx = open_fake_ctx(&tmp, &sandbox);
        let (_tx, cancel) = watch::channel(false);
        let err = ctx
            .write_file(&root, "dest.txt", "x", cancel)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("failed") || err.contains("denied") || err.contains("regular file"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn finsafe_list_inner_exit_surfaces_failure() {
        let tmp = TempDir::new().unwrap();
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&sandbox).unwrap();
        std::fs::write(sandbox.join("not-a-dir.txt"), b"x").unwrap();
        let root = RootDir::open(&sandbox).unwrap();
        let ctx = open_fake_ctx(&tmp, &sandbox);
        let (_tx, cancel) = watch::channel(false);
        let err = ctx
            .list_dir(&root, "not-a-dir.txt", cancel)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("failed")
                || err.contains("denied")
                || err.contains("Not a directory")
                || err.contains("not a directory"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn finsafe_stub_approved_write_persists_bytes() {
        let tmp = TempDir::new().unwrap();
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&sandbox).unwrap();
        let root = RootDir::open(&sandbox).unwrap();
        let ctx = open_fake_ctx(&tmp, &sandbox);
        let (_tx, cancel) = watch::channel(false);
        ctx.write_file(&root, "ok.txt", "finshield-write", cancel)
            .await
            .unwrap();
        let body = std::fs::read_to_string(sandbox.join("ok.txt")).unwrap();
        assert_eq!(body, "finshield-write");
    }

    #[tokio::test]
    async fn finsafe_write_predatory_tmp_symlink_does_not_escape() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("outside");
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&sandbox).unwrap();
        std::fs::write(outside.join("victim.txt"), b"untouched").unwrap();
        let root = RootDir::open(&sandbox).unwrap();
        std::os::unix::fs::symlink(outside.join("victim.txt"), sandbox.join("dest.txt")).unwrap();
        std::os::unix::fs::symlink(
            outside.join("pwned.txt"),
            sandbox.join("dest.fintether.tmp"),
        )
        .unwrap();
        let ctx = open_fake_ctx(&tmp, &sandbox);
        let (_tx, cancel) = watch::channel(false);
        let err = ctx
            .write_file(&root, "dest.txt", "owned", cancel)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("symlink") || err.contains("hardlink") || err.contains("denied"),
            "{err}"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("victim.txt")).unwrap(),
            "untouched"
        );
        assert!(!outside.join("pwned.txt").exists());
    }
}
