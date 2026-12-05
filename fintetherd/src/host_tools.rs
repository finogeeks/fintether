use async_trait::async_trait;
use fintether_agent::hosts::ToolProvider;
use fintether_protocol::tool::{ToolCallRequest, ToolDescriptor, ToolIntent};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::UNIX_EPOCH;
use tokio::sync::watch;

pub const EMPTY_FILE_SHA256: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub fn content_sha256_label(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn normalize_sha256_label(label: &str) -> String {
    label
        .strip_prefix("sha256:")
        .map(|hex| format!("sha256:{hex}"))
        .unwrap_or_else(|| format!("sha256:{label}"))
}

fn file_mtime_unix_ms(root: &crate::safe_fs::RootDir, rel: &str) -> Option<i64> {
    let path = root.display_path(rel).ok()?;
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    i64::try_from(modified.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

fn io_error_is_not_found(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NotFound
}

fn anyhow_is_not_found(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|e| e.downcast_ref::<std::io::Error>())
        .any(io_error_is_not_found)
}

fn existing_content_sha256(root: &crate::safe_fs::RootDir, rel: &str) -> anyhow::Result<String> {
    match crate::safe_fs::read_capped(root, rel) {
        Ok(content) => Ok(content_sha256_label(content.as_bytes())),
        Err(e) if io_error_is_not_found(&e) => Ok(EMPTY_FILE_SHA256.into()),
        Err(e) => Err(anyhow::anyhow!("{e}")),
    }
}

async fn existing_content_sha256_finsafe(
    fs: &crate::finsafe::FinSafeFsContext,
    root: &crate::safe_fs::RootDir,
    rel: &str,
    cancel: watch::Receiver<bool>,
) -> anyhow::Result<String> {
    match fs.read_file(root, rel, cancel).await {
        Ok((content, _out)) => Ok(content_sha256_label(content.as_bytes())),
        Err(e) if anyhow_is_not_found(&e) => Ok(EMPTY_FILE_SHA256.into()),
        Err(e) => Err(e),
    }
}

fn read_payload(root: &crate::safe_fs::RootDir, rel: &str, content: String) -> Value {
    let content_sha256 = content_sha256_label(content.as_bytes());
    json!({
        "path": rel,
        "content": content,
        "content_sha256": content_sha256,
        "content_version": content_sha256,
        "mtime_unix_ms": file_mtime_unix_ms(root, rel),
    })
}

pub struct HostToolProvider {
    pub read_root: crate::safe_fs::RootDir,
    pub sandbox_root: crate::safe_fs::RootDir,
    pub finsafe_fs: Option<std::sync::Arc<crate::finsafe::FinSafeFsContext>>,
    /// Device-selected execution backend label (`finsafe` when FinSafe FS wrapping is active).
    pub selected_backend: Option<String>,
}

pub struct HostApprovalDetail {
    pub provider: HostToolProvider,
}

impl HostToolProvider {
    pub fn approval_summary(
        &self,
        request: &fintether_protocol::tool::ToolCallRequest,
    ) -> Option<String> {
        let rel = request.arguments.get("path").and_then(|v| v.as_str())?;
        let resolved = match request.tool.as_str() {
            "fs_read" | "fs_list" => self.read_root.display_path(rel).ok(),
            "fs_write" | "fs_delete" => self.sandbox_root.display_path(rel).ok(),
            _ => return None,
        }?;
        let size = request
            .arguments
            .get("content")
            .and_then(|v| v.as_str())
            .map(|s| s.len())
            .or_else(|| {
                let root = match request.tool.as_str() {
                    "fs_read" => &self.read_root,
                    "fs_write" | "fs_delete" => &self.sandbox_root,
                    _ => return None,
                };
                crate::safe_fs::file_size(root, rel)
                    .ok()
                    .map(|n| n as usize)
            });
        let entry_count = if request.tool == "fs_delete" {
            crate::safe_fs::list_dir(&self.sandbox_root, rel)
                .ok()
                .map(|v| v.len().to_string())
        } else {
            None
        };
        Some(format!(
            "tool={} caller=call:{} target={} size={}{}",
            request.tool,
            request.call_id,
            resolved.display(),
            size.map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
            entry_count
                .map(|n| format!(" entries={n}"))
                .unwrap_or_default()
        ))
    }
}

impl fintether_agent::hosts::ApprovalDetail for HostApprovalDetail {
    fn approval_summary(
        &self,
        request: &fintether_protocol::tool::ToolCallRequest,
    ) -> Option<String> {
        self.provider.approval_summary(request)
    }
}

impl HostToolProvider {
    pub fn new(read_root: PathBuf, sandbox_root: PathBuf) -> anyhow::Result<Self> {
        Ok(Self {
            read_root: crate::safe_fs::RootDir::open(&read_root)?,
            sandbox_root: crate::safe_fs::RootDir::open(&sandbox_root)?,
            finsafe_fs: None,
            selected_backend: None,
        })
    }
}

#[async_trait]
impl ToolProvider for HostToolProvider {
    async fn list_tools(&self) -> anyhow::Result<Vec<ToolDescriptor>> {
        Ok(vec![
            ToolDescriptor {
                name: "surface_info".into(),
                description: "Host surface facts (hostname, OS, uptime)".into(),
                intent: ToolIntent::Read,
                input_schema: json!({}),
                long_running: false,
            },
            ToolDescriptor {
                name: "fs_list".into(),
                description: "List directory under read_root".into(),
                intent: ToolIntent::Read,
                input_schema: json!({
                    "type": "object",
                    "properties": { "path": { "type": "string", "default": "." } },
                }),
                long_running: false,
            },
            ToolDescriptor {
                name: "fs_read".into(),
                description: "Read small text file under read_root".into(),
                intent: ToolIntent::Read,
                input_schema: json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"],
                }),
                long_running: false,
            },
            ToolDescriptor {
                name: "fs_write".into(),
                description: "Write file in sandbox".into(),
                intent: ToolIntent::Write,
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" },
                    },
                    "required": ["path", "content"],
                }),
                long_running: false,
            },
            ToolDescriptor {
                name: "fs_delete".into(),
                description: "Delete file in sandbox".into(),
                intent: ToolIntent::Destructive,
                input_schema: json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"],
                }),
                long_running: false,
            },
        ])
    }

    async fn call_tool(
        &self,
        request: &ToolCallRequest,
        cancel: watch::Receiver<bool>,
    ) -> anyhow::Result<Value> {
        let started = std::time::Instant::now();
        match request.tool.as_str() {
            "surface_info" => {
                let mut val = json!({
                    "hostname": hostname::get()
                        .map(|h| h.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| "unknown".into()),
                    "os": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                    "uptime_secs": uptime_secs(),
                });
                if let Some(sel) = &self.selected_backend {
                    let exec = crate::finsafe::exec_meta_builtin(
                        sel,
                        started.elapsed().as_millis() as u64,
                    );
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert(
                            "__fintether_exec".into(),
                            serde_json::to_value(exec).unwrap_or(json!({})),
                        );
                    }
                }
                return Ok(val);
            }
            "fs_list" => {
                let rel = request
                    .arguments
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or(".");
                crate::safe_fs::normalize_relative(rel).map_err(|e| anyhow::anyhow!("{e}"))?;
                if let Some(fs) = &self.finsafe_fs {
                    let (names, out) = fs.list_dir(&self.read_root, rel, cancel).await?;
                    let mut val = json!({ "path": rel, "entries": names });
                    fs.attach_exec(
                        &mut val,
                        &out,
                        &format!("fs_list {rel}"),
                        started.elapsed().as_millis() as u64,
                    );
                    return Ok(val);
                }
                let names = crate::safe_fs::list_dir(&self.read_root, rel)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(json!({ "path": rel, "entries": names }))
            }
            "fs_read" => {
                let rel = request
                    .arguments
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("path required"))?;
                crate::safe_fs::normalize_relative(rel).map_err(|e| anyhow::anyhow!("{e}"))?;
                if let Some(fs) = &self.finsafe_fs {
                    let (content, out) = fs.read_file(&self.read_root, rel, cancel).await?;
                    let mut val = read_payload(&self.read_root, rel, content);
                    fs.attach_exec(
                        &mut val,
                        &out,
                        &format!("fs_read {rel}"),
                        started.elapsed().as_millis() as u64,
                    );
                    return Ok(val);
                }
                let content = crate::safe_fs::read_capped(&self.read_root, rel)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(read_payload(&self.read_root, rel, content))
            }
            "fs_write" => {
                let rel = request
                    .arguments
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("path required"))?;
                let content = request
                    .arguments
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                crate::safe_fs::normalize_relative(rel).map_err(|e| anyhow::anyhow!("{e}"))?;
                if let Some(expected) = request
                    .arguments
                    .get("expected_content_sha256")
                    .and_then(|v| v.as_str())
                {
                    let actual = if let Some(fs) = &self.finsafe_fs {
                        existing_content_sha256_finsafe(fs, &self.sandbox_root, rel, cancel.clone())
                            .await?
                    } else {
                        existing_content_sha256(&self.sandbox_root, rel)?
                    };
                    if actual != normalize_sha256_label(expected) {
                        anyhow::bail!("content_stale");
                    }
                }
                if let Some(fs) = &self.finsafe_fs {
                    let out = fs
                        .write_file(&self.sandbox_root, rel, content, cancel)
                        .await?;
                    let mut val = json!({ "path": rel, "bytes": content.len() });
                    fs.attach_exec(
                        &mut val,
                        &out,
                        &format!("fs_write {rel}"),
                        started.elapsed().as_millis() as u64,
                    );
                    return Ok(val);
                }
                crate::safe_fs::write_nofollow(&self.sandbox_root, rel, content.as_bytes())
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(json!({ "path": rel, "bytes": content.len() }))
            }
            "fs_delete" => {
                let rel = request
                    .arguments
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("path required"))?;
                let trimmed = rel.trim();
                if trimmed.is_empty() || trimmed == "." || trimmed == "/" {
                    anyhow::bail!("refusing to delete sandbox root");
                }
                let norm =
                    crate::safe_fs::normalize_relative(rel).map_err(|e| anyhow::anyhow!("{e}"))?;
                if norm.as_os_str().is_empty() {
                    anyhow::bail!("refusing to delete sandbox root");
                }
                if let Some(fs) = &self.finsafe_fs {
                    let out = fs.delete_path(&self.sandbox_root, rel, cancel).await?;
                    let mut val = json!({ "path": rel, "deleted": true });
                    fs.attach_exec(
                        &mut val,
                        &out,
                        &format!("fs_delete {rel}"),
                        started.elapsed().as_millis() as u64,
                    );
                    return Ok(val);
                }
                crate::safe_fs::delete_path(&self.sandbox_root, rel)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(json!({ "path": rel, "deleted": true }))
            }
            other => anyhow::bail!("unknown tool {other}"),
        }
    }
}

fn uptime_secs() -> u64 {
    #[cfg(unix)]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/uptime") {
            if let Some(sec) = text.split_whitespace().next() {
                if let Ok(f) = sec.parse::<f64>() {
                    return f as u64;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::sync::watch;

    #[test]
    fn normalize_dot_existing_file() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let root = crate::safe_fs::RootDir::open(tmp.path())?;
        std::fs::write(tmp.path().join("f.txt"), "hi")?;
        let content = crate::safe_fs::read_capped(&root, "f.txt")?;
        assert_eq!(content, "hi");
        Ok(())
    }

    #[test]
    fn normalize_named_relative() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let read_root = tmp.path().join("read_root");
        std::fs::create_dir_all(&read_root)?;
        let root = crate::safe_fs::RootDir::open(&read_root)?;
        std::fs::write(read_root.join("a.txt"), "abc")?;
        let content = crate::safe_fs::read_capped(&root, "a.txt")?;
        assert_eq!(content, "abc");
        Ok(())
    }

    #[test]
    fn read_under_absolute_root_path() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let abs = std::fs::canonicalize(tmp.path())?;
        let root = crate::safe_fs::RootDir::open(&abs)?;
        std::fs::write(abs.join("x.txt"), "abs")?;
        let content = crate::safe_fs::read_capped(&root, "x.txt")?;
        assert_eq!(content, "abs");
        Ok(())
    }

    #[test]
    fn write_new_nested_under_root() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let sandbox = tmp.path().join("sandbox");
        let root = crate::safe_fs::RootDir::open(&sandbox)?;
        crate::safe_fs::write_nofollow(&root, "new/nested.txt", b"nested")?;
        assert!(sandbox.join("new/nested.txt").exists());
        Ok(())
    }

    #[test]
    fn normalize_rejects_parent_escape() {
        let err = crate::safe_fs::normalize_relative("../escape.txt").unwrap_err();
        assert!(err.to_string().contains("escapes root"));
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn fs_write_rejects_dangling_symlink() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let outside = tmp.path().join("outside");
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&outside)?;
        std::fs::create_dir_all(&sandbox)?;
        std::os::unix::fs::symlink(outside.join("pwned.txt"), sandbox.join("evil"))?;
        let provider = HostToolProvider::new(sandbox.clone(), sandbox)?;
        let req = fintether_protocol::tool::ToolCallRequest {
            call_id: "s2".into(),
            tool: "fs_write".into(),
            arguments: json!({ "path": "evil", "content": "owned" }),
            intent: fintether_protocol::tool::ToolIntent::Write,
            deadline_unix_ms: None,
            tenant: None,
            caller_user_id: None,
            report_task_on_deny: false,
        };
        let (_tx, cancel) = watch::channel(false);
        let err = provider.call_tool(&req, cancel).await.unwrap_err();
        assert!(err.to_string().contains("symlink") || err.to_string().contains("outside"));
        assert!(!outside.join("pwned.txt").exists());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn fs_read_rejects_fifo() -> anyhow::Result<()> {
        use std::os::unix::fs::FileTypeExt;
        let tmp = TempDir::new()?;
        let root_dir = tmp.path().join("root");
        std::fs::create_dir_all(&root_dir)?;
        let root = crate::safe_fs::RootDir::open(&root_dir)?;
        let fifo = root_dir.join("pipe");
        std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(fifo.metadata()?.file_type().is_fifo());
        let err = crate::safe_fs::read_capped(&root, "pipe").unwrap_err();
        assert!(
            err.to_string().contains("not a regular file")
                || err.to_string().contains("symlink")
                || err.to_string().contains("special file"),
            "{err}"
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn read_rejects_symlink_escape() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let root_dir = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root_dir)?;
        std::fs::create_dir_all(&outside)?;
        std::fs::write(outside.join("secret"), "nope")?;
        std::os::unix::fs::symlink(outside.as_path(), root_dir.join("link"))?;
        let root = crate::safe_fs::RootDir::open(&root_dir)?;
        let err = crate::safe_fs::read_capped(&root, "link/secret").unwrap_err();
        assert!(
            err.to_string().contains("symlink")
                || err.to_string().contains("not a directory")
                || err.to_string().contains("Not a directory"),
            "{err}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn fs_read_returns_content_sha256_and_updates_after_local_edit() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let read_root = tmp.path().join("read");
        std::fs::create_dir_all(&read_root)?;
        std::fs::write(read_root.join("fixture.txt"), "version-a")?;
        let provider = HostToolProvider::new(read_root.clone(), read_root.clone())?;
        let req = fintether_protocol::tool::ToolCallRequest {
            call_id: uuid::Uuid::new_v4().to_string(),
            tool: "fs_read".into(),
            arguments: json!({ "path": "fixture.txt" }),
            intent: fintether_protocol::tool::ToolIntent::Read,
            deadline_unix_ms: None,
            tenant: None,
            caller_user_id: None,
            report_task_on_deny: false,
        };
        let (_tx, cancel) = watch::channel(false);
        let first = provider.call_tool(&req, cancel.clone()).await?;
        let hash_a = first["content_sha256"].as_str().unwrap();
        assert_eq!(first["content"], "version-a");
        std::fs::write(read_root.join("fixture.txt"), "version-b")?;
        let second = provider.call_tool(&req, cancel).await?;
        let hash_b = second["content_sha256"].as_str().unwrap();
        assert_eq!(second["content"], "version-b");
        assert_ne!(hash_a, hash_b);
        Ok(())
    }

    #[tokio::test]
    async fn fs_write_rejects_stale_expected_content_sha256() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let sandbox = tmp.path().join("write");
        std::fs::create_dir_all(&sandbox)?;
        std::fs::write(sandbox.join("draft.txt"), "current")?;
        let provider = HostToolProvider::new(sandbox.clone(), sandbox.clone())?;
        let req = fintether_protocol::tool::ToolCallRequest {
            call_id: uuid::Uuid::new_v4().to_string(),
            tool: "fs_write".into(),
            arguments: json!({
                "path": "draft.txt",
                "content": "next",
                "expected_content_sha256": EMPTY_FILE_SHA256,
            }),
            intent: fintether_protocol::tool::ToolIntent::Write,
            deadline_unix_ms: None,
            tenant: None,
            caller_user_id: None,
            report_task_on_deny: false,
        };
        let (_tx, cancel) = watch::channel(false);
        let err = provider.call_tool(&req, cancel).await.unwrap_err();
        assert!(err.to_string().contains("content_stale"));
        assert_eq!(
            std::fs::read_to_string(sandbox.join("draft.txt"))?,
            "current"
        );
        Ok(())
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn fs_write_precheck_non_not_found_does_not_treat_as_absent() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new()?;
        let sandbox = tmp.path().join("write");
        std::fs::create_dir_all(&sandbox)?;
        let path = sandbox.join("secret.txt");
        std::fs::write(&path, "current")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))?;
        let provider = HostToolProvider::new(sandbox.clone(), sandbox.clone())?;
        let req = fintether_protocol::tool::ToolCallRequest {
            call_id: uuid::Uuid::new_v4().to_string(),
            tool: "fs_write".into(),
            arguments: json!({
                "path": "secret.txt",
                "content": "next",
                "expected_content_sha256": EMPTY_FILE_SHA256,
            }),
            intent: fintether_protocol::tool::ToolIntent::Write,
            deadline_unix_ms: None,
            tenant: None,
            caller_user_id: None,
            report_task_on_deny: false,
        };
        let (_tx, cancel) = watch::channel(false);
        let err = provider.call_tool(&req, cancel).await.unwrap_err();
        assert!(!err.to_string().contains("content_stale"), "{err}");
        Ok(())
    }

    #[cfg(unix)]
    mod finsafe_precheck_tests {
        use super::*;
        use async_trait::async_trait;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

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
            panic!(
                "finsafe_fake binary required: \
                 cargo build -p fintether-testkit --bin finsafe_fake"
            );
        }

        struct CountingInvoker {
            inner: Arc<dyn crate::finsafe::FinSafeInvoker>,
            fs_read_runs: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl crate::finsafe::FinSafeInvoker for CountingInvoker {
            async fn run(
                &self,
                req: crate::finsafe::FinSafeRunRequest,
                cancel: watch::Receiver<bool>,
            ) -> anyhow::Result<crate::finsafe::RunOutputV1> {
                if req.policy_name == "fs-read" {
                    self.fs_read_runs.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.run(req, cancel).await
            }

            async fn spawn_stdio(
                &self,
                req: crate::finsafe::FinSafeRunRequest,
            ) -> anyhow::Result<crate::finsafe::FinSafeStdioChild> {
                self.inner.spawn_stdio(req).await
            }
        }

        impl crate::finsafe::FinSafePolicyMaterializer for CountingInvoker {
            fn materialize_policy(
                &self,
                req: &crate::finsafe::FinSafeRunRequest,
            ) -> anyhow::Result<(std::path::PathBuf, String)> {
                self.inner.materialize_policy(req)
            }
        }

        fn host_with_fake_finsafe(
            tmp: &TempDir,
            sandbox: &std::path::Path,
        ) -> (HostToolProvider, Arc<AtomicUsize>) {
            let policy_dir = tmp.path().join("policy-dir");
            std::fs::create_dir_all(&policy_dir).unwrap();
            std::fs::set_permissions(&policy_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let bin = finsafe_fake_bin();
            assert!(
                bin.is_file(),
                "build finsafe_fake: cargo build -p fintether-testkit --bin finsafe_fake"
            );
            let inner =
                Arc::new(crate::finsafe::ShellFinSafeInvoker::open(bin, policy_dir).unwrap());
            let fs_read_runs = Arc::new(AtomicUsize::new(0));
            let invoker = Arc::new(CountingInvoker {
                inner,
                fs_read_runs: fs_read_runs.clone(),
            });
            let roots = crate::finsafe::PolicyRoots::from_daemon_paths(
                sandbox.to_path_buf(),
                sandbox.to_path_buf(),
                tmp.path().join("data"),
                tmp.path().join("policies"),
            );
            let mut host =
                HostToolProvider::new(sandbox.to_path_buf(), sandbox.to_path_buf()).unwrap();
            host.selected_backend = Some("finsafe".into());
            host.finsafe_fs = Some(Arc::new(crate::finsafe::FinSafeFsContext {
                invoker,
                roots,
                selected_backend: "finsafe".into(),
            }));
            (host, fs_read_runs)
        }

        #[tokio::test]
        async fn fs_write_precheck_with_finsafe_routes_read_through_invoker() -> anyhow::Result<()>
        {
            let tmp = TempDir::new()?;
            let sandbox = tmp.path().join("sandbox");
            std::fs::create_dir_all(&sandbox)?;
            std::fs::write(sandbox.join("draft.txt"), "current")?;
            let (provider, fs_read_runs) = host_with_fake_finsafe(&tmp, &sandbox);
            let req = fintether_protocol::tool::ToolCallRequest {
                call_id: uuid::Uuid::new_v4().to_string(),
                tool: "fs_write".into(),
                arguments: json!({
                    "path": "draft.txt",
                    "content": "next",
                    "expected_content_sha256": EMPTY_FILE_SHA256,
                }),
                intent: fintether_protocol::tool::ToolIntent::Write,
                deadline_unix_ms: None,
                tenant: None,
                caller_user_id: None,
                report_task_on_deny: false,
            };
            let (_tx, cancel) = watch::channel(false);
            let err = match provider.call_tool(&req, cancel).await {
                Err(e) => e,
                Ok(v) => panic!("expected stale write to fail, got Ok: {v:?}"),
            };
            assert!(
                err.to_string().contains("content_stale"),
                "unexpected error: {err}"
            );
            assert!(
                fs_read_runs.load(Ordering::SeqCst) >= 1,
                "expected fs-read invoker run during precheck"
            );
            assert_eq!(
                std::fs::read_to_string(sandbox.join("draft.txt"))?,
                "current"
            );
            Ok(())
        }

        #[tokio::test]
        async fn fs_write_precheck_finsafe_absent_file_matches_empty_digest() -> anyhow::Result<()>
        {
            let tmp = TempDir::new()?;
            let sandbox = tmp.path().join("sandbox");
            std::fs::create_dir_all(&sandbox)?;
            let (provider, fs_read_runs) = host_with_fake_finsafe(&tmp, &sandbox);
            let req = fintether_protocol::tool::ToolCallRequest {
                call_id: uuid::Uuid::new_v4().to_string(),
                tool: "fs_write".into(),
                arguments: json!({
                    "path": "new-file.txt",
                    "content": "created",
                    "expected_content_sha256": EMPTY_FILE_SHA256,
                }),
                intent: fintether_protocol::tool::ToolIntent::Write,
                deadline_unix_ms: None,
                tenant: None,
                caller_user_id: None,
                report_task_on_deny: false,
            };
            let (_tx, cancel) = watch::channel(false);
            let out = provider.call_tool(&req, cancel).await?;
            assert_eq!(out["path"], "new-file.txt");
            assert_eq!(
                fs_read_runs.load(Ordering::SeqCst),
                0,
                "missing files should fail at file_size without invoking finsafe read"
            );
            assert_eq!(
                std::fs::read_to_string(sandbox.join("new-file.txt"))?,
                "created"
            );
            Ok(())
        }

        #[tokio::test]
        async fn fs_write_precheck_finsafe_non_not_found_not_treated_as_absent(
        ) -> anyhow::Result<()> {
            let tmp = TempDir::new()?;
            let sandbox = tmp.path().join("sandbox");
            std::fs::create_dir_all(&sandbox)?;
            let path = sandbox.join("secret.txt");
            std::fs::write(&path, "current")?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))?;
            let (provider, _) = host_with_fake_finsafe(&tmp, &sandbox);
            let req = fintether_protocol::tool::ToolCallRequest {
                call_id: uuid::Uuid::new_v4().to_string(),
                tool: "fs_write".into(),
                arguments: json!({
                    "path": "secret.txt",
                    "content": "next",
                    "expected_content_sha256": EMPTY_FILE_SHA256,
                }),
                intent: fintether_protocol::tool::ToolIntent::Write,
                deadline_unix_ms: None,
                tenant: None,
                caller_user_id: None,
                report_task_on_deny: false,
            };
            let (_tx, cancel) = watch::channel(false);
            let err = provider.call_tool(&req, cancel).await.unwrap_err();
            assert!(!err.to_string().contains("content_stale"), "{err}");
            Ok(())
        }
    }
}
