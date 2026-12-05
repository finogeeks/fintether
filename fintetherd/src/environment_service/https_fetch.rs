//! Pinned HTTPS fetches for environment preparation (recipe wheels, runtime catalog).

use super::*;
use crate::declared_tools::{
    config::{ToolDecl, ToolKind},
    process::{run_command_tool, RunCommandContext},
};
use base64::Engine;
use reqwest::Url;
use sha2::{Digest, Sha256, Sha512};
use tokio::sync::watch;

const RECIPE_PACKAGE_HOSTS: &[&str] = &["files.pythonhosted.org", "registry.npmjs.org"];
const RUNTIME_PACKAGE_HOSTS: &[&str] = &["github.com", "nodejs.org"];

pub(super) const RECIPE_MAX_BYTES: u64 = 50_000_000;
pub(super) const RUNTIME_MAX_BYTES: u64 = 200_000_000;

pub(super) fn validate_recipe_package_url(url: &str) -> Result<Url> {
    validate_https_url(url, RECIPE_PACKAGE_HOSTS, false)
}

pub(super) fn validate_runtime_package_url(url: &str) -> Result<Url> {
    validate_https_url(url, RUNTIME_PACKAGE_HOSTS, true)
}

fn validate_https_url(url: &str, hosts: &[&str], allow_redirects: bool) -> Result<Url> {
    let parsed = Url::parse(url)?;
    ensure!(parsed.scheme() == "https", "package_source_denied");
    let host = parsed.host_str().context("package host")?;
    ensure!(
        hosts
            .iter()
            .any(|h| host == *h || host.ends_with(&format!(".{h}"))),
        "package_source_denied"
    );
    if !allow_redirects {
        ensure!(parsed.path() != "/", "package_source_denied");
    }
    Ok(parsed)
}

fn curl_program() -> &'static str {
    if cfg!(windows) {
        "curl.exe"
    } else {
        "curl"
    }
}

impl Service {
    pub(super) fn run_command_context_for_https_fetch(
        &self,
        sandbox_root: &Path,
        isolation: Isolation,
    ) -> RunCommandContext {
        let policy_roots = crate::finsafe::PolicyRoots {
            read_root: sandbox_root.to_path_buf(),
            sandbox_root: sandbox_root.to_path_buf(),
            data_dir: self.0.root.clone(),
            policy_dir: self.0.root.join("finsafe-policies"),
        };
        if isolation.guarded {
            RunCommandContext {
                finsafe: self.0.finsafe.clone(),
                policy_roots,
                finsafe_workspace_task: false,
                finsafe_environment_prep: false,
                finsafe_environment_https_fetch: true,
                finsafe_task_network: "none".into(),
            }
        } else {
            RunCommandContext::builtin(policy_roots)
        }
    }

    pub(super) async fn finsafe_https_download(
        &self,
        j: &Job,
        url: &str,
        path: &Path,
        sandbox_root: &Path,
        max_bytes: u64,
        max_redirects: u32,
        cancel: watch::Receiver<bool>,
        trace: &execution_trace::SharedSubprocessTrace,
    ) -> Result<()> {
        private_subdir(sandbox_root)?;
        if let Some(parent) = path.parent() {
            private_subdir(parent)?;
        }
        self.stage(j, "downloading_dependencies", None)?;
        let decl = ToolDecl {
            name: "environment_https_fetch".into(),
            description: "Pinned HTTPS fetch for environment preparation".into(),
            kind: ToolKind::Command,
            intent: fintether_protocol::tool::ToolIntent::Read,
            long_running: false,
            command: curl_program().into(),
            args_template: vec![],
            input_schema: serde_json::json!({}),
            cwd: Some(sandbox_root.to_string_lossy().into_owned()),
            env: vec![],
            timeout_secs: 300,
            max_output_bytes: 1_048_576,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let argv = vec![
            "-fsS".into(),
            "--proto".into(),
            "=https".into(),
            "--max-redirs".into(),
            max_redirects.to_string(),
            "--max-filesize".into(),
            max_bytes.to_string(),
            "-o".into(),
            path.to_string_lossy().into_owned(),
            url.into(),
        ];
        let isolation = self.admitted_isolation(&j.preparation_id)?;
        let ctx = self.run_command_context_for_https_fetch(sandbox_root, isolation);
        let result = run_command_tool(&decl, argv, cancel.clone(), &ctx).await?;
        execution_trace::record_shared_command(trace, self, "https_fetch", &result);
        ensure!(
            result.exit_code == 0 && !result.timed_out,
            "environment fetch failed (exit {}): {}",
            result.exit_code,
            result
                .value
                .get("stderr")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .chars()
                .take(800)
                .collect::<String>()
        );
        let meta = fs::metadata(path).context("fetch output")?;
        ensure!(meta.len() <= max_bytes, "package_too_large");
        Ok(())
    }

    pub(super) fn verify_downloaded_package(path: &Path, expected: &str, sri: bool) -> Result<()> {
        use std::io::Read;
        let mut f = fs::File::open(path)?;
        let mut h256 = Sha256::new();
        let mut h512 = Sha512::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h256.update(&buf[..n]);
            h512.update(&buf[..n]);
        }
        if sri {
            ensure!(
                expected
                    == format!(
                        "sha512-{}",
                        base64::engine::general_purpose::STANDARD.encode(h512.finalize())
                    ),
                "package_integrity_mismatch"
            );
        } else {
            ensure!(
                expected == hex::encode(h256.finalize()),
                "package_integrity_mismatch"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipe_urls_allow_only_pinned_hosts() {
        assert!(
            validate_recipe_package_url("https://files.pythonhosted.org/packages/x.whl").is_ok()
        );
        assert!(
            validate_recipe_package_url("https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz").is_ok()
        );
        assert!(validate_recipe_package_url("https://evil.example/x").is_err());
        assert!(validate_recipe_package_url("http://files.pythonhosted.org/x").is_err());
    }

    #[test]
    fn runtime_urls_allow_catalog_hosts() {
        assert!(validate_runtime_package_url(
            "https://github.com/astral-sh/python-build-standalone/releases/download/x/y.tar.gz"
        )
        .is_ok());
        assert!(validate_runtime_package_url(
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.gz"
        )
        .is_ok());
        assert!(validate_runtime_package_url("https://files.pythonhosted.org/x").is_err());
    }
}
