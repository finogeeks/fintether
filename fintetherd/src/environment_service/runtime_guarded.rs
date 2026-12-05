//! FinShield-backed runtime archive extract and interpreter self-tests.

use super::*;
use crate::declared_tools::{
    config::{ToolDecl, ToolKind},
    process::run_command_tool,
};
use async_trait::async_trait;
use fintether_runtime::{catalog, prepare_hooks::RuntimePrepareHooks};
use std::path::Path;
use tokio::sync::watch;

pub(super) struct GuardedRuntimePrepareHooks {
    service: Service,
    job_id: String,
    cancel: watch::Receiver<bool>,
    trace: execution_trace::SharedSubprocessTrace,
}

impl GuardedRuntimePrepareHooks {
    fn new(
        service: &Service,
        job_id: &str,
        cancel: watch::Receiver<bool>,
        trace: execution_trace::SharedSubprocessTrace,
    ) -> Self {
        Self {
            service: Service(service.0.clone()),
            job_id: job_id.into(),
            cancel,
            trace,
        }
    }

    async fn run_prep_command(
        &self,
        sandbox_root: &Path,
        program: &str,
        argv: Vec<String>,
        timeout_secs: u64,
    ) -> Result<crate::declared_tools::process::ExecResult> {
        let decl = ToolDecl {
            name: "runtime_prepare_step".into(),
            description: "Guarded runtime preparation subprocess".into(),
            kind: ToolKind::Command,
            intent: fintether_protocol::tool::ToolIntent::Read,
            long_running: false,
            command: program.into(),
            args_template: vec![],
            input_schema: serde_json::json!({}),
            cwd: Some(sandbox_root.to_string_lossy().into_owned()),
            env: vec![],
            timeout_secs,
            max_output_bytes: 1_048_576,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let isolation = self.service.admitted_isolation(&self.job_id)?;
        let ctx = self
            .service
            .run_command_context_for_snapshot(sandbox_root, false, isolation);
        let result = run_command_tool(&decl, argv, self.cancel.clone(), &ctx).await?;
        execution_trace::record_shared_command(
            &self.trace,
            &self.service,
            "runtime_prepare",
            &result,
        );
        ensure!(
            result.exit_code == 0 && !result.timed_out,
            "runtime prepare command failed (exit {}): {}",
            result.exit_code,
            crate::finsafe::redact_bounded_text(
                result
                    .value
                    .get("stderr")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
        );
        Ok(result)
    }
}

fn tar_program() -> &'static str {
    if cfg!(windows) {
        "tar.exe"
    } else {
        "tar"
    }
}

fn self_test_code(language: &str) -> &'static str {
    match language {
        "python" => "import sys,json,ssl,sqlite3,venv,platform; m=platform.machine().lower(); print(json.dumps({'version':platform.python_version(),'bits':64 if sys.maxsize>2**32 else 32,'arch':{'arm64':'aarch64','amd64':'x86_64'}.get(m,m)}))",
        "node" => "require('node:fs');require('node:crypto');console.log(JSON.stringify({version:process.versions.node,bits:process.arch==='x64'||process.arch==='arm64'?64:32,arch:({x64:'x86_64',arm64:'aarch64'})[process.arch]||process.arch}))",
        _ => "throw new Error('unsupported')",
    }
}

#[async_trait]
impl RuntimePrepareHooks for GuardedRuntimePrepareHooks {
    async fn extract_archive(
        &self,
        archive: &Path,
        dest: &Path,
        package: &catalog::Package,
    ) -> Result<()> {
        let sandbox = archive.parent().context("archive parent")?;
        private_subdir(dest)?;
        let archive_s = archive.to_string_lossy().into_owned();
        let dest_s = dest.to_string_lossy().into_owned();
        match package.archive.as_str() {
            "tar_gz" => {
                self.run_prep_command(
                    sandbox,
                    tar_program(),
                    vec!["-xzf".into(), archive_s, "-C".into(), dest_s],
                    600,
                )
                .await?;
            }
            "zip" if cfg!(windows) => {
                self.run_prep_command(
                    sandbox,
                    tar_program(),
                    vec!["-xf".into(), archive_s, "-C".into(), dest_s],
                    600,
                )
                .await?;
            }
            "zip" => {
                let unzip = if cfg!(windows) { "unzip.exe" } else { "unzip" };
                self.run_prep_command(
                    sandbox,
                    unzip,
                    vec!["-q".into(), archive_s, "-d".into(), dest_s],
                    600,
                )
                .await?;
            }
            other => anyhow::bail!("unsupported runtime archive format: {other}"),
        }
        let dest = dest.to_path_buf();
        let package = package.clone();
        tokio::task::spawn_blocking(move || {
            let exe = dest.join(&package.root).join(&package.executable);
            ensure!(exe.is_file(), "runtime package missing interpreter");
            ensure!(
                exe.canonicalize()?.starts_with(dest.canonicalize()?),
                "interpreter outside package"
            );
            ensure!(
                !fs::symlink_metadata(&dest)?.file_type().is_symlink(),
                "runtime extract root is a symlink"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(())
    }

    async fn run_self_test(&self, exe: &Path, package: &catalog::Package) -> Result<()> {
        // Guarded inspection must not start the interpreter in this process.
        if self.service.0.finsafe.is_none() {
            anyhow::bail!("managed_runtime_integrity_failed");
        }
        let sandbox = exe
            .parent()
            .and_then(|p| p.parent())
            .context("installation root")?;
        private_subdir(sandbox)?;
        let code = self_test_code(&package.language);
        let program = exe.to_string_lossy().into_owned();
        let argv = if package.language == "python" {
            vec!["-I".into(), "-c".into(), code.into()]
        } else {
            vec!["--eval".into(), code.into()]
        };
        let result = self.run_prep_command(sandbox, &program, argv, 30).await?;
        let stdout = result
            .value
            .get("stdout")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let version = fintether_runtime::parse_probe_stdout(&package.language, stdout.as_bytes())?;
        ensure!(
            version == package.version,
            "runtime version self-test mismatch"
        );
        Ok(())
    }
}

pub(super) fn inspection_hooks(
    service: &Service,
    job_id: &str,
    cancel: watch::Receiver<bool>,
    trace: execution_trace::SharedSubprocessTrace,
) -> GuardedRuntimePrepareHooks {
    GuardedRuntimePrepareHooks::new(service, job_id, cancel, trace)
}

pub(super) async fn prepare_runtime_guarded(
    service: &Service,
    job_id: &str,
    manager: &fintether_runtime::Manager,
    language: &str,
    archive: &Path,
    cancel: watch::Receiver<bool>,
    trace: execution_trace::SharedSubprocessTrace,
) -> Result<fintether_runtime::Environment> {
    ensure!(
        service.admitted_isolation(job_id)?.guarded,
        "guarded runtime only"
    );
    let hooks = GuardedRuntimePrepareHooks::new(service, job_id, cancel.clone(), trace);
    let mut signal = cancel;
    tokio::select! {
        result = manager.prepare_with_hooks(language, Some(archive), Some(&hooks)) => result,
        _ = super::project::cancelled(&mut signal) => anyhow::bail!("cancelled"),
    }
}
