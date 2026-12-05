use super::*;
use crate::declared_tools::{
    config::{EnvPair, ToolDecl, ToolKind},
    process::run_command_tool,
};
use base64::Engine;
use sha2::{Digest, Sha256, Sha512};

impl Service {
    pub(super) async fn prepare(
        &self,
        j: &Job,
        plan: &Plan,
        cancel: watch::Receiver<bool>,
    ) -> Result<(String, Value)> {
        let subprocess_trace = execution_trace::shared_subprocess_trace();
        self.stage(
            j,
            "preparing_runtime",
            Some("Downloading/verifying the pinned native runtime"),
        )?;
        let manager = fintether_runtime::Manager::new(&self.0.root)?;
        let language = recipes::language(&plan.recipe_id)?;
        let mut signal = cancel.clone();
        let runtime_gate = &self.0.runtime_jobs[if language == "python" { 0 } else { 1 }];
        let runtime_guard = tokio::select! {g=runtime_gate.lock()=>g,_=cancelled(&mut signal)=>anyhow::bail!("cancelled")};
        let runtime = if self.admitted_isolation(&j.preparation_id)?.guarded {
            let package = fintether_runtime::catalog::host_package(language)?;
            let runtime_root = self.0.root.join("runtimes");
            fs::create_dir_all(&runtime_root)?;
            let fetch_staging = tempfile::Builder::new()
                .prefix(".runtime-fetch-")
                .tempdir_in(&runtime_root)?;
            let archive = fetch_staging.path().join("download");
            https_fetch::validate_runtime_package_url(&package.url)?;
            self.finsafe_https_download(
                j,
                &package.url,
                &archive,
                fetch_staging.path(),
                https_fetch::RUNTIME_MAX_BYTES,
                5,
                cancel.clone(),
                &subprocess_trace,
            )
            .await?;
            Self::verify_downloaded_package(&archive, &package.sha256, false)?;
            if let Ok(mut guard) = subprocess_trace.lock() {
                guard.record_daemon_phase(self, "runtime_package_integrity", "sha256 verified");
            }
            runtime_guarded::prepare_runtime_guarded(
                self,
                &j.preparation_id,
                &manager,
                language,
                &archive,
                cancel.clone(),
                subprocess_trace.clone(),
            )
            .await?
        } else {
            tokio::select! {
                result = manager.prepare(language, None) => result?,
                _ = cancelled(&mut signal) => anyhow::bail!("cancelled"),
            }
        };
        drop(runtime_guard);
        ensure!(!*cancel.borrow(), "cancelled");
        let id = digest(&(
            &plan.binding,
            &plan.workspace_id,
            &plan.recipe_id,
            &plan.recipe_version,
            &plan.runtime,
            &plan.lock_digest,
            "snapshot-v1",
        ));
        let final_dir = self.0.root.join("snapshots").join(&id);
        let snapshot_gate = self
            .0
            .snapshot_jobs
            .lock()
            .entry(id.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let _snapshot_guard = tokio::select! {g=snapshot_gate.lock()=>g,_=cancelled(&mut signal)=>anyhow::bail!("cancelled")};
        if final_dir.exists() && !final_dir.join("verified.json").exists() {
            fs::remove_dir_all(&final_dir)?;
        }

        if final_dir.exists() {
            let saved: Value = read_json(&final_dir.join("verified.json"))
                .context("snapshot_incomplete_or_interrupted")?;
            ensure!(
                saved["environment_id"] == id
                    && saved["binding"] == serde_json::to_value(&plan.binding)?
                    && saved["lock_digest"] == plan.lock_digest,
                "snapshot_mismatch"
            );
            self.stage(
                j,
                "verifying",
                Some("Revalidating the existing workspace environment"),
            )?;
            let verification = self
                .probe_project(
                    j,
                    plan,
                    &runtime.executable,
                    &final_dir,
                    cancel.clone(),
                    &subprocess_trace,
                )
                .await?;
            return Ok((id, verification));
        }
        let staging = tempfile::Builder::new()
            .prefix(".prepare-")
            .tempdir_in(self.0.root.join("snapshots"))?;
        let root = staging.path();
        private_subdir(&root.join("tmp"))?;
        self.stage(
            j,
            "installing",
            Some("Installing the frozen project dependencies; package hooks disabled"),
        )?;
        if plan.recipe_id == "python-pptx" {
            let wheels = root.join("wheels");
            private_subdir(&wheels)?;
            for file in recipes::wheels()? {
                let name = file["filename"].as_str().context("wheel name")?;
                let path = wheels.join(name);
                self.download(
                    j,
                    file["url"].as_str().unwrap(),
                    &path,
                    file["sha256"].as_str().unwrap(),
                    false,
                    cancel.clone(),
                    &subprocess_trace,
                )
                .await?;
            }
            fs::write(root.join("requirements.txt"), recipes::PY_REQUIREMENTS)?;
            self.stage(
                j,
                "installing",
                Some(
                    "Creating the isolated Python environment and installing verified local wheels",
                ),
            )?;
            self.command(
                j,
                &runtime.executable,
                vec![
                    "-I".into(),
                    "-m".into(),
                    "venv".into(),
                    root.join("venv").to_string_lossy().into_owned(),
                ],
                root,
                cancel.clone(),
                &subprocess_trace,
            )
            .await?;
            let python = venv_python(root);
            self.command(
                j,
                &python,
                vec![
                    "-I".into(),
                    "-m".into(),
                    "pip".into(),
                    "--isolated".into(),
                    "--disable-pip-version-check".into(),
                    "install".into(),
                    "--no-input".into(),
                    "--no-index".into(),
                    "--find-links".into(),
                    wheels.to_string_lossy().into_owned(),
                    "--require-hashes".into(),
                    "--only-binary=:all:".into(),
                    "--no-deps".into(),
                    "--no-cache-dir".into(),
                    "-r".into(),
                    root.join("requirements.txt").to_string_lossy().into_owned(),
                ],
                root,
                cancel.clone(),
                &subprocess_trace,
            )
            .await?;
            fs::remove_dir_all(wheels)?;
        } else if plan.recipe_id == "node-pptx" {
            fs::write(root.join("package.json"), recipes::NODE_PACKAGE)?;
            fs::write(root.join("package-lock.json"), recipes::NODE_LOCK)?;
            fs::write(root.join("empty.npmrc"), "")?;
            let packages = recipes::packages(&plan.recipe_id)?;
            let cache = root.join("npm-cache");
            for (i, pkg) in packages.as_array().unwrap().iter().enumerate() {
                let file = root.join(format!("package-{i}.tgz"));
                self.download(
                    j,
                    pkg["url"].as_str().context("package source")?,
                    &file,
                    pkg["integrity"].as_str().context("package integrity")?,
                    true,
                    cancel.clone(),
                    &subprocess_trace,
                )
                .await?;
                self.npm(
                    j,
                    &runtime.executable,
                    vec![
                        "cache".into(),
                        "add".into(),
                        file.to_string_lossy().into_owned(),
                    ],
                    root,
                    &cache,
                    cancel.clone(),
                    &subprocess_trace,
                )
                .await?;
                fs::remove_file(file)?;
            }
            self.stage(
                j,
                "installing",
                Some("Installing the frozen Node project from the verified offline cache"),
            )?;
            self.npm(
                j,
                &runtime.executable,
                vec!["ci".into()],
                root,
                &cache,
                cancel.clone(),
                &subprocess_trace,
            )
            .await?;
            if cache.exists() {
                fs::remove_dir_all(cache)?;
            }
        }
        self.stage(j,"verifying",Some("Executing runtime/dependency probes and validating a generated PPTX where requested"))?;
        self.probe_project(
            j,
            plan,
            &runtime.executable,
            root,
            cancel.clone(),
            &subprocess_trace,
        )
        .await?;
        ensure!(!*cancel.borrow(), "cancelled");
        fs::rename(root, &final_dir)?;
        // Verify relocation before publishing a receipt or a ready environment.
        match self
            .probe_project(
                j,
                plan,
                &runtime.executable,
                &final_dir,
                cancel.clone(),
                &subprocess_trace,
            )
            .await
        {
            Ok(verification) => {
                ensure!(!*cancel.borrow(), "cancelled");
                write_json(
                    &self.0.root.join("tmp"),
                    &final_dir.join("verified.json"),
                    &json!({"environment_id":id,"binding":plan.binding,"recipe_id":plan.recipe_id,"runtime":plan.runtime,"lock_digest":plan.lock_digest,"verification":verification,"verified_at":now_ms()}),
                )?;
                Ok((id, verification))
            }
            Err(e) => {
                let _ = fs::remove_dir_all(&final_dir);
                Err(e)
            }
        }
    }
    async fn npm(
        &self,
        j: &Job,
        node: &Path,
        mut args: Vec<String>,
        root: &Path,
        cache: &Path,
        cancel: watch::Receiver<bool>,
        trace: &execution_trace::SharedSubprocessTrace,
    ) -> Result<()> {
        args.extend([
            "--offline".into(),
            "--ignore-scripts".into(),
            "--no-audit".into(),
            "--no-fund".into(),
            "--cache".into(),
            cache.to_string_lossy().into_owned(),
            "--userconfig".into(),
            root.join("empty.npmrc").to_string_lossy().into_owned(),
            "--globalconfig".into(),
            root.join("empty-global.npmrc")
                .to_string_lossy()
                .into_owned(),
        ]);
        let mut all = vec![npm_cli(node).to_string_lossy().into_owned()];
        all.extend(args);
        self.command(j, node, all, root, cancel, trace).await
    }
    async fn probe_project(
        &self,
        j: &Job,
        plan: &Plan,
        runtime: &Path,
        root: &Path,
        cancel: watch::Receiver<bool>,
        trace: &execution_trace::SharedSubprocessTrace,
    ) -> Result<Value> {
        ensure!(!*cancel.borrow(), "cancelled");
        let language = recipes::language(&plan.recipe_id)?;
        let (executable,args)=match plan.recipe_id.as_str(){
            "python-pptx" => (venv_python(root),vec!["-I".into(),"-c".into(),"from pptx import Presentation; import PIL,lxml,xlsxwriter,typing_extensions; p=Presentation(); p.slides.add_slide(p.slide_layouts[6]); p.save('fintether-probe.pptx')".into()]),
            "node-pptx" => (runtime.to_path_buf(),vec!["--eval".into(),"const P=require('pptxgenjs');const p=new P();p.addSlide();p.writeFile({fileName:'fintether-probe.pptx'}).catch(e=>{console.error(e);process.exitCode=1});".into()]),
            "python" => (runtime.to_path_buf(),vec!["-I".into(),"-c".into(),"import ssl,sqlite3,json;print('runtime verified')".into()]),
            "node" => (runtime.to_path_buf(),vec!["--eval".into(),"require('node:crypto');console.log('runtime verified')".into()]),
            _=>anyhow::bail!("unsupported_recipe"),
        };
        self.command(j, &executable, args, root, cancel, trace)
            .await?;
        let proof = if plan.recipe_id.ends_with("-pptx") {
            let path = root.join("fintether-probe.pptx");
            let bytes = fs::read(&path)?;
            ensure!(bytes.len() <= 1_000_000, "probe artifact too large");
            let mut zip = zip::ZipArchive::new(std::io::Cursor::new(&bytes))?;
            zip.by_name("[Content_Types].xml").context("invalid PPTX")?;
            zip.by_name("ppt/presentation.xml")
                .context("invalid PPTX")?;
            let sha = hex::encode(Sha256::digest(&bytes));
            fs::remove_file(path)?;
            json!({"media_type":"application/vnd.openxmlformats-officedocument.presentationml.presentation","bytes":bytes.len(),"sha256":sha})
        } else {
            Value::Null
        };
        let verification = json!({"recipe_id":plan.recipe_id,"language":language,"runtime_version":plan.runtime["version"],"dependency_lock_digest":plan.lock_digest,"presentation_generation":plan.recipe_id.ends_with("-pptx"),"rendering":false,"artifact_probe":proof,"protection":self.protection_label()});
        // Account-permission replies already carry logs. The subprocess trace is
        // the guarded-mode record and must stay inside the 10_000-byte device reply.
        if self.guarded_workspace_runs() {
            Ok(execution_trace::finalize_verification(trace, verification))
        } else {
            Ok(verification)
        }
    }
    async fn command(
        &self,
        j: &Job,
        exe: &Path,
        args: Vec<String>,
        root: &Path,
        cancel: watch::Receiver<bool>,
        trace: &execution_trace::SharedSubprocessTrace,
    ) -> Result<()> {
        ensure!(!*cancel.borrow(), "cancelled");
        #[allow(unused_mut)]
        let mut env = vec![
            EnvPair {
                key: "PATH".into(),
                value: exe.parent().unwrap().to_string_lossy().into_owned(),
            },
            EnvPair {
                key: "TMPDIR".into(),
                value: root.join("tmp").to_string_lossy().into_owned(),
            },
            EnvPair {
                key: "TEMP".into(),
                value: root.join("tmp").to_string_lossy().into_owned(),
            },
            EnvPair {
                key: "TMP".into(),
                value: root.join("tmp").to_string_lossy().into_owned(),
            },
        ];
        #[cfg(windows)]
        if let Some(s) = std::env::var_os("SystemRoot") {
            env.push(EnvPair {
                key: "SystemRoot".into(),
                value: s.to_string_lossy().into_owned(),
            });
        }
        let decl = ToolDecl {
            name: "environment_internal".into(),
            description: "Frozen environment recipe step".into(),
            kind: ToolKind::Command,
            intent: fintether_protocol::tool::ToolIntent::Write,
            long_running: false,
            command: exe.to_string_lossy().into_owned(),
            args_template: vec![],
            input_schema: json!({}),
            cwd: Some(root.to_string_lossy().into_owned()),
            env,
            timeout_secs: 300,
            max_output_bytes: 8192,
            max_concurrency: 1,
            include_tools: vec![],
            exclude_tools: vec![],
        };
        let isolation = self.admitted_isolation(&j.preparation_id)?;
        let ctx = self.run_command_context_for_snapshot(root, false, isolation);
        let result = run_command_tool(&decl, args, cancel.clone(), &ctx).await?;
        execution_trace::record_shared_command(trace, self, "recipe_command", &result);
        let out = format!(
            "{}{}",
            result.value["stdout"].as_str().unwrap_or(""),
            result.value["stderr"].as_str().unwrap_or("")
        );
        if !out.is_empty() {
            self.stage(
                j,
                &self.load_job(&j.binding, &j.preparation_id)?.stage,
                Some(&out),
            )?;
        }
        ensure!(!*cancel.borrow(), "cancelled");
        ensure!(
            result.exit_code == 0 && !result.timed_out,
            "environment command failed (exit {}): {}",
            result.exit_code,
            out.chars().take(1200).collect::<String>()
        );
        Ok(())
    }
    async fn download(
        &self,
        j: &Job,
        url: &str,
        path: &Path,
        expected: &str,
        sri: bool,
        cancel: watch::Receiver<bool>,
        trace: &execution_trace::SharedSubprocessTrace,
    ) -> Result<()> {
        https_fetch::validate_recipe_package_url(url)?;
        let sandbox = path.parent().context("download destination parent")?;
        if self.admitted_isolation(&j.preparation_id)?.guarded {
            self.finsafe_https_download(
                j,
                url,
                path,
                sandbox,
                https_fetch::RECIPE_MAX_BYTES,
                0,
                cancel.clone(),
                trace,
            )
            .await?;
            Self::verify_downloaded_package(path, expected, sri)?;
            if let Ok(mut guard) = trace.lock() {
                guard.record_daemon_phase(self, "recipe_package_integrity", "integrity verified");
            }
            ensure!(!*cancel.borrow(), "cancelled");
            return Ok(());
        }
        use std::io::Write;
        self.stage(j, "downloading_dependencies", None)?;
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(120))
            .build()?;
        let mut signal = cancel.clone();
        let work = async {
            let mut response = client.get(url).send().await?.error_for_status()?;
            ensure!(
                response.content_length().unwrap_or(0) <= https_fetch::RECIPE_MAX_BYTES,
                "package_too_large"
            );
            let mut f = fs::File::create(path)?;
            let mut size = 0u64;
            let mut h256 = Sha256::new();
            let mut h512 = Sha512::new();
            while let Some(chunk) = response.chunk().await? {
                size += chunk.len() as u64;
                ensure!(size <= https_fetch::RECIPE_MAX_BYTES, "package_too_large");
                h256.update(&chunk);
                h512.update(&chunk);
                f.write_all(&chunk)?;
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
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {r=work=>r,_=cancelled(&mut signal)=>anyhow::bail!("cancelled")}
    }
}
pub(super) fn venv_python(root: &Path) -> PathBuf {
    root.join(if cfg!(windows) {
        "venv/Scripts/python.exe"
    } else {
        "venv/bin/python"
    })
}
fn npm_cli(exe: &Path) -> PathBuf {
    if cfg!(windows) {
        exe.parent()
            .unwrap()
            .join("node_modules/npm/bin/npm-cli.js")
    } else {
        exe.parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("lib/node_modules/npm/bin/npm-cli.js")
    }
}
pub(super) async fn cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}
