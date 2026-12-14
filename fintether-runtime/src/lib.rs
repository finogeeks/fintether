//! Owner-initiated runtime preparation. This crate grants no remote execution
//! authority and does not install services, change PATH, or edit MCP policy.
mod archive;
pub mod catalog;
#[cfg(windows)]
mod windows_acl;
#[cfg(windows)]
pub use windows_acl::{
    ensure_private_file, read_private_bytes, sync_directory, write_private_bytes, NotPrivate,
};
mod existing;
pub mod prepare_hooks;
#[cfg(windows)]
pub mod private_fs;

use anyhow::{ensure, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};

const MAX_DOWNLOAD: u64 = 200_000_000;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: u32,
    package_sha256: String,
    executable_sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Missing,
    Broken,
    Ready,
}

#[derive(Debug, Serialize)]
pub struct Environment {
    pub environment_id: String,
    pub language: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub source: &'static str,
    pub status: Status,
    pub executable: PathBuf,
    pub diagnostic: Option<String>,
    /// Preparation itself is not an OS sandbox for code run later.
    pub protection: &'static str,
}

pub struct Manager {
    root: PathBuf,
}

impl Manager {
    pub fn new(data_dir: &Path) -> Result<Self> {
        private_dir(data_dir)?;
        let parent = data_dir.join("runtimes");
        private_dir(&parent)?;
        let root = parent.join("v1");
        private_dir(&root)?;
        Ok(Self {
            root: root.canonicalize()?,
        })
    }

    fn installation(&self, package: &catalog::Package) -> PathBuf {
        self.root.join(package.id())
    }

    /// Real self-test on every inspection; an installation receipt alone never
    /// qualifies as a ready interpreter. The probe starts the interpreter in
    /// this process. Guarded callers use [`inspect_with`].
    pub async fn inspect(&self, language: &str) -> Result<Environment> {
        self.inspect_with(language, None).await
    }

    /// Same readiness check as [`inspect`]. When `hooks` is set, the self-test
    /// runs through [`prepare_hooks::RuntimePrepareHooks::run_self_test`].
    /// `None` keeps the direct interpreter probe used by account mode.
    pub async fn inspect_with(
        &self,
        language: &str,
        hooks: Option<&dyn prepare_hooks::RuntimePrepareHooks>,
    ) -> Result<Environment> {
        let package = catalog::host_package(language)?;
        let dir = self.installation(&package);
        let executable = dir.join(&package.root).join(&package.executable);
        let (status, diagnostic) = if !dir.try_exists()? {
            (
                Status::Missing,
                Some("run `fintetherd env prepare` on the device".into()),
            )
        } else {
            match verify_installation(&dir, &package, hooks).await {
                Ok(()) => (Status::Ready, None),
                Err(e) => (Status::Broken, Some(format!("{e:#}"))),
            }
        };
        Ok(Environment {
            environment_id: package.id(),
            language: package.language,
            version: package.version,
            os: package.os,
            arch: package.arch,
            source: "managed",
            status,
            executable,
            diagnostic,
            protection: "os_account_permissions",
        })
    }

    /// Optional offline archive must match the same compiled-in catalog digest.
    /// Holding the OS lock through verification/publication prevents concurrent
    /// preparers from replacing an environment another process just installed.
    pub async fn prepare(
        &self,
        language: &str,
        offline_archive: Option<&Path>,
    ) -> Result<Environment> {
        self.prepare_with_hooks(language, offline_archive, None)
            .await
    }

    /// Same as [`prepare`] but routes extract/self-test through optional hooks.
    pub async fn prepare_with_hooks(
        &self,
        language: &str,
        offline_archive: Option<&Path>,
        hooks: Option<&dyn prepare_hooks::RuntimePrepareHooks>,
    ) -> Result<Environment> {
        let package = catalog::host_package(language)?;
        let lock_path = self.root.join(format!("{}.lock", package.id()));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)?;
        lock.try_lock_exclusive()
            .context("another preparation is running; retry after it finishes")?;
        let destination = self.installation(&package);
        if destination.try_exists()? {
            verify_installation(&destination, &package, hooks)
                .await
                .context(
                "existing installation is broken; move it aside explicitly before preparing again",
            )?;
            return ready(self.inspect_with(language, hooks).await?);
        }
        let staging = tempfile::Builder::new()
            .prefix(".prepare-")
            .tempdir_in(&self.root)?;
        let archive = staging.path().join("download");
        if let Some(source) = offline_archive {
            ensure!(
                source.metadata()?.len() <= MAX_DOWNLOAD,
                "offline archive too large"
            );
            let mut source = File::open(source)?;
            let mut target = File::create(&archive)?;
            let size = std::io::copy(
                &mut std::io::Read::by_ref(&mut source).take(MAX_DOWNLOAD + 1),
                &mut target,
            )?;
            ensure!(size <= MAX_DOWNLOAD, "offline archive too large");
        } else {
            download(&package.url, &archive).await?;
        }
        let archive_check = archive.clone();
        let expected_hash = package.sha256.clone();
        tokio::task::spawn_blocking(move || verify_archive(&archive_check, &expected_hash))
            .await??;
        let unpacked = staging.path().join("installation");
        fs::create_dir(&unpacked)?;
        if let Some(hooks) = hooks {
            hooks.extract_archive(&archive, &unpacked, &package).await?;
        } else {
            let a = archive.clone();
            let d = unpacked.clone();
            let p = package.clone();
            tokio::task::spawn_blocking(move || archive::extract(&a, &d, &p.archive, &p.root))
                .await??;
        }
        let exe = unpacked.join(&package.root).join(&package.executable);
        ensure!(
            exe.canonicalize()?.starts_with(unpacked.canonicalize()?),
            "interpreter outside package"
        );
        // Test before committing, then again at the final path (relocatability).
        if let Some(hooks) = hooks {
            hooks.run_self_test(&exe, &package).await?;
        } else {
            self_test(&exe, &package).await?;
        }
        let hash_path = exe.clone();
        let executable_sha256 =
            tokio::task::spawn_blocking(move || hash_file(&hash_path)).await??;
        let receipt = Receipt {
            schema: 1,
            package_sha256: package.sha256.clone(),
            executable_sha256,
        };
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(unpacked.join("receipt.json"))?;
        f.write_all(&serde_json::to_vec_pretty(&receipt)?)?;
        f.sync_all()?;
        // Windows cannot rename the parent directory while this file is open.
        drop(f);
        fs::rename(&unpacked, &destination).context("publish runtime installation")?;
        if let Err(e) = verify_installation(&destination, &package, hooks).await {
            // Roll back our own newly published installation. No successful
            // receipt/status is returned for a non-relocatable package.
            fs::rename(&destination, staging.path().join("failed-installation"))?;
            return Err(e.context("runtime failed after relocation"));
        }
        ready(self.inspect_with(language, hooks).await?)
    }
}

fn ready(environment: Environment) -> Result<Environment> {
    ensure!(
        matches!(environment.status, Status::Ready),
        "runtime failed final readiness check: {:?}",
        environment.diagnostic
    );
    Ok(environment)
}

fn private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) => ensure!(
            m.is_dir() && !m.file_type().is_symlink(),
            "runtime data path must be a real directory: {}",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Require an existing parent; never recursively create an unverified
            // hierarchy under a caller-controlled relative path.
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(path)
                    .with_context(|| {
                        format!(
                            "create private directory {} (parent must exist)",
                            path.display()
                        )
                    })?;
            }
            #[cfg(windows)]
            windows_directory(path, true)?;
        }
        Err(e) => return Err(e.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Reject rather than change permissions of an existing shared directory.
        let m = fs::metadata(path)?;
        ensure!(
            m.mode() & 0o077 == 0,
            "runtime data directory must be private (chmod 700): {}",
            path.display()
        );
        ensure!(
            m.uid() == unsafe { libc::geteuid() },
            "runtime directory must belong to current account"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            fs::symlink_metadata(path)?.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                == 0,
            "runtime directory must not be a reparse point"
        );
        apply_private_dacl(path)?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_directory(path: &Path, create: bool) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        Security::SECURITY_ATTRIBUTES, Storage::FileSystem::CreateDirectoryW,
    };
    if !create {
        return Ok(());
    }
    // Born private. apply_private_dacl then sets the protected inheritable DACL;
    // SetFileSecurity does not establish inheritance for later children.
    let sddl: Vec<u16> = directory_sddl();
    let mut sd = std::ptr::null_mut();
    unsafe {
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut()
            ) != 0,
            "create private runtime DACL: {}",
            std::io::Error::last_os_error()
        );
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(name.as_ptr(), &attributes);
        let error = std::io::Error::last_os_error();
        LocalFree(sd);
        ensure!(ok != 0, "create private runtime directory: {error}");
    }
    Ok(())
}

/// Owner and SYSTEM only. Directories also carry object/container inherit so
/// new children stay private; every file this crate creates is stamped too,
/// because inheritance is not applied to objects that already exist.
#[cfg(windows)]
fn directory_sddl() -> Vec<u16> {
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)\0"
        .encode_utf16()
        .collect()
}

#[cfg(windows)]
fn file_sddl() -> Vec<u16> {
    "D:P(A;;FA;;;SY)(A;;FA;;;OW)\0".encode_utf16().collect()
}

/// Replace the DACL with a protected owner/SYSTEM ACL. Uses
/// SetNamedSecurityInfo so the protected flag is honored; SetFileSecurity
/// ignores that flag and does not propagate inheritable ACEs.
#[cfg(windows)]
pub fn apply_private_dacl(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
                SE_FILE_OBJECT,
            },
            GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION,
        },
    };
    let directory = fs::symlink_metadata(path)?.is_dir();
    let sddl = if directory {
        directory_sddl()
    } else {
        file_sddl()
    };
    unsafe {
        let mut sd = std::ptr::null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut()
            ) != 0,
            "create private DACL: {}",
            std::io::Error::last_os_error()
        );
        let mut present = 0;
        let mut dacl = std::ptr::null_mut();
        let mut defaulted = 0;
        let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let convert_error = std::io::Error::last_os_error();
        if got == 0 || present == 0 || dacl.is_null() {
            LocalFree(sd);
            anyhow::bail!("private DACL missing: {convert_error}");
        }
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let status = SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        );
        LocalFree(sd);
        ensure!(status == 0, "set private DACL: {status}");
    }
    Ok(())
}

#[cfg(feature = "download")]
async fn download(url: &str, path: &Path) -> Result<()> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(300))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()?;
    let mut response = client.get(url).send().await?.error_for_status()?;
    ensure!(
        response.content_length().unwrap_or(0) <= MAX_DOWNLOAD,
        "runtime download too large"
    );
    let mut out = File::create(path)?;
    let mut size = 0u64;
    while let Some(chunk) = response.chunk().await? {
        size += chunk.len() as u64;
        ensure!(size <= MAX_DOWNLOAD, "runtime download too large");
        out.write_all(&chunk)?;
    }
    out.sync_all()?;
    Ok(())
}

#[cfg(not(feature = "download"))]
async fn download(_url: &str, _path: &Path) -> Result<()> {
    anyhow::bail!(
        "network downloads were disabled in this build; supply --archive from the pinned catalog"
    )
}

fn hash_file(path: &Path) -> Result<String> {
    let mut input = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}

fn verify_archive(path: &Path, expected: &str) -> Result<()> {
    ensure!(
        hash_file(path)? == expected,
        "runtime archive SHA-256 mismatch; refusing extraction/execution"
    );
    Ok(())
}

async fn verify_installation(
    dir: &Path,
    package: &catalog::Package,
    hooks: Option<&dyn prepare_hooks::RuntimePrepareHooks>,
) -> Result<()> {
    let dir = dir.to_path_buf();
    let package = package.clone();
    let check_package = package.clone();
    let exe =
        tokio::task::spawn_blocking(move || verify_installation_metadata(&dir, &check_package))
            .await??;
    if let Some(hooks) = hooks {
        hooks.run_self_test(&exe, &package).await
    } else {
        self_test(&exe, &package).await
    }
}

fn verify_installation_metadata(dir: &Path, package: &catalog::Package) -> Result<PathBuf> {
    ensure!(
        !fs::symlink_metadata(dir)?.file_type().is_symlink(),
        "runtime installation is a symlink"
    );
    let receipt_path = dir.join("receipt.json");
    ensure!(
        receipt_path.metadata()?.len() <= 4096,
        "invalid runtime receipt"
    );
    let receipt: Receipt = serde_json::from_slice(&fs::read(receipt_path)?)?;
    ensure!(
        receipt.schema == 1 && receipt.package_sha256 == package.sha256,
        "runtime receipt does not match catalog"
    );
    let exe = dir.join(&package.root).join(&package.executable);
    ensure!(
        exe.canonicalize()?.starts_with(dir.canonicalize()?),
        "interpreter outside installation"
    );
    ensure!(
        hash_file(&exe)? == receipt.executable_sha256,
        "runtime executable changed since installation"
    );
    Ok(exe)
}

async fn self_test(exe: &Path, package: &catalog::Package) -> Result<()> {
    ensure!(
        probe(exe, &package.language).await? == package.version,
        "runtime version self-test mismatch"
    );
    Ok(())
}

/// Probe an on-disk interpreter after a FinShield-wrapped self-test subprocess.
pub async fn probe_interpreter_version(exe: &Path, language: &str) -> Result<String> {
    probe(exe, language).await
}

async fn probe(exe: &Path, language: &str) -> Result<String> {
    let code = match language {
        "python" => "import sys,json,ssl,sqlite3,venv,platform; m=platform.machine().lower(); print(json.dumps({'version':platform.python_version(),'bits':64 if sys.maxsize>2**32 else 32,'arch':{'arm64':'aarch64','amd64':'x86_64'}.get(m,m)}))",
        "node" => "require('node:fs');require('node:crypto');console.log(JSON.stringify({version:process.versions.node,bits:process.arch==='x64'||process.arch==='arm64'?64:32,arch:({x64:'x86_64',arm64:'aarch64'})[process.arch]||process.arch}))",
        _ => anyhow::bail!("no self-test for runtime"),
    };
    let mut command = Command::new(exe);
    if language == "python" {
        command.args(["-I", "-c", code]);
    } else {
        command.args(["--eval", code]);
    }
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // Required by Windows DLL lookup; do not inherit interpreter injection variables.
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = command.spawn().context("start runtime self-test")?;
    let mut stdout = child.stdout.take().context("self-test stdout")?.take(8193);
    let mut stderr = child.stderr.take().context("self-test stderr")?.take(8193);
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let (n, m, status) = tokio::try_join!(
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err),
            child.wait()
        )?;
        ensure!(n <= 8192 && m <= 8192, "self-test output too large");
        ensure!(
            status.success(),
            "runtime self-test failed: {}",
            String::from_utf8_lossy(&err)
        );
        parse_probe_stdout(language, &out)
    })
    .await;
    match result {
        Ok(r) => r,
        Err(_) => {
            let _ = child.kill().await;
            anyhow::bail!("runtime self-test timed out")
        }
    }
}

/// Validate JSON emitted by the runtime self-test probe command.
pub fn parse_probe_stdout(language: &str, stdout: &[u8]) -> Result<String> {
    ensure!(stdout.len() <= 8192, "self-test output too large");
    let value: serde_json::Value = serde_json::from_slice(stdout)
        .with_context(|| format!("runtime self-test output for {language}"))?;
    ensure!(
        value["bits"] == 64 && value["arch"].as_str() == Some(std::env::consts::ARCH),
        "runtime architecture self-test mismatch"
    );
    let version = value["version"]
        .as_str()
        .context("runtime version missing")?;
    ensure!(
        !version.is_empty() && version.len() <= 128 && version.is_ascii(),
        "invalid runtime version"
    );
    Ok(version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_has_both_languages_for_all_six_platforms_and_fixed_hashes() {
        let all = catalog::catalog();
        assert_eq!(all.len(), 12);
        for os in ["windows", "macos", "linux"] {
            for arch in ["x86_64", "aarch64"] {
                for lang in ["python", "node"] {
                    let p = catalog::package(lang, os, arch).unwrap();
                    assert_eq!(hex::decode(&p.sha256).unwrap().len(), 32);
                    assert!(p.url.starts_with("https://"));
                    assert!(!p.url.contains("latest"));
                }
            }
        }
        assert!(catalog::package("ruby", "linux", "x86_64").is_err());
    }
    #[tokio::test]
    async fn missing_is_not_ready_and_untrusted_archive_never_publishes() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Manager::new(&dir.path().join("data")).unwrap();
        assert!(matches!(
            manager.inspect("python").await.unwrap().status,
            Status::Missing
        ));
        let archive = dir.path().join("fake.tar.gz");
        fs::write(&archive, b"not a runtime").unwrap();
        assert!(manager
            .prepare("python", Some(&archive))
            .await
            .unwrap_err()
            .to_string()
            .contains("SHA-256"));
        assert!(matches!(
            manager.inspect("python").await.unwrap().status,
            Status::Missing
        ));
        assert!(fs::read_dir(&manager.root).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".prepare-")));
    }
    #[cfg(unix)]
    #[test]
    fn refuses_shared_or_symlinked_data_directory() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Manager::new(&shared).is_err());
        let link = dir.path().join("link");
        symlink(&shared, &link).unwrap();
        assert!(Manager::new(&link).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn explicit_file_dacl_is_owner_and_system_only() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::{
                    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
                    SE_FILE_OBJECT,
                },
                DACL_SECURITY_INFORMATION,
            },
        };
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("runtime");
        fs::create_dir(&root).unwrap();
        super::apply_private_dacl(&root).unwrap();
        let file = root.join("child.txt");
        fs::write(&file, b"x").unwrap();
        super::apply_private_dacl(&file).unwrap();
        let name: Vec<u16> = file.as_os_str().encode_wide().chain(Some(0)).collect();
        let sddl = unsafe {
            let mut sd = std::ptr::null_mut();
            let status = GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            assert_eq!(status, 0, "read DACL");
            let mut wide = std::ptr::null_mut();
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                DACL_SECURITY_INFORMATION,
                &mut wide,
                std::ptr::null_mut(),
            );
            assert_ne!(ok, 0, "format DACL");
            let mut len = 0usize;
            while *wide.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
            LocalFree(wide.cast());
            LocalFree(sd);
            text
        };
        assert!(sddl.contains("SY"), "{sddl}");
        assert!(sddl.contains("OW"), "{sddl}");
        assert!(!sddl.contains("WD"), "{sddl}");
    }

    #[cfg(unix)]
    fn plant_python(manager: &Manager, script: &str) {
        let package = catalog::host_package("python").unwrap();
        let dir = manager.root.join(package.id());
        let exe = dir.join(&package.root).join(&package.executable);
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let receipt = serde_json::json!({
            "schema": 1,
            "package_sha256": package.sha256,
            "executable_sha256": hash_file(&exe).unwrap(),
        });
        fs::write(
            dir.join("receipt.json"),
            serde_json::to_vec_pretty(&receipt).unwrap(),
        )
        .unwrap();
    }

    #[cfg(unix)]
    fn success_probe(marker: &Path, version: &str) -> String {
        format!(
            "#!/bin/sh\nprintf 'spawned\\n' >> '{marker}'\nprintf '%s\\n' '{{\"version\":\"{version}\",\"bits\":64,\"arch\":\"{arch}\"}}'\n",
            marker = marker.display(),
            arch = std::env::consts::ARCH,
        )
    }

    #[cfg(unix)]
    fn failing_probe(marker: &Path) -> String {
        format!(
            "#!/bin/sh\nprintf 'spawned\\n' >> '{marker}'\nexit 1\n",
            marker = marker.display(),
        )
    }

    #[cfg(unix)]
    struct RecordingHooks {
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl prepare_hooks::RuntimePrepareHooks for RecordingHooks {
        async fn extract_archive(
            &self,
            _archive: &Path,
            _dest: &Path,
            _package: &catalog::Package,
        ) -> Result<()> {
            anyhow::bail!("extract is not part of inspection")
        }

        async fn run_self_test(&self, _exe: &Path, _package: &catalog::Package) -> Result<()> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn account_inspect_still_spawns_the_interpreter() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Manager::new(&dir.path().join("data")).unwrap();
        let package = catalog::host_package("python").unwrap();
        let marker = dir.path().join("spawns");
        plant_python(&manager, &success_probe(&marker, &package.version));
        let env = manager.inspect("python").await.unwrap();
        assert!(matches!(env.status, Status::Ready), "{:?}", env.diagnostic);
        assert_eq!(fs::read_to_string(&marker).unwrap(), "spawned\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn account_prepare_of_existing_install_still_spawns_the_interpreter() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Manager::new(&dir.path().join("data")).unwrap();
        let package = catalog::host_package("python").unwrap();
        let marker = dir.path().join("spawns");
        plant_python(&manager, &success_probe(&marker, &package.version));
        let env = manager.prepare("python", None).await.unwrap();
        assert!(matches!(env.status, Status::Ready), "{:?}", env.diagnostic);
        // Existing installation: verify, then the final inspection. Both probe.
        assert_eq!(fs::read_to_string(&marker).unwrap(), "spawned\nspawned\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guarded_inspection_self_test_uses_hooks_without_spawning() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Manager::new(&dir.path().join("data")).unwrap();
        let marker = dir.path().join("spawns");
        plant_python(&manager, &failing_probe(&marker));
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hooks = RecordingHooks {
            calls: calls.clone(),
        };
        let env = manager
            .prepare_with_hooks("python", None, Some(&hooks))
            .await
            .unwrap();
        assert!(matches!(env.status, Status::Ready), "{:?}", env.diagnostic);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(
            !marker.exists(),
            "inspection started the interpreter directly"
        );
    }
}
