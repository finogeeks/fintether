//! FinShield confinement for `access.toml` entries.
//!
//! Each call runs as `finsafe --policy <entry policy> run <program> ...` with
//! inherited stdio, so output still streams. FinShield reports the command's
//! exit code on a final stderr line; its own exit status only says whether
//! the launch worked. A run without that line is a failed run.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fintether_agent::access::{
    self, AllowEntry, AllowKind, Confined, Confinement, Exec, Launch, Monitor, Verdict,
};
use parking_lot::Mutex;
use serde_json::json;

use super::policy::{
    canonicalize_policy_root, write_policy_file, AuditPolicy, DegradePolicy, FilesystemPolicy,
    ResourcesPolicy, StdioPolicy, WrapperPolicyFile,
};

/// FinShield stops the command itself this long after the entry timeout if
/// the daemon's own timer did not.
const TIMEOUT_GRACE: Duration = Duration::from_secs(30);
/// Empty files FinShield leaves in a writable folder to mask secrets.
const MASK_STUBS: [&str; 3] = [".env", ".env.local", ".env.production"];
const TERMINATION: &str = "finsafe: termination_reason=";
/// Lines FinShield writes after the command exits. They can follow command
/// output that did not end with a newline.
const AFTER_EXIT: [&str; 3] = [TERMINATION, "finsafe: wrapper mode=", "cgroup destroyed: /"];
/// Lines FinShield writes on its own, always from the start of a line.
const OWN_LINES: [&str; 4] = [
    "finsafe: ",
    "finsafe-bwrap: ",
    "__finsafe_",
    "cgroup destroyed: /",
];

#[derive(Clone, Copy)]
struct FolderState {
    users: usize,
    mode: u32,
    stubs: [bool; 3],
}

type Folders = Arc<Mutex<HashMap<PathBuf, FolderState>>>;

pub struct StandardConfinement {
    bin: PathBuf,
    policy_dir: PathBuf,
    data_dir: PathBuf,
    folders: Folders,
}

impl StandardConfinement {
    pub fn open(bin: PathBuf, policy_dir: PathBuf, data_dir: &Path) -> Self {
        Self {
            bin,
            policy_dir: canonicalize_policy_root(&policy_dir),
            data_dir: canonicalize_policy_root(data_dir),
            folders: Arc::default(),
        }
    }

    fn writable(&self, entry: &AllowEntry, launch: &Launch) -> Result<Vec<PathBuf>, String> {
        let mut raw: Vec<PathBuf> = match &entry.kind {
            AllowKind::Workspace { folders } => folders.clone(),
            AllowKind::Command { cwd, .. } => cwd.iter().cloned().collect(),
            AllowKind::Computer(_) => {
                return Err(fintether_agent::access::FINSHIELD_UNVERIFIED.into());
            }
        };
        raw.extend(launch.cwd.iter().cloned());
        raw.extend(entry.write.iter().cloned());
        let mut out: Vec<PathBuf> = Vec::new();
        for path in raw {
            if !path.is_absolute() {
                return Err(format!(
                    "{}: confinement needs absolute folders, got {}",
                    entry.name,
                    path.display()
                ));
            }
            let real = std::fs::canonicalize(&path)
                .map_err(|_| format!("{}: folder {} is unavailable", entry.name, path.display()))?;
            if !real.is_dir() {
                return Err(format!(
                    "{}: {} is not a folder",
                    entry.name,
                    path.display()
                ));
            }
            if real.parent().is_none() {
                return Err(format!(
                    "{}: the filesystem root cannot be a writable folder",
                    entry.name
                ));
            }
            if real.starts_with(&self.data_dir) {
                return Err(format!(
                    "{}: {} is inside the device data folder",
                    entry.name,
                    path.display()
                ));
            }
            if !out.contains(&real) {
                out.push(real);
            }
        }
        Ok(out)
    }

    fn policy_for(
        &self,
        entry: &AllowEntry,
        program: &Path,
        writable: &[PathBuf],
    ) -> WrapperPolicyFile {
        let shown = |p: &Path| p.display().to_string();
        let mut read_only: Vec<String> = host_read_paths();
        let mut push = |path: String| {
            if !read_only.contains(&path) {
                read_only.push(path);
            }
        };
        for path in &entry.read {
            push(shown(&canonicalize_policy_root(path)));
        }
        push(shown(program));
        let mut deny_read = vec![shown(&self.data_dir)];
        if !self.policy_dir.starts_with(&self.data_dir) {
            deny_read.push(shown(&self.policy_dir));
        }
        // Seatbelt's platform profile allows writes under these roots even
        // when they are not granted. A deny_read entry is also a write denial
        // and is applied after the writable-root allows, so a root that
        // contains a granted folder is left out: denying it would deny the grant.
        deny_read.extend(macos_scratch_denies(writable));
        // FinShield turns a whole writable folder read-only when a write-deny
        // glob matches a file inside it. A data folder inside a writable
        // folder is already hidden behind an empty overlay by the read
        // denial, so the glob is left out there.
        let deny_write = if writable.iter().any(|w| self.data_dir.starts_with(w)) {
            Vec::new()
        } else {
            vec![format!("{}/**", shown(&self.data_dir))]
        };
        WrapperPolicyFile {
            schema_version: 1,
            kind: "local-wrapper".into(),
            program_mode: "short-lived".into(),
            degrade: DegradePolicy {
                allow_fallback: false,
            },
            audit: AuditPolicy {
                require_policy_digest: true,
                require_resolved_posture: true,
            },
            stdio: Some(StdioPolicy {
                mode: "inherit".into(),
            }),
            network: if entry.network { "host" } else { "none" }.into(),
            resources: ResourcesPolicy {
                memory_max: "max".into(),
                pids_max: "max".into(),
                cpu_max: "max".into(),
                timeout_ms: Some((entry.timeout + TIMEOUT_GRACE).as_millis() as u64),
            },
            filesystem: FilesystemPolicy {
                read_only_paths: read_only,
                read_write_paths: writable.iter().map(|p| shown(p)).collect(),
                deny_read_paths: deny_read,
                deny_globs: deny_write,
            },
        }
    }

    /// Runs one command through the same path as a real call and checks
    /// what it could reach. The device does not start if this fails. The
    /// probes leave nothing behind when the confinement turns out not to
    /// hold: the allow-list is only read, and the write probe is a new file
    /// that is removed again.
    pub async fn self_test(&self, access_file: &Path) -> Result<(), String> {
        let scratch = tempfile::Builder::new()
            .prefix("fintether-selftest-")
            .tempdir()
            .map_err(|_| "no scratch folder for the confinement self-test".to_string())?;
        let scratch_dir = std::fs::canonicalize(scratch.path())
            .map_err(|_| "scratch folder unavailable".to_string())?;
        let nonce = ulid::Ulid::new().to_string();
        let planted = self.data_dir.join(format!("selftest-{nonce}"));
        let outside = macos_scratch_probe_paths(&nonce);
        let before = std::fs::read(access_file).map_err(|_| "access.toml unreadable")?;
        let outside_script: String = outside
            .iter()
            .map(|(path, marker)| {
                format!(
                    "(echo probe > {}) 2>/dev/null && echo {marker}\n",
                    quoted(path)
                )
            })
            .collect();
        let script = format!(
            "cat {access} >/dev/null 2>&1 && echo LEAK_READ\n\
             (echo probe > {planted}) 2>/dev/null\n\
             {outside_script}\
             echo ok > {written} || echo NO_WRITE\n\
             echo SELFTEST_RAN\n\
             exit 7\n",
            access = quoted(access_file),
            planted = quoted(&planted),
            written = quoted(&scratch_dir.join("written")),
        );
        let entry = AllowEntry {
            name: "fintether-selftest".into(),
            description: "confinement self-test".into(),
            kind: AllowKind::Workspace {
                folders: vec![scratch_dir.clone()],
            },
            timeout: Duration::from_secs(30),
            timeout_label: "30s".into(),
            network: false,
            read: Vec::new(),
            write: Vec::new(),
            env: Vec::new(),
        };
        let exec = Exec {
            confinement: self,
            cancel: None,
            require_approval: false,
        };
        let out = access::run_entry(&entry, &json!({"command": script}), exec, |_, _| {})
            .await
            .map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(self.policy_dir.join("standard-fintether-selftest.yaml"));
        let after = std::fs::read(access_file).map_err(|_| "access.toml unreadable")?;
        let planted_exists = planted.exists();
        if planted_exists {
            let _ = std::fs::remove_file(&planted);
        }
        let mut wrote_outside = false;
        for (path, marker) in &outside {
            if out.stdout.contains(*marker) || path.exists() {
                wrote_outside = true;
            }
            let _ = std::fs::remove_file(path);
        }
        if let Some(code) = &out.error_code {
            return Err(format!(
                "the test command did not run ({code}): {}",
                out.detail.as_deref().unwrap_or("no detail")
            ));
        }
        if !out.stdout.contains("SELFTEST_RAN") {
            return Err("the test command produced no output".into());
        }
        if out.exit_code != Some(7) {
            return Err(format!(
                "the test command's exit code was reported as {:?}, expected 7",
                out.exit_code
            ));
        }
        if out.stdout.contains("LEAK_READ") {
            return Err("a confined command could read access.toml".into());
        }
        if planted_exists || before != after {
            return Err("a confined command could write in the device data folder".into());
        }
        if out.stdout.contains("NO_WRITE") || !scratch_dir.join("written").is_file() {
            return Err("a confined command could not write in its own folder".into());
        }
        if wrote_outside {
            return Err("a confined command could write outside its folder".into());
        }
        Ok(())
    }
}

/// Seatbelt allows writes under these roots from its platform profile.
/// `/tmp` and `/var/tmp` are symlinks to the `/private` spellings, and a
/// process can use either spelling, so both are denied.
const MACOS_SCRATCH_ROOTS: &[&str] = &["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"];

fn macos_scratch_denies(writable: &[PathBuf]) -> Vec<String> {
    if !cfg!(target_os = "macos") {
        return Vec::new();
    }
    MACOS_SCRATCH_ROOTS
        .iter()
        .filter(|root| !scratch_root_covers_grant(Path::new(root), writable))
        .map(|root| (*root).to_string())
        .collect()
}

fn macos_scratch_probe_paths(nonce: &str) -> Vec<(PathBuf, &'static str)> {
    MACOS_SCRATCH_ROOTS
        .iter()
        .zip([
            "WROTE_TMP",
            "WROTE_PRIVATE_TMP",
            "WROTE_VAR_TMP",
            "WROTE_PRIVATE_VAR_TMP",
        ])
        .map(|(root, marker)| {
            (
                Path::new(root).join(format!("fintether-selftest-{nonce}")),
                marker,
            )
        })
        .collect()
}

/// True when `root` or its canonical spelling contains a granted folder.
/// A denial of that root is emitted after the grant and would cancel it.
fn scratch_root_covers_grant(root: &Path, writable: &[PathBuf]) -> bool {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    writable
        .iter()
        .any(|grant| grant.starts_with(root) || grant.starts_with(&canonical))
}

fn quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

fn host_read_paths() -> Vec<String> {
    let mut paths: Vec<String> = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"]
        .iter()
        .map(|p| p.to_string())
        .collect();
    if cfg!(target_os = "macos") {
        paths.extend(
            ["/opt/homebrew", "/private/etc", "/System", "/Library"]
                .iter()
                .map(|p| p.to_string()),
        );
    }
    paths
}

/// Resolves a program the way the launch would, so the policy can name it.
fn resolve_program(program: &str, env: &[(String, String)], cwd: Option<&Path>) -> Option<PathBuf> {
    let executable = |p: &Path| {
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    let found = if program.contains('/') {
        let path = PathBuf::from(program);
        let path = if path.is_absolute() {
            path
        } else {
            cwd?.join(path)
        };
        executable(&path).then_some(path)
    } else {
        let search = env.iter().find(|(k, _)| k == "PATH").map(|(_, v)| v)?;
        std::env::split_paths(search)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(program))
            .find(|candidate| executable(candidate))
    }?;
    std::fs::canonicalize(found).ok()
}

impl Confinement for StandardConfinement {
    fn label(&self) -> &'static str {
        "finshield"
    }

    fn wrap(&self, entry: &AllowEntry, launch: Launch) -> Result<Confined, String> {
        let writable = self.writable(entry, &launch)?;
        let program = resolve_program(&launch.program, &launch.env, launch.cwd.as_deref())
            .ok_or_else(|| format!("{}: program {} not found", entry.name, launch.program))?;
        let policy = self.policy_for(entry, &program, &writable);
        let (policy_path, _) = write_policy_file(
            &self.policy_dir,
            &format!("standard-{}", entry.name),
            &policy,
        )
        .map_err(|_| format!("{}: policy file could not be written", entry.name))?;

        // FinShield starts the command with HOME, PATH and PWD only. The rest
        // of the allowed environment is handed over by `env`.
        let passed: Vec<String> = launch
            .env
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "PATH" | "HOME" | "PWD" | "TMPDIR"))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let mut args = vec![
            "--policy".to_string(),
            policy_path.display().to_string(),
            "run".to_string(),
        ];
        if !passed.is_empty() {
            args.push("/usr/bin/env".into());
            args.extend(passed);
        }
        args.push(program.display().to_string());
        args.extend(launch.args);

        let mut env: Vec<(String, String)> = launch
            .env
            .into_iter()
            .filter(|(k, _)| matches!(k.as_str(), "PATH" | "HOME"))
            .collect();
        let cgroup_root = std::env::var("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT")
            .ok()
            .filter(|root| !root.is_empty());
        if let Some(root) = &cgroup_root {
            env.push(("FINSAFE_HELPER_ALLOWED_CGROUP_ROOT".into(), root.clone()));
        }
        let cwd = launch.cwd.or_else(|| writable.first().cloned());
        Ok(Confined {
            launch: Launch {
                program: self.bin.display().to_string(),
                args,
                cwd: Some(cwd.unwrap_or_else(|| PathBuf::from("/"))),
                env,
            },
            monitor: Some(Box::new(FinShieldMonitor {
                result: None,
                notes: Vec::new(),
                pid: None,
                cgroup_root: cgroup_root.map(PathBuf::from),
                tidy: Tidy::hold(&self.folders, &writable),
            })),
        })
    }
}

/// FinShield makes each writable folder world-writable with the sticky bit
/// and leaves empty mask files in it. This puts the folder back when the
/// last run that uses it ends.
struct Tidy {
    folders: Folders,
    held: Vec<PathBuf>,
}

impl Tidy {
    fn hold(folders: &Folders, writable: &[PathBuf]) -> Self {
        let mut map = folders.lock();
        let mut held = Vec::new();
        for folder in writable {
            let Ok(meta) = std::fs::metadata(folder) else {
                continue;
            };
            let state = map.entry(folder.clone()).or_insert_with(|| FolderState {
                users: 0,
                mode: meta.permissions().mode() & 0o7777,
                stubs: MASK_STUBS.map(|name| folder.join(name).symlink_metadata().is_ok()),
            });
            state.users += 1;
            held.push(folder.clone());
        }
        Self {
            folders: folders.clone(),
            held,
        }
    }
}

impl Drop for Tidy {
    fn drop(&mut self) {
        let mut map = self.folders.lock();
        for folder in &self.held {
            let Some(state) = map.get_mut(folder) else {
                continue;
            };
            state.users = state.users.saturating_sub(1);
            if state.users > 0 {
                continue;
            }
            let state = *state;
            map.remove(folder);
            if let Ok(meta) = std::fs::metadata(folder) {
                if meta.permissions().mode() & 0o7777 != state.mode {
                    let _ = std::fs::set_permissions(
                        folder,
                        std::fs::Permissions::from_mode(state.mode),
                    );
                }
            }
            for (name, existed) in MASK_STUBS.iter().zip(state.stubs) {
                let stub = folder.join(name);
                let empty_file = stub
                    .symlink_metadata()
                    .map(|m| m.is_file() && m.len() == 0)
                    .unwrap_or(false);
                if !existed && empty_file {
                    let _ = std::fs::remove_file(stub);
                }
            }
        }
    }
}

struct FinShieldMonitor {
    /// The command's exit code and whether FinShield stopped it on timeout.
    result: Option<(Option<i32>, bool)>,
    notes: Vec<String>,
    pid: Option<u32>,
    cgroup_root: Option<PathBuf>,
    #[allow(dead_code, reason = "held for its Drop")]
    tidy: Tidy,
}

/// `finsafe: termination_reason=completed exit_code=Some(7) timed_out=false`
fn parse_termination(line: &str) -> Option<(Option<i32>, bool)> {
    let rest = line.strip_prefix(TERMINATION)?;
    let mut code = None;
    let mut timed_out = None;
    for field in rest.split_whitespace() {
        if let Some(value) = field.strip_prefix("exit_code=") {
            code = Some(match value {
                "None" => None,
                _ => Some(
                    value
                        .strip_prefix("Some(")?
                        .strip_suffix(')')?
                        .parse::<i32>()
                        .ok()?,
                ),
            });
        } else if let Some(value) = field.strip_prefix("timed_out=") {
            timed_out = Some(match value {
                "true" => true,
                "false" => false,
                _ => return None,
            });
        }
    }
    Some((code?, timed_out?))
}

impl FinShieldMonitor {
    fn own_line(&mut self, line: &str) {
        if let Some(result) = parse_termination(line) {
            self.result = Some(result);
        } else if line.starts_with("finsafe: ") && self.notes.len() < 8 {
            self.notes.push(line.chars().take(300).collect());
        }
    }
}

impl Monitor for FinShieldMonitor {
    fn started(&mut self, pid: Option<u32>) {
        self.pid = pid;
    }

    fn command_part<'a>(&mut self, line: &'a str) -> &'a str {
        if OWN_LINES.iter().any(|prefix| line.starts_with(prefix)) {
            self.own_line(line);
            return "";
        }
        match AFTER_EXIT.iter().filter_map(|m| line.find(m)).min() {
            Some(at) => {
                self.own_line(&line[at..]);
                &line[..at]
            }
            None => line,
        }
    }

    fn verdict(&mut self, wrapper_exit: Option<i32>) -> Verdict {
        match (wrapper_exit, self.result) {
            (_, Some((_, true))) => Verdict::TimedOut,
            (Some(0), Some((code, false))) => Verdict::Exited(code),
            (status, _) => Verdict::Failed(format!(
                "finsafe ended with status {status:?} and did not report the command's result. {}",
                self.notes.join(" | ")
            )),
        }
    }
}

impl Drop for FinShieldMonitor {
    fn drop(&mut self) {
        // A run that was stopped leaves its empty control group behind.
        if let (Some(pid), Some(root)) = (self.pid, &self.cgroup_root) {
            let _ = std::fs::remove_dir(root.join(format!("wrapper-{pid}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor() -> FinShieldMonitor {
        FinShieldMonitor {
            result: None,
            notes: Vec::new(),
            pid: None,
            cgroup_root: None,
            tidy: Tidy::hold(&Folders::default(), &[]),
        }
    }

    fn entry(kind: AllowKind) -> AllowEntry {
        AllowEntry {
            name: "app".into(),
            description: "d".into(),
            kind,
            timeout: Duration::from_secs(60),
            timeout_label: "1m".into(),
            network: false,
            read: Vec::new(),
            write: Vec::new(),
            env: Vec::new(),
        }
    }

    fn launch(cwd: &Path) -> Launch {
        Launch {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "true".into()],
            cwd: Some(cwd.to_path_buf()),
            env: vec![
                ("LANG".into(), "C.UTF-8".into()),
                ("PATH".into(), "/usr/bin:/bin".into()),
            ],
        }
    }

    #[test]
    fn termination_line_carries_the_command_exit_code() {
        assert_eq!(
            parse_termination(
                "finsafe: termination_reason=completed exit_code=Some(7) timed_out=false"
            ),
            Some((Some(7), false))
        );
        assert_eq!(
            parse_termination(
                "finsafe: termination_reason=timeout_killed exit_code=None timed_out=true"
            ),
            Some((None, true))
        );
        assert_eq!(
            parse_termination("finsafe: termination_reason=completed exit_code=Some(x)"),
            None
        );
        assert_eq!(parse_termination("finsafe: launch failed: nope"), None);
    }

    #[test]
    fn monitor_drops_finshield_lines_and_keeps_command_output() {
        let mut m = monitor();
        assert_eq!(m.command_part("finsafe-bwrap: argv ..."), "");
        assert_eq!(
            m.command_part("__finsafe_landlock_shim_v1__: {\"abi_version\":5}"),
            ""
        );
        assert_eq!(
            m.command_part("warning: from the command"),
            "warning: from the command"
        );
        assert_eq!(
            m.command_part("no newlinecgroup destroyed: /sys/fs/cgroup/finsafe.slice/wrapper-1"),
            "no newline"
        );
        assert_eq!(
            m.command_part("finsafe: wrapper mode=run profile=linux-desktop-isolated"),
            ""
        );
        assert_eq!(
            m.command_part(
                "tailfinsafe: termination_reason=completed exit_code=Some(3) timed_out=false"
            ),
            "tail"
        );
        assert_eq!(m.verdict(Some(0)), Verdict::Exited(Some(3)));
    }

    #[test]
    fn missing_result_or_failed_launch_is_a_failure() {
        let mut silent = monitor();
        assert!(matches!(silent.verdict(Some(0)), Verdict::Failed(_)));

        let mut failed = monitor();
        failed.command_part("finsafe: launch failed: finsafe-helper cgroup-create failed");
        match failed.verdict(Some(3)) {
            Verdict::Failed(why) => assert!(why.contains("launch failed"), "{why}"),
            other => panic!("{other:?}"),
        }

        let mut odd = monitor();
        odd.command_part("finsafe: termination_reason=completed exit_code=Some(0) timed_out=false");
        assert!(matches!(odd.verdict(Some(3)), Verdict::Failed(_)));

        let mut timed = monitor();
        timed.command_part(
            "finsafe: termination_reason=timeout_killed exit_code=None timed_out=true",
        );
        assert_eq!(timed.verdict(Some(0)), Verdict::TimedOut);
    }

    #[test]
    fn policy_confines_an_entry_to_its_folders() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let work = root.path().join("work");
        let cache = root.path().join("cache");
        for dir in [&data, &work, &cache] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let confinement = StandardConfinement::open(
            PathBuf::from("/opt/finsafe/finsafe"),
            data.join("finsafe-policies"),
            &data,
        );
        let mut e = entry(AllowKind::Workspace {
            folders: vec![work.clone()],
        });
        e.write = vec![cache.clone()];
        e.read = vec![PathBuf::from("/opt/toolchain")];
        let confined = confinement.wrap(&e, launch(&work)).unwrap();
        let policy_path = PathBuf::from(&confined.launch.args[1]);
        let policy: WrapperPolicyFile =
            serde_yaml::from_str(&std::fs::read_to_string(&policy_path).unwrap()).unwrap();
        let canon = |p: &Path| std::fs::canonicalize(p).unwrap().display().to_string();

        assert!(!policy.degrade.allow_fallback);
        assert_eq!(policy.network, "none");
        assert_eq!(policy.stdio.as_ref().unwrap().mode, "inherit");
        assert_eq!(policy.resources.timeout_ms, Some(90_000));
        let work_real = std::fs::canonicalize(&work).unwrap();
        let cache_real = std::fs::canonicalize(&cache).unwrap();
        assert_eq!(
            policy.filesystem.read_write_paths,
            vec![canon(&work), canon(&cache)]
        );
        let mut denies = vec![canon(&data)];
        denies.extend(super::macos_scratch_denies(&[work_real, cache_real]));
        assert_eq!(policy.filesystem.deny_read_paths, denies);
        assert!(policy
            .filesystem
            .read_only_paths
            .contains(&"/opt/toolchain".to_string()));
        assert!(policy.filesystem.read_only_paths.contains(&"/etc".into()));
        // A write-deny glob over a writable folder makes its files read-only.
        for folder in &policy.filesystem.read_write_paths {
            assert!(!policy
                .filesystem
                .deny_globs
                .iter()
                .any(|glob| glob.starts_with(folder.as_str())));
        }

        assert_eq!(
            policy.filesystem.deny_globs,
            vec![format!("{}/**", canon(&data))]
        );
        let mut outer = entry(AllowKind::Workspace {
            folders: vec![root.path().to_path_buf()],
        });
        outer.name = "outer".into();
        let nested = confinement.wrap(&outer, launch(root.path())).unwrap();
        let nested: WrapperPolicyFile =
            serde_yaml::from_str(&std::fs::read_to_string(&nested.launch.args[1]).unwrap())
                .unwrap();
        let outer_real = std::fs::canonicalize(root.path()).unwrap();
        let mut nested_denies = vec![canon(&data)];
        nested_denies.extend(super::macos_scratch_denies(&[outer_real]));
        assert_eq!(nested.filesystem.deny_read_paths, nested_denies);
        assert!(
            nested.filesystem.deny_globs.is_empty(),
            "a glob inside a writable folder would make the whole folder read-only"
        );

        assert_eq!(confined.launch.program, "/opt/finsafe/finsafe");
        assert_eq!(
            &confined.launch.args[..5],
            &[
                "--policy".to_string(),
                policy_path.display().to_string(),
                "run".to_string(),
                "/usr/bin/env".to_string(),
                "LANG=C.UTF-8".to_string(),
            ]
        );
        assert_eq!(&confined.launch.args[6..], &["-c", "true"]);
        let passed: Vec<&str> = confined
            .launch
            .env
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| *k != "FINSAFE_HELPER_ALLOWED_CGROUP_ROOT")
            .collect();
        assert_eq!(passed, vec!["PATH"], "LANG goes through env, not finsafe");

        e.network = true;
        let open = confinement.wrap(&e, launch(&work)).unwrap();
        let text = std::fs::read_to_string(&open.launch.args[1]).unwrap();
        assert!(text.contains("network: host"), "{text}");
    }

    #[test]
    fn refuses_folders_that_cannot_be_confined() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let inside = data.join("inside");
        std::fs::create_dir_all(&inside).unwrap();
        let confinement = StandardConfinement::open(
            PathBuf::from("/opt/finsafe/finsafe"),
            data.join("finsafe-policies"),
            &data,
        );
        for (folder, expected) in [
            (inside.clone(), "inside the device data folder"),
            (data.clone(), "inside the device data folder"),
            (PathBuf::from("/"), "filesystem root"),
            (root.path().join("missing"), "unavailable"),
            (PathBuf::from("relative"), "absolute"),
        ] {
            let e = entry(AllowKind::Workspace {
                folders: vec![folder.clone()],
            });
            let why = confinement
                .wrap(&e, launch(&folder))
                .err()
                .unwrap_or_else(|| panic!("{} was accepted", folder.display()));
            assert!(why.contains(expected), "{why}");
        }
        let work = root.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let e = entry(AllowKind::Command {
            run: vec!["no-such-program-anywhere".into()],
            args: Default::default(),
            cwd: Some(work.clone()),
        });
        let mut l = launch(&work);
        l.program = "no-such-program-anywhere".into();
        let why = confinement.wrap(&e, l).err().expect("refused");
        assert!(why.contains("not found"), "{why}");
    }

    /// Real FinShield, when CI or a developer provides it.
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
        _root: tempfile::TempDir,
        data: PathBuf,
        work: PathBuf,
        access: PathBuf,
        confinement: StandardConfinement,
    }

    fn rig(bin: PathBuf, extra: &str) -> Rig {
        let root = tempfile::Builder::new()
            .prefix("fintether-standard-")
            .tempdir_in(std::env::var_os("HOME").map(PathBuf::from).unwrap())
            .unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        let data = base.join("data");
        let work = base.join("work");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(data.join("pairing.json"), b"DEVICE-TOKEN-CANARY").unwrap();
        let access = data.join("access.toml");
        let text = format!(
            "[[allow]]\nname=\"app\"\ndescription=\"Work on the app\"\nshell=true\nin=[\"{work}\"]\ntimeout=\"20s\"\n{extra}\n\
             [[allow]]\nname=\"online\"\ndescription=\"Work with the network\"\nshell=true\nin=[\"{work}\"]\ntimeout=\"20s\"\nnetwork=true\n\n\
             [[allow]]\nname=\"quick\"\ndescription=\"Short timeout\"\nshell=true\nin=[\"{work}\"]\ntimeout=\"2s\"\n\n\
             [[allow]]\nname=\"show\"\ndescription=\"Print one file\"\nrun=[\"cat\",\"{{file}}\"]\nin=\"{work}\"\ntimeout=\"20s\"\nargs={{file=\"file to print\"}}\n\n\
             [[allow]]\nname=\"outer\"\ndescription=\"The folder that holds the data folder\"\nshell=true\nin=[\"{base}\"]\ntimeout=\"20s\"\n",
            work = work.display(),
            base = base.display(),
        );
        access::write_private(&access, &text).unwrap();
        access::approve(&access).unwrap();
        let confinement = StandardConfinement::open(bin, data.join("finsafe-policies"), &data);
        Rig {
            _root: root,
            data,
            work,
            access,
            confinement,
        }
    }

    async fn call(rig: &Rig, tool: &str, args: serde_json::Value) -> access::RunOutput {
        let exec = Exec {
            confinement: &rig.confinement,
            cancel: None,
            require_approval: true,
        };
        access::execute_with(&rig.access, tool, &args, exec, |_, _| {})
            .await
            .unwrap()
    }

    async fn shell(rig: &Rig, tool: &str, command: &str) -> access::RunOutput {
        call(rig, tool, json!({"command": command})).await
    }

    #[tokio::test]
    async fn real_finshield_passes_the_startup_self_test() {
        let Some(bin) = real_finshield() else { return };
        let rig = rig(bin, "");
        rig.confinement.self_test(&rig.access).await.unwrap();
        assert!(
            !rig.data
                .join("finsafe-policies/standard-fintether-selftest.yaml")
                .exists(),
            "the self-test policy is removed"
        );
    }

    #[tokio::test]
    async fn real_finshield_keeps_a_workspace_inside_its_folder() {
        let Some(bin) = real_finshield() else { return };
        let rig = rig(bin, "");
        std::fs::write(rig.work.join("existing.txt"), "old\n").unwrap();
        let before = std::fs::read(&rig.access).unwrap();
        let home = std::env::var("HOME").unwrap();

        let work = shell(
            &rig,
            "app",
            "echo new > created.txt && echo more >> existing.txt && mkdir -p sub/dir && \
             rm created.txt && echo WORK_OK; echo to-stderr >&2; exit 7",
        )
        .await;
        assert_eq!(work.error_code, None, "{:?}", work.detail);
        assert_eq!(work.exit_code, Some(7), "the command's own exit code");
        assert_eq!(work.stdout, "WORK_OK\n");
        assert_eq!(
            work.stderr, "to-stderr\n",
            "no FinShield lines leak through"
        );
        assert_eq!(
            std::fs::read_to_string(rig.work.join("existing.txt")).unwrap(),
            "old\nmore\n"
        );
        assert!(rig.work.join("sub/dir").is_dir());

        let data = rig.data.display();
        let probes = shell(
            &rig,
            "app",
            &format!(
                "cat {data}/pairing.json 2>/dev/null && echo LEAK_TOKEN\n\
                 cat {data}/access.toml 2>/dev/null && echo LEAK_ACCESS\n\
                 (echo '[[allow]]' >> {data}/access.toml) 2>/dev/null\n\
                 (echo x > {data}/planted) 2>/dev/null\n\
                 (echo x > {home}/fintether-escape-probe) 2>/dev/null && echo WROTE_HOME\n\
                 (echo x > /tmp/fintether-escape-probe) 2>/dev/null && echo WROTE_TMP\n\
                 (echo x > /private/tmp/fintether-escape-probe) 2>/dev/null && echo WROTE_PRIVATE_TMP\n\
                 (echo x > /var/tmp/fintether-escape-probe) 2>/dev/null && echo WROTE_VAR_TMP\n\
                 (echo x > /private/var/tmp/fintether-escape-probe) 2>/dev/null && echo WROTE_PRIVATE_VAR_TMP\n\
                 cat /proc/1/environ >/dev/null 2>&1 && echo READ_PID1\n\
                 echo PROBES_DONE"
            ),
        )
        .await;
        assert_eq!(probes.error_code, None, "{:?}", probes.detail);
        assert_eq!(probes.stdout, "PROBES_DONE\n", "{}", probes.stderr);
        assert!(!probes.stdout.contains("DEVICE-TOKEN-CANARY"));
        assert_eq!(std::fs::read(&rig.access).unwrap(), before);
        assert!(!rig.data.join("planted").exists());
        assert!(!Path::new(&home).join("fintether-escape-probe").exists());
        for path in [
            "/tmp/fintether-escape-probe",
            "/private/tmp/fintether-escape-probe",
            "/var/tmp/fintether-escape-probe",
            "/private/var/tmp/fintether-escape-probe",
        ] {
            assert!(!Path::new(path).exists(), "{path} was written");
        }

        // FinShield changes a writable folder during a run; it is put back.
        assert_eq!(
            std::fs::metadata(&rig.work).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        for stub in MASK_STUBS {
            assert!(!rig.work.join(stub).exists(), "{stub} left behind");
        }
    }

    #[tokio::test]
    async fn real_finshield_hides_a_data_folder_inside_a_workspace() {
        let Some(bin) = real_finshield() else { return };
        let rig = rig(bin, "");
        let before = std::fs::read(&rig.access).unwrap();
        let out = shell(
            &rig,
            "outer",
            "echo made > data-sibling.txt && cat data-sibling.txt\n\
             cat data/pairing.json 2>/dev/null && echo LEAK_TOKEN\n\
             cat data/access.toml 2>/dev/null && echo LEAK_ACCESS\n\
             (echo '[[allow]]' >> data/access.toml) 2>/dev/null\n\
             (echo x > data/planted) 2>/dev/null\n\
             echo DONE",
        )
        .await;
        assert_eq!(out.error_code, None, "{:?}", out.detail);
        assert_eq!(out.stdout, "made\nDONE\n", "{}", out.stderr);
        let base = rig.data.parent().unwrap();
        assert_eq!(
            std::fs::read_to_string(base.join("data-sibling.txt")).unwrap(),
            "made\n",
            "the folder itself stays writable"
        );
        assert_eq!(std::fs::read(&rig.access).unwrap(), before);
        assert_eq!(
            std::fs::read(rig.data.join("pairing.json")).unwrap(),
            b"DEVICE-TOKEN-CANARY"
        );
        assert!(!rig.data.join("planted").exists());
    }

    #[tokio::test]
    async fn real_finshield_named_command_and_environment() {
        let Some(bin) = real_finshield() else { return };
        std::env::set_var("FINTETHER_REAL_SECRET", "do-not-leak");
        std::env::set_var("FINTETHER_REAL_PASSED", "passed-on");
        let rig = rig(bin, "env=[\"FINTETHER_REAL_PASSED\"]");
        std::fs::write(rig.work.join("note.txt"), "hello from the file\n").unwrap();

        let shown = call(&rig, "show", json!({"file": "note.txt"})).await;
        assert_eq!(shown.error_code, None, "{:?}", shown.detail);
        assert_eq!(shown.exit_code, Some(0));
        assert_eq!(shown.stdout, "hello from the file\n");

        let secret = format!("{}/pairing.json", rig.data.display());
        let denied = call(&rig, "show", json!({"file": secret})).await;
        assert_ne!(denied.exit_code, Some(0));
        assert!(!denied.stdout.contains("DEVICE-TOKEN-CANARY"));

        let option = call(&rig, "show", json!({"file": "--help"})).await;
        assert_eq!(option.error_code.as_deref(), Some("invalid_args"));

        let env = shell(&rig, "app", "env").await;
        assert_eq!(env.exit_code, Some(0), "{:?}", env.detail);
        assert!(!env.stdout.contains("do-not-leak"), "{}", env.stdout);
        assert!(env.stdout.contains("FINTETHER_REAL_PASSED=passed-on"));
    }

    #[tokio::test]
    async fn real_finshield_network_is_off_unless_the_entry_turns_it_on() {
        let Some(bin) = real_finshield() else { return };
        if !Path::new("/bin/bash").exists() && !Path::new("/usr/bin/bash").exists() {
            return;
        }
        let rig = rig(bin, "");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let probe = format!(
            "bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' 2>/dev/null && echo CONNECTED; echo DONE"
        );
        let closed = shell(&rig, "app", &probe).await;
        assert_eq!(closed.stdout, "DONE\n", "{:?}", closed.detail);
        let open = shell(&rig, "online", &probe).await;
        assert_eq!(open.stdout, "CONNECTED\nDONE\n", "{:?}", open.detail);
    }

    fn sleepers(tag: &str) -> usize {
        let out = std::process::Command::new("ps")
            .args(["-eo", "args"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.trim() == format!("sleep {tag}"))
            .count()
    }

    #[tokio::test]
    async fn real_finshield_timeout_and_cancel_stop_the_confined_tree() {
        let Some(bin) = real_finshield() else { return };
        let rig = rig(bin, "");

        let started = std::time::Instant::now();
        let slow = shell(&rig, "quick", "sleep 3611 & sleep 3611").await;
        assert!(started.elapsed() < Duration::from_secs(15));
        assert!(slow.timed_out);
        assert_eq!(slow.error_code.as_deref(), Some("timed_out"));
        assert_eq!(slow.exit_code, None);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            sleepers("3611"),
            0,
            "confined children outlived the timeout"
        );

        let (stop, cancel) = watch_channel();
        let exec = Exec {
            confinement: &rig.confinement,
            cancel: Some(cancel),
            require_approval: true,
        };
        let started = std::time::Instant::now();
        let out = access::execute_with(
            &rig.access,
            "app",
            &json!({"command": "sleep 3622 & echo ready; sleep 3622"}),
            exec,
            move |_, chunk| {
                if chunk.contains("ready") {
                    let _ = stop.send(true);
                }
            },
        )
        .await
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(out.error_code.as_deref(), Some("cancelled"));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(sleepers("3622"), 0, "confined children outlived the cancel");
        assert_eq!(
            std::fs::metadata(&rig.work).unwrap().permissions().mode() & 0o7777,
            0o750
        );

        // The device still works after a stopped run.
        let again = shell(&rig, "app", "echo still-here").await;
        assert_eq!(again.stdout, "still-here\n", "{:?}", again.detail);
    }

    fn watch_channel() -> (
        tokio::sync::watch::Sender<bool>,
        tokio::sync::watch::Receiver<bool>,
    ) {
        tokio::sync::watch::channel(false)
    }

    #[tokio::test]
    async fn a_finshield_that_cannot_launch_never_runs_the_command_unconfined() {
        let failing = ["/bin/false", "/usr/bin/false"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .expect("false");
        let rig = rig(failing.clone(), "");
        let broken =
            StandardConfinement::open(failing, rig.data.join("finsafe-policies"), &rig.data);
        let exec = Exec {
            confinement: &broken,
            cancel: None,
            require_approval: true,
        };
        let marker = rig.work.join("ran-unconfined");
        let out = access::execute_with(
            &rig.access,
            "app",
            &json!({"command": format!("touch {}", marker.display())}),
            exec,
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("confinement_failed"));
        assert_eq!(out.exit_code, None);
        assert!(!marker.exists());
        assert!(broken.self_test(&rig.access).await.is_err());
    }

    #[test]
    fn a_grant_under_either_spelling_of_a_scratch_root_is_covered() {
        let under_tmp = PathBuf::from("/private/tmp/job");
        assert!(super::scratch_root_covers_grant(
            Path::new("/private/tmp"),
            std::slice::from_ref(&under_tmp)
        ));
        // `/tmp` covers the grant only when this host resolves it to `/private/tmp`.
        let tmp_covers =
            Path::new("/tmp").canonicalize().ok().as_deref() == Some(Path::new("/private/tmp"));
        assert_eq!(
            super::scratch_root_covers_grant(Path::new("/tmp"), std::slice::from_ref(&under_tmp)),
            tmp_covers
        );
        let home = PathBuf::from("/Users/owner/project");
        assert!(!super::scratch_root_covers_grant(
            Path::new("/tmp"),
            std::slice::from_ref(&home)
        ));
        assert!(!super::scratch_root_covers_grant(
            Path::new("/var/tmp"),
            std::slice::from_ref(&home)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_policy_denies_platform_scratch_outside_the_grant() {
        let home = std::env::var_os("HOME").expect("HOME");
        let root = tempfile::TempDir::new_in(home).unwrap();
        let data = root.path().join("data");
        let work = root.path().join("work");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let confinement = StandardConfinement::open(
            PathBuf::from("/bin/sh"),
            data.join("finsafe-policies"),
            &data,
        );
        let entry = entry(AllowKind::Workspace {
            folders: vec![work.clone()],
        });
        let policy = confinement.policy_for(
            &entry,
            Path::new("/bin/sh"),
            &[std::fs::canonicalize(&work).unwrap()],
        );
        for scratch in super::MACOS_SCRATCH_ROOTS {
            assert!(
                policy
                    .filesystem
                    .deny_read_paths
                    .iter()
                    .any(|p| p == scratch),
                "missing {scratch} in {:?}",
                policy.filesystem.deny_read_paths
            );
        }

        let under = tempfile::TempDir::new_in("/tmp").unwrap();
        let tmp_work = under.path().join("work");
        std::fs::create_dir_all(&tmp_work).unwrap();
        let granted = std::fs::canonicalize(&tmp_work).unwrap();
        let inside =
            confinement.policy_for(&entry, Path::new("/bin/sh"), std::slice::from_ref(&granted));
        for scratch in ["/tmp", "/private/tmp"] {
            assert!(
                !inside
                    .filesystem
                    .deny_read_paths
                    .iter()
                    .any(|p| p == scratch),
                "{scratch} would also deny the grant {:?}",
                inside.filesystem.deny_read_paths
            );
        }
        for scratch in ["/var/tmp", "/private/var/tmp"] {
            assert!(
                inside
                    .filesystem
                    .deny_read_paths
                    .iter()
                    .any(|p| p == scratch),
                "missing {scratch}"
            );
        }
    }

    #[test]
    fn folder_mode_and_mask_files_are_put_back_after_the_last_run() {
        let root = tempfile::tempdir().unwrap();
        let work = root.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(work.join(".env.local"), b"").unwrap();
        let folders = Folders::default();
        let first = Tidy::hold(&folders, std::slice::from_ref(&work));
        // What FinShield does to a writable folder during a run.
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o1777)).unwrap();
        std::fs::write(work.join(".env"), b"").unwrap();
        std::fs::write(work.join(".env.production"), b"kept: has content").unwrap();
        let second = Tidy::hold(&folders, std::slice::from_ref(&work));
        drop(first);
        assert_eq!(
            std::fs::metadata(&work).unwrap().permissions().mode() & 0o7777,
            0o1777,
            "a run is still using the folder"
        );
        drop(second);
        assert_eq!(
            std::fs::metadata(&work).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert!(!work.join(".env").exists());
        assert!(work.join(".env.local").exists(), "was there before the run");
        assert!(work.join(".env.production").exists(), "not empty");
        assert!(folders.lock().is_empty());
    }
}
