use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::declared_tools::ToolDecl;

use super::invoker::finsafe_mcp_stdio_mode;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrapperPolicyFile {
    pub schema_version: u32,
    pub kind: String,
    pub program_mode: String,
    #[serde(default)]
    pub degrade: DegradePolicy,
    #[serde(default)]
    pub audit: AuditPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdio: Option<StdioPolicy>,
    pub network: String,
    #[serde(default)]
    pub resources: ResourcesPolicy,
    pub filesystem: FilesystemPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DegradePolicy {
    #[serde(default = "default_true")]
    pub allow_fallback: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StdioPolicy {
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResourcesPolicy {
    #[serde(default = "default_mem")]
    pub memory_max: String,
    #[serde(default = "default_pids")]
    pub pids_max: String,
    #[serde(default = "default_cpu")]
    pub cpu_max: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

fn default_mem() -> String {
    "512M".into()
}
fn default_pids() -> String {
    "64".into()
}
fn default_cpu() -> String {
    "100000 100000".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemPolicy {
    #[serde(default)]
    pub read_only_paths: Vec<String>,
    #[serde(default)]
    pub read_write_paths: Vec<String>,
    /// FinSafe v0.11.x read denials (Seatbelt / landlock); distinct from write globs.
    #[serde(default)]
    pub deny_read_paths: Vec<String>,
    #[serde(default, rename = "deny_write_globs")]
    pub deny_globs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditPolicy {
    #[serde(default)]
    pub require_policy_digest: bool,
    #[serde(default)]
    pub require_resolved_posture: bool,
}

#[derive(Debug, Clone)]
pub struct PolicyRoots {
    pub read_root: PathBuf,
    pub sandbox_root: PathBuf,
    pub data_dir: PathBuf,
    // Canonical policy-file root kept on the public roots struct; builders do
    // not read it today.
    #[allow(dead_code)]
    pub policy_dir: PathBuf,
    /// Existing files and folders the wrapped program must neither read nor
    /// change, listed one by one. Used when the writable sandbox lives inside
    /// the data folder, where a single rule over the data folder would also
    /// cover the sandbox.
    pub protected: Vec<PathBuf>,
    /// Folders the program may read that are not `read_root`. Guarded runs
    /// list the managed runtimes and frozen snapshots here. Seatbelt only
    /// allows reads that a policy names, so these have to be explicit.
    pub readable: Vec<PathBuf>,
}

impl PolicyRoots {
    /// Paths written into FinSafe wrapper YAML must match FinSafe's internal path spelling
    /// (macOS: `/var/folders/…` vs `/private/var/folders/…` breaks deny_read glob expansion).
    pub fn from_daemon_paths(
        read_root: PathBuf,
        sandbox_root: PathBuf,
        data_dir: PathBuf,
        policy_dir: PathBuf,
    ) -> Self {
        Self {
            read_root: canonicalize_policy_root(&read_root),
            sandbox_root: canonicalize_policy_root(&sandbox_root),
            data_dir: canonicalize_policy_root(&data_dir),
            policy_dir: canonicalize_policy_root(&policy_dir),
            protected: Vec::new(),
            readable: Vec::new(),
        }
    }

    /// Write denials for one policy. FinShield makes a whole writable folder
    /// read-only when a write-deny glob matches a file inside it, so no glob
    /// may reach into a sandbox the policy makes writable.
    fn deny_write_globs(&self, sandbox_writable: bool) -> Vec<String> {
        let data = canonicalize_policy_root(&self.data_dir);
        let sandbox = canonicalize_policy_root(&self.sandbox_root);
        let mut globs = Vec::new();
        if !(sandbox_writable && sandbox.starts_with(&data)) {
            globs.push(format!("{}/**", data.display()));
        }
        for path in &self.protected {
            let path = canonicalize_policy_root(path);
            if sandbox.starts_with(&path) {
                continue;
            }
            if path.is_dir() {
                globs.push(format!("{}/**", path.display()));
            } else {
                globs.push(path.display().to_string());
            }
        }
        globs.push("**/.ssh/**".into());
        globs.push("**/id_rsa*".into());
        if !sandbox_writable {
            globs.push(format!("{}/**", sandbox.display()));
        }
        globs
    }

    /// Literal read denials for the protected paths. On Linux FinShield mounts
    /// an empty overlay over a denied folder and refuses a denied file. On
    /// macOS the same entries become Seatbelt read and write denials, which
    /// are emitted after the path allows, so they win over the platform
    /// profile. Windows guarded mode is refused and gets no denials.
    fn protected_read_denials(&self) -> Vec<String> {
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            return Vec::new();
        }
        let sandbox = canonicalize_policy_root(&self.sandbox_root);
        self.protected
            .iter()
            .map(|path| canonicalize_policy_root(path))
            .filter(|path| !sandbox.starts_with(path))
            .map(|path| path.display().to_string())
            .collect()
    }

    // The macOS `return` is required: a non-macOS tail expression follows under cfg.
    #[cfg_attr(target_os = "macos", allow(clippy::needless_return))]
    fn host_read_paths(&self) -> Vec<String> {
        #[cfg(target_os = "macos")]
        {
            return vec![
                "/usr".into(),
                "/bin".into(),
                "/sbin".into(),
                "/lib".into(),
                "/lib64".into(),
                "/opt/homebrew".into(),
            ];
        }
        #[cfg(not(target_os = "macos"))]
        vec![
            "/usr".into(),
            "/bin".into(),
            "/sbin".into(),
            "/lib".into(),
            "/lib64".into(),
        ]
    }
}

/// FinSafe requires absolute program locations under `read_only_paths` (not just `PATH`).
/// Extra read denials scoped to the device sandbox writable root (valid under FinSafe #217).
/// Compile-time placeholders only (see `docs/finsafe-backend.md`); not a runtime secret guard.
const DENY_READ_ANCHOR_DIR: &str = ".fintether/deny-read-anchor";

/// Resolve symlinks on the longest existing prefix and append any not-yet-created tail.
pub fn canonicalize_policy_root(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return path.to_path_buf();
    }
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    let mut resolved = PathBuf::new();
    let mut cursor = PathBuf::new();
    for comp in path.components() {
        cursor.push(comp);
        match std::fs::canonicalize(&cursor) {
            Ok(c) => resolved = c,
            Err(_) => {
                if resolved.as_os_str().is_empty() {
                    resolved = cursor.clone();
                } else {
                    resolved.push(comp);
                }
            }
        }
    }
    if resolved.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        resolved
    }
}

fn finsafe_policy_path(path: &Path) -> String {
    canonicalize_policy_root(path).display().to_string()
}

pub fn deny_read_paths_under_writable(roots: &PolicyRoots) -> Vec<String> {
    let base = finsafe_policy_path(&roots.sandbox_root);
    let mut paths = roots.protected_read_denials();
    paths.push(format!("{base}/**/.env"));
    paths.push(format!("{base}/**/.ssh/**"));
    paths
}

/// Entries of `dir` that a program working in `sandbox` has no business
/// with: everything except the folders named in `keep` and the folder that
/// leads to the sandbox.
pub fn entries_to_protect(dir: &Path, sandbox: &Path, keep: &[&str]) -> Vec<PathBuf> {
    let sandbox = canonicalize_policy_root(sandbox);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            !keep
                .iter()
                .any(|name| entry.file_name().to_str() == Some(name))
        })
        .map(|entry| canonicalize_policy_root(&entry.path()))
        .filter(|path| !sandbox.starts_with(path))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn parse_semver_triple(s: &str) -> Option<(u32, u32, u32)> {
    let core = s.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next()?.parse().ok()?;
    let c: u32 = parts.next().unwrap_or("0").parse().ok()?;
    Some((a, b, c))
}

fn semver_at_least(have: &str, min: (u32, u32, u32)) -> bool {
    parse_semver_triple(have).map(|h| h >= min).unwrap_or(false)
}

/// FinSafe ≥0.11.17 matches deny_read globs at runtime without compile-time anchor files (observed on Mac Seatbelt).
pub fn finsafe_runtime_deny_globs_without_anchors(finsafe_bin: &Path) -> bool {
    let out = match Command::new(finsafe_bin).arg("--version").output() {
        Ok(o) => o,
        Err(_) => return false,
    };
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    if text.trim().is_empty() {
        text = String::from_utf8_lossy(&out.stderr).into_owned();
    }
    for token in text.split_whitespace() {
        if token.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return semver_at_least(token, (0, 11, 17));
        }
    }
    false
}

/// Placeholder files so FinSafe compile-time deny_read glob validation succeeds on an empty sandbox.
pub fn ensure_sandbox_deny_read_anchors(roots: &PolicyRoots) -> std::io::Result<()> {
    let anchor = roots.sandbox_root.join(DENY_READ_ANCHOR_DIR);
    let dot_env = anchor.join(".env");
    let ssh_dir = anchor.join(".ssh");
    let ssh_file = ssh_dir.join("_anchor");
    std::fs::create_dir_all(&ssh_dir)?;
    const MARKER: &[u8] = b"# fintether deny-read compile anchor (not a credential)\n";
    if !dot_env.exists() {
        std::fs::write(&dot_env, MARKER)?;
    }
    if !ssh_file.exists() {
        std::fs::write(&ssh_file, MARKER)?;
    }
    Ok(())
}

pub fn finsafe_allow_program_paths(program: &str) -> Vec<String> {
    let p = Path::new(program);
    if !p.is_absolute() {
        return vec![];
    }
    let mut out = Vec::new();
    if let Ok(canon) = std::fs::canonicalize(p) {
        out.push(canon.display().to_string());
        if let Some(parent) = canon.parent() {
            out.push(parent.display().to_string());
        }
    } else {
        out.push(program.to_string());
        if let Some(parent) = p.parent() {
            out.push(parent.display().to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn policy_digest(yaml: &str) -> String {
    let mut h = Sha256::new();
    h.update(yaml.as_bytes());
    format!("sha256:{}", hex::encode(h.finalize()))
}

pub fn write_policy_file(
    dir: &Path,
    name: &str,
    policy: &WrapperPolicyFile,
) -> anyhow::Result<(PathBuf, String)> {
    std::fs::create_dir_all(dir)?;
    let yaml = serde_yaml::to_string(policy)?;
    let digest = policy_digest(&yaml);
    let path = dir.join(format!("{name}.yaml"));
    write_owner_only(&path, yaml.as_bytes())?;
    Ok((path, digest))
}

fn write_owner_only(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(path)?;
        std::io::Write::write_all(&mut f, bytes)?;
        f.sync_all()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

fn shell_policy(
    roots: &PolicyRoots,
    program_mode: &str,
    network: &str,
    mut read_only: Vec<String>,
    read_write: Vec<String>,
    timeout_ms: Option<u64>,
    stdio: Option<StdioPolicy>,
) -> WrapperPolicyFile {
    for path in &roots.readable {
        let shown = finsafe_policy_path(path);
        if !read_only.contains(&shown) {
            read_only.push(shown);
        }
    }
    let sandbox_writable = read_write.contains(&finsafe_policy_path(&roots.sandbox_root));
    let deny_write = roots.deny_write_globs(sandbox_writable);
    // FinSafe 0.11.x: every `deny_read_paths` glob must lie under a `read_write_paths` root (#217).
    // Keep `data_dir` out of read/allow roots and block it via `deny_globs` (write posture), not
    // host-wide `deny_read_paths` when there is no matching writable root (see
    // `deny_read_paths_under_writable` for sandbox-scoped read denials).
    let deny_read: Vec<String> = Vec::new();
    WrapperPolicyFile {
        schema_version: 1,
        kind: "local-wrapper".into(),
        program_mode: program_mode.into(),
        degrade: DegradePolicy {
            allow_fallback: true,
        },
        audit: AuditPolicy {
            require_policy_digest: true,
            require_resolved_posture: true,
        },
        stdio,
        network: network.into(),
        resources: ResourcesPolicy {
            memory_max: "512M".into(),
            pids_max: if program_mode == "interactive" {
                "256".into()
            } else {
                "64".into()
            },
            cpu_max: "100000 100000".into(),
            timeout_ms,
        },
        filesystem: FilesystemPolicy {
            read_only_paths: read_only,
            read_write_paths: read_write,
            deny_read_paths: deny_read,
            deny_globs: deny_write,
        },
    }
}

/// FinShield wrapper for pinned catalog/recipe HTTPS fetches (network enabled, RW scratch only).
pub fn policy_for_environment_https_fetch(
    roots: &PolicyRoots,
    program: &str,
    timeout_secs: u64,
) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.read_root));
    read_only.extend(finsafe_allow_program_paths(program));
    let read_write = vec![finsafe_policy_path(&roots.sandbox_root)];
    let mut policy = shell_policy(
        roots,
        "short-lived",
        "host",
        read_only,
        read_write,
        Some(timeout_secs.saturating_mul(1000)),
        Some(StdioPolicy {
            mode: finsafe_stdio_capture_mode(),
        }),
    );
    policy.degrade.allow_fallback = false;
    policy.filesystem.deny_read_paths = deny_read_paths_under_writable(roots);
    policy
}

/// FinShield wrapper for frozen environment recipe commands (offline pip/npm, probes).
pub fn policy_for_environment_prep(
    roots: &PolicyRoots,
    program: &str,
    timeout_secs: u64,
) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.read_root));
    read_only.extend(finsafe_allow_program_paths(program));
    let read_write = vec![finsafe_policy_path(&roots.sandbox_root)];
    let mut policy = shell_policy(
        roots,
        "short-lived",
        "none",
        read_only,
        read_write,
        Some(timeout_secs.saturating_mul(1000)),
        Some(StdioPolicy {
            mode: finsafe_stdio_capture_mode(),
        }),
    );
    policy.degrade.allow_fallback = false;
    policy.filesystem.deny_read_paths = deny_read_paths_under_writable(roots);
    policy
}

/// FinShield wrapper for an owner-authorized workspace task step (short-lived, RW sandbox).
/// `network` is the owner choice: `none` (default) or `host`.
pub fn policy_for_workspace_task(
    roots: &PolicyRoots,
    program: &str,
    timeout_secs: u64,
    network: &str,
) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.read_root));
    read_only.extend(finsafe_allow_program_paths(program));
    let read_write = vec![finsafe_policy_path(&roots.sandbox_root)];
    let network = if network == "host" { "host" } else { "none" };
    let mut policy = shell_policy(
        roots,
        "short-lived",
        network,
        read_only,
        read_write,
        Some(timeout_secs.saturating_mul(1000)),
        Some(StdioPolicy {
            mode: finsafe_stdio_capture_mode(),
        }),
    );
    policy.degrade.allow_fallback = false;
    policy.filesystem.deny_read_paths = deny_read_paths_under_writable(roots);
    policy
}

pub fn policy_for_declared_tool(
    roots: &PolicyRoots,
    decl: &ToolDecl,
    long_running: bool,
) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.read_root));
    if let Some(cwd) = &decl.cwd {
        read_only.push(cwd.clone());
    }
    read_only.extend(finsafe_allow_program_paths(&decl.command));
    let read_write = if long_running {
        vec![finsafe_policy_path(&roots.sandbox_root)]
    } else {
        vec![]
    };
    let mode = if long_running {
        "interactive"
    } else {
        "short-lived"
    };
    let mut policy = shell_policy(
        roots,
        mode,
        if long_running { "host" } else { "none" },
        read_only,
        read_write,
        Some(decl.timeout_secs.max(1) * 1000),
        Some(StdioPolicy {
            mode: if long_running {
                "inherit".into()
            } else {
                finsafe_stdio_capture_mode()
            },
        }),
    );
    if long_running {
        policy.filesystem.deny_read_paths = deny_read_paths_under_writable(roots);
    }
    policy
}

fn finsafe_stdio_capture_mode() -> String {
    #[cfg(unix)]
    {
        "capture".into()
    }
    #[cfg(windows)]
    {
        "pipe".into()
    }
}

pub fn policy_for_mcp_server(roots: &PolicyRoots, decl: &ToolDecl) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.read_root));
    if let Some(cwd) = &decl.cwd {
        read_only.push(cwd.clone());
    }
    read_only.extend(finsafe_allow_program_paths(&decl.command));
    read_only.sort();
    read_only.dedup();
    // FinSafe 0.11.x: `finsafe run` requires `program_mode: short-lived`; `interactive` pairs with
    // `self-confine` (long-lived TTY brokers). MCP stdio mode is OS-specific (see `finsafe_mcp_stdio_mode`).
    let mut p = shell_policy(
        roots,
        "short-lived",
        "host",
        read_only,
        vec![finsafe_policy_path(&roots.sandbox_root)],
        None,
        Some(StdioPolicy {
            mode: finsafe_mcp_stdio_mode().into(),
        }),
    );
    p.filesystem.deny_read_paths = deny_read_paths_under_writable(roots);
    p.resources.pids_max = "256".into();
    p.resources.memory_max = "1G".into();
    p
}

pub fn policy_for_fs_read(roots: &PolicyRoots) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.read_root));
    #[cfg(unix)]
    {
        read_only.extend(finsafe_allow_program_paths("/bin/cat"));
        read_only.extend(finsafe_allow_program_paths("/bin/ls"));
    }
    shell_policy(
        roots,
        "short-lived",
        "none",
        read_only,
        vec![],
        Some(30_000),
        Some(StdioPolicy {
            mode: finsafe_stdio_capture_mode(),
        }),
    )
}

/// Read-only FinShield posture for `cat`/`type` against the device sandbox root (no `cp`/`rm`,
/// no `read_write_paths`). Used for `fs_read` and `fs_write` stale-hash prechecks when the target
/// root is the sandbox, including when read and write roots are the same path.
pub fn policy_for_fs_sandbox_read(roots: &PolicyRoots) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.sandbox_root));
    #[cfg(unix)]
    {
        read_only.extend(finsafe_allow_program_paths("/bin/cat"));
    }
    #[cfg(windows)]
    {
        read_only.extend(finsafe_allow_program_paths(
            "C:\\Windows\\System32\\cmd.exe",
        ));
    }
    shell_policy(
        roots,
        "short-lived",
        "none",
        read_only,
        vec![],
        Some(30_000),
        Some(StdioPolicy {
            mode: finsafe_stdio_capture_mode(),
        }),
    )
}

pub fn policy_for_fs_sandbox(roots: &PolicyRoots) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    #[cfg(unix)]
    {
        read_only.extend(finsafe_allow_program_paths("/bin/cp"));
        read_only.extend(finsafe_allow_program_paths("/bin/rm"));
    }
    shell_policy(
        roots,
        "short-lived",
        "none",
        read_only,
        vec![finsafe_policy_path(&roots.sandbox_root)],
        Some(30_000),
        Some(StdioPolicy {
            mode: finsafe_stdio_capture_mode(),
        }),
    )
}

#[allow(dead_code)]
#[cfg(test)]
mod tests {
    use super::*;

    fn sample_roots() -> PolicyRoots {
        PolicyRoots {
            read_root: PathBuf::from("/tmp/read"),
            sandbox_root: PathBuf::from("/tmp/sandbox"),
            data_dir: PathBuf::from("/tmp/data"),
            policy_dir: PathBuf::from("/tmp/policy"),
            protected: Vec::new(),
            readable: Vec::new(),
        }
    }

    #[test]
    fn policy_for_fs_sandbox_read_is_read_only_without_cp_or_rm() {
        let roots = sample_roots();
        let p = policy_for_fs_sandbox_read(&roots);
        assert!(
            p.filesystem.read_write_paths.is_empty(),
            "sandbox read must not grant write roots: {:?}",
            p.filesystem.read_write_paths
        );
        let ro = &p.filesystem.read_only_paths;
        assert!(
            ro.iter()
                .any(|path| path.contains("sandbox") || path.ends_with("/tmp/sandbox")),
            "sandbox root must appear in read_only_paths: {ro:?}"
        );
        assert!(
            !ro.iter()
                .any(|path| path.contains("/bin/cp") || path.ends_with("/cp")),
            "sandbox read must not allow cp: {ro:?}"
        );
        assert!(
            !ro.iter()
                .any(|path| path.contains("/bin/rm") || path.ends_with("/rm")),
            "sandbox read must not allow rm: {ro:?}"
        );
        #[cfg(unix)]
        assert!(
            ro.iter()
                .any(|path| path.contains("/bin/cat") || path.ends_with("/cat")),
            "sandbox read must allow cat: {ro:?}"
        );
        let data = finsafe_policy_path(&roots.data_dir);
        assert!(
            p.filesystem
                .deny_globs
                .iter()
                .any(|g| g.contains(&data) || g.contains("/tmp/data")),
            "data_dir must stay in deny_globs: {:?}",
            p.filesystem.deny_globs
        );
    }

    #[test]
    fn environment_wrapper_policies_fail_closed_and_split_network() {
        let roots = sample_roots();
        let prep = policy_for_environment_prep(&roots, "/bin/true", 5);
        assert!(!prep.degrade.allow_fallback);
        assert_eq!(prep.network.as_str(), "none");
        let fetch = policy_for_environment_https_fetch(&roots, "/usr/bin/curl", 5);
        assert!(!fetch.degrade.allow_fallback);
        assert_eq!(fetch.network.as_str(), "host");
        let offline = policy_for_workspace_task(&roots, "/bin/true", 5, "none");
        assert!(!offline.degrade.allow_fallback);
        assert_eq!(offline.network.as_str(), "none");
        let online = policy_for_workspace_task(&roots, "/bin/true", 5, "host");
        assert_eq!(online.network.as_str(), "host");
    }

    #[test]
    fn shell_policy_omits_unscoped_data_dir_deny_read_globs() {
        let roots = sample_roots();
        let p = shell_policy(
            &roots,
            "short-lived",
            "none",
            vec!["/bin".into()],
            vec![],
            Some(1000),
            None,
        );
        assert!(
            p.filesystem.deny_read_paths.is_empty(),
            "deny_read_paths must be empty without read_write_paths, got {:?}",
            p.filesystem.deny_read_paths
        );
        assert!(
            p.filesystem.deny_globs.iter().any(|g| g.contains("data")),
            "data_dir must stay blocked via deny_globs: {:?}",
            p.filesystem.deny_globs
        );
    }

    /// Guarded workspace layout: the writable sandbox sits inside the data
    /// folder, next to things the program must not reach.
    fn guarded_roots(base: &Path) -> PolicyRoots {
        let data = base.join("data");
        let store = data.join("remote-environments");
        let sandbox = store.join("tmp/.execute-1");
        for dir in [
            &sandbox,
            &store.join("workspaces"),
            &store.join("runtimes"),
            &store.join("snapshots"),
            &data.join("audit"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(data.join("device.key"), "key").unwrap();
        std::fs::write(store.join("events.jsonl"), "{}").unwrap();
        let mut protected = entries_to_protect(&data, &sandbox, &["remote-environments"]);
        protected.extend(entries_to_protect(
            &store,
            &sandbox,
            &["runtimes", "snapshots", "tmp"],
        ));
        let readable = ["runtimes", "snapshots"]
            .into_iter()
            .map(|name| store.join(name))
            .collect();
        PolicyRoots {
            read_root: sandbox.clone(),
            sandbox_root: sandbox,
            data_dir: store,
            policy_dir: data.join("finsafe-policies"),
            protected,
            readable,
        }
    }

    #[test]
    fn entries_to_protect_skips_kept_folders_and_the_way_to_the_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let roots = guarded_roots(&base);
        let data = base.join("data");
        let store = data.join("remote-environments");
        assert_eq!(
            roots.protected,
            vec![
                data.join("audit"),
                data.join("device.key"),
                store.join("events.jsonl"),
                store.join("workspaces"),
            ]
        );
    }

    #[test]
    fn writable_sandbox_inside_the_data_folder_stays_writable_and_alone() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let roots = guarded_roots(&base);
        let data = base.join("data");
        let store = data.join("remote-environments");
        let sandbox = roots.sandbox_root.display().to_string();
        for policy in [
            policy_for_workspace_task(&roots, "/bin/true", 5, "none"),
            policy_for_environment_prep(&roots, "/bin/true", 5),
            policy_for_environment_https_fetch(&roots, "/usr/bin/curl", 5),
        ] {
            let fs = &policy.filesystem;
            assert_eq!(fs.read_write_paths, vec![sandbox.clone()]);
            // FinShield makes the whole writable folder read-only when a
            // write-deny glob matches a file inside it.
            for glob in &fs.deny_globs {
                let prefix = glob.trim_end_matches("/**");
                assert!(
                    !Path::new(&sandbox).starts_with(prefix),
                    "{glob} covers the writable sandbox"
                );
            }
            for expected in [
                format!("{}/**", data.join("audit").display()),
                data.join("device.key").display().to_string(),
                store.join("events.jsonl").display().to_string(),
                format!("{}/**", store.join("workspaces").display()),
                "**/.ssh/**".to_string(),
            ] {
                assert!(fs.deny_globs.contains(&expected), "missing {expected}");
            }
            assert!(
                fs.read_only_paths
                    .contains(&finsafe_policy_path(&store.join("runtimes"))),
                "managed runtimes stay readable: {:?}",
                fs.read_only_paths
            );
            assert!(
                fs.read_only_paths
                    .contains(&finsafe_policy_path(&store.join("snapshots"))),
                "frozen snapshots stay readable: {:?}",
                fs.read_only_paths
            );
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            for expected in [
                data.join("audit"),
                data.join("device.key"),
                store.join("events.jsonl"),
                store.join("workspaces"),
            ] {
                assert!(
                    fs.deny_read_paths.contains(&expected.display().to_string()),
                    "{} is not read-denied",
                    expected.display()
                );
            }
            assert!(
                !fs.deny_read_paths
                    .iter()
                    .any(|p| p.ends_with("/runtimes") || p.ends_with("/snapshots")),
                "runtimes and snapshots must stay readable"
            );
        }
    }

    #[test]
    fn read_only_policies_keep_the_sandbox_and_data_globs() {
        let roots = sample_roots();
        // The policy spells paths the way FinShield resolves them (`/tmp` is
        // `/private/tmp` on macOS).
        let glob = |root: &Path| format!("{}/**", canonicalize_policy_root(root).display());
        let sandbox = glob(&roots.sandbox_root);
        let data = glob(&roots.data_dir);
        let p = policy_for_fs_sandbox_read(&roots);
        assert!(p.filesystem.deny_globs.contains(&sandbox));
        assert!(p.filesystem.deny_globs.contains(&data));
        let rw = policy_for_fs_sandbox(&roots);
        assert!(!rw.filesystem.deny_globs.contains(&sandbox));
        assert!(rw.filesystem.deny_globs.contains(&data));
    }

    fn locate_real_finsafe_for_compile_test() -> Option<std::path::PathBuf> {
        if let Ok(p) = std::env::var("FINSAFE_COMPILE_TEST_BIN") {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
        for candidate in ["/usr/local/bin/finsafe", "/opt/homebrew/bin/finsafe"] {
            let path = PathBuf::from(candidate);
            if !path.is_file() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if name.contains("finsafe_fake") {
                continue;
            }
            return Some(path);
        }
        None
    }

    /// Heuristic: real policy parse/validation errors only — not CLI usage, not bwrap runtime noise.
    fn looks_like_policy_compile_failure(stderr: &str, stdout: &str) -> bool {
        let text = format!("{stderr}\n{stdout}").to_ascii_lowercase();
        if text.contains("no policy file.") {
            return false;
        }
        if text.contains("emitted deny-read") || text.contains("emitted deny_read") {
            return false;
        }
        [
            "read_write_paths",
            "invalid wrapper",
            "scoped under",
            "policy validation failed",
            "failed to parse policy",
            "malformed policy",
            "invalid policy yaml",
            "invalid policy",
        ]
        .iter()
        .any(|needle| text.contains(needle))
    }

    fn looks_like_launch_only_failure(stderr: &str, stdout: &str) -> bool {
        let text = format!("{stderr}\n{stdout}").to_ascii_lowercase();
        [
            "cgroup",
            "bubblewrap",
            "seatbelt",
            "failed to launch",
            "failed to confine",
            "landlock",
            "sandbox launch failed",
            "launch failed",
            "cannot find /bin/true",
            "cannot find /usr/bin/true",
            "cannot find 'true'",
            "emitted deny-read",
            "emitted deny_read",
        ]
        .iter()
        .any(|needle| text.contains(needle))
    }

    #[derive(Debug, PartialEq, Eq)]
    enum FinsafeProbeVerdict {
        Success,
        LaunchOnly,
        CompileFailure,
        Ambiguous,
    }

    fn looks_like_wrong_verb_schema_mismatch(stderr: &str, stdout: &str) -> bool {
        let text = format!("{stderr}\n{stdout}").to_ascii_lowercase();
        text.contains("schema mismatch")
            && (text.contains("program_mode") || text.contains("does not match verb"))
    }

    fn classify_finsafe_probe_output(
        success: bool,
        stderr: &str,
        stdout: &str,
    ) -> FinsafeProbeVerdict {
        if success || stdout.contains("wrapper_policy_digest") {
            return FinsafeProbeVerdict::Success;
        }
        if looks_like_wrong_verb_schema_mismatch(stderr, stdout) {
            return FinsafeProbeVerdict::Ambiguous;
        }
        if looks_like_launch_only_failure(stderr, stdout) {
            return FinsafeProbeVerdict::LaunchOnly;
        }
        if looks_like_policy_compile_failure(stderr, stdout) {
            return FinsafeProbeVerdict::CompileFailure;
        }
        FinsafeProbeVerdict::Ambiguous
    }

    fn missing_real_finsafe_is_fatal(required: bool, located: Option<PathBuf>) -> Option<PathBuf> {
        match located {
            Some(bin) => Some(bin),
            None if required => panic!(
                "FINSAFE_COMPILE_TEST_REQUIRED=1 but no real finsafe CLI found \
                 (set FINSAFE_COMPILE_TEST_BIN)"
            ),
            None => None,
        }
    }

    fn finsafe_compile_test_prerequisites(required: bool) -> Option<PathBuf> {
        missing_real_finsafe_is_fatal(required, locate_real_finsafe_for_compile_test())
    }

    fn resolve_true_executable() -> PathBuf {
        if let Ok(out) = Command::new("sh")
            .arg("-c")
            .arg("command -v true 2>/dev/null || type -p true 2>/dev/null")
            .output()
        {
            if out.status.success() {
                let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !path.is_empty() && Path::new(&path).is_file() {
                    return PathBuf::from(path);
                }
            }
        }
        for candidate in ["/usr/bin/true", "/bin/true"] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return p;
            }
        }
        PathBuf::from("true")
    }

    fn assert_real_finsafe_compiles_policy(bin: &Path, policy: &WrapperPolicyFile, label: &str) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, _) = write_policy_file(dir.path(), label, policy).expect("write policy yaml");
        let true_cmd = resolve_true_executable();
        let verb = crate::finsafe::finsafe_wrapper_verb(&policy.program_mode);

        let mut cmd = Command::new(bin);
        cmd.arg("--json").arg("--policy").arg(&path).arg(verb);
        if verb == "run" {
            #[cfg(unix)]
            cmd.arg("--stdio").arg("capture");
            #[cfg(windows)]
            cmd.arg("--stdio").arg("pipe");
        }
        cmd.arg(&true_cmd);
        let out = cmd
            .output()
            .unwrap_or_else(|e| panic!("spawn {label} compile probe: {e}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        match classify_finsafe_probe_output(out.status.success(), &stderr, &stdout) {
            FinsafeProbeVerdict::Success | FinsafeProbeVerdict::LaunchOnly => {}
            FinsafeProbeVerdict::CompileFailure => {
                panic!("{label} policy compile failed: stderr={stderr} stdout={stdout}")
            }
            FinsafeProbeVerdict::Ambiguous => panic!(
                "{label} ambiguous finsafe probe: status={} stderr={stderr} stdout={stdout}",
                out.status
            ),
        }
    }

    #[test]
    fn generated_policies_compile_on_real_finsafe_when_present() {
        // Optional live test: set FINSAFE_COMPILE_TEST_BIN (and after install-finsafe,
        // FINSAFE_COMPILE_TEST_REQUIRED=1 in CI). Unit tests below cover classifiers without finsafe.
        let required = std::env::var("FINSAFE_COMPILE_TEST_REQUIRED")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let Some(bin) = finsafe_compile_test_prerequisites(required) else {
            eprintln!(
                "SKIP generated_policies_compile_on_real_finsafe_when_present: \
                 set FINSAFE_COMPILE_TEST_BIN or install finsafe 0.11.x on PATH"
            );
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let read = dir.path().join("read");
        let sandbox = dir.path().join("sandbox");
        let data = dir.path().join("data");
        std::fs::create_dir_all(&read).unwrap();
        std::fs::create_dir_all(&sandbox).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let roots = PolicyRoots::from_daemon_paths(
            read,
            sandbox.clone(),
            data,
            dir.path().join("policies"),
        );
        ensure_sandbox_deny_read_anchors(&roots).expect("anchors");
        assert_real_finsafe_compiles_policy(&bin, &policy_for_fs_read(&roots), "fs-read");
        assert_real_finsafe_compiles_policy(
            &bin,
            &policy_for_fs_sandbox_read(&roots),
            "fs-sandbox-read",
        );
        assert_real_finsafe_compiles_policy(&bin, &policy_for_fs_sandbox(&roots), "fs-sandbox");
        let true_cmd = resolve_true_executable().to_string_lossy().into_owned();
        let decl = crate::declared_tools::config::ToolDecl {
            name: "compile-probe".into(),
            description: String::new(),
            kind: crate::declared_tools::config::ToolKind::McpStdio,
            intent: fintether_protocol::tool::ToolIntent::Read,
            command: true_cmd.clone(),
            args_template: vec![],
            cwd: None,
            env: vec![],
            include_tools: vec![],
            exclude_tools: vec![],
            timeout_secs: 5,
            max_output_bytes: 4096,
            long_running: false,
            max_concurrency: 1,
            input_schema: serde_json::json!({}),
        };
        assert_real_finsafe_compiles_policy(
            &bin,
            &policy_for_mcp_server(&roots, &decl),
            "mcp-stdio",
        );
        let cmd = crate::declared_tools::config::ToolDecl {
            name: "compile-cmd".into(),
            description: String::new(),
            kind: crate::declared_tools::config::ToolKind::Command,
            intent: fintether_protocol::tool::ToolIntent::Read,
            command: true_cmd,
            args_template: vec![],
            cwd: None,
            env: vec![],
            include_tools: vec![],
            exclude_tools: vec![],
            timeout_secs: 5,
            max_output_bytes: 4096,
            long_running: false,
            max_concurrency: 1,
            input_schema: serde_json::json!({}),
        };
        assert_real_finsafe_compiles_policy(
            &bin,
            &policy_for_declared_tool(&roots, &cmd, false),
            "declared-short",
        );
        assert_real_finsafe_compiles_policy(
            &bin,
            &policy_for_declared_tool(&roots, &cmd, true),
            "declared-long",
        );
    }

    #[test]
    fn compile_probe_classifier_rejects_cli_usage_as_compile_failure() {
        let stderr = "error: No policy file.\nUsage: finsafe run --policy FILE ...";
        assert!(!looks_like_policy_compile_failure(stderr, ""));
        assert_eq!(
            classify_finsafe_probe_output(false, stderr, ""),
            FinsafeProbeVerdict::Ambiguous
        );
    }

    #[test]
    fn compile_probe_classifier_bwrap_deny_read_noise_is_launch_only() {
        let stderr = "bubblewrap: emitted deny-read globs for filesystem";
        assert!(!looks_like_policy_compile_failure(stderr, ""));
        assert!(looks_like_launch_only_failure(stderr, ""));
        assert_eq!(
            classify_finsafe_probe_output(false, stderr, ""),
            FinsafeProbeVerdict::LaunchOnly
        );
    }

    #[test]
    fn compile_probe_classifier_macos_launch_without_true_is_launch_only() {
        let stderr = "macOS sandbox launch failed: cannot find /bin/true on PATH";
        assert!(looks_like_launch_only_failure(stderr, ""));
        assert!(!looks_like_policy_compile_failure(stderr, ""));
        assert_eq!(
            classify_finsafe_probe_output(false, stderr, ""),
            FinsafeProbeVerdict::LaunchOnly
        );
    }

    #[test]
    fn compile_probe_classifier_cannot_find_true_is_launch_only() {
        let stderr = "failed to launch: cannot find /usr/bin/true in sandbox";
        assert_eq!(
            classify_finsafe_probe_output(false, stderr, ""),
            FinsafeProbeVerdict::LaunchOnly
        );
    }

    #[test]
    fn compile_probe_classifier_real_compile_error() {
        let stderr = "invalid wrapper policy: read_write_paths must be set";
        assert_eq!(
            classify_finsafe_probe_output(false, stderr, ""),
            FinsafeProbeVerdict::CompileFailure
        );
    }

    #[test]
    fn compile_probe_classifier_schema_mismatch_wrong_verb_not_launch_only() {
        let stderr =
            "wrapper policy schema mismatch: program_mode Interactive does not match verb Run";
        assert!(!looks_like_launch_only_failure(stderr, ""));
        assert!(looks_like_wrong_verb_schema_mismatch(stderr, ""));
        assert_eq!(
            classify_finsafe_probe_output(false, stderr, ""),
            FinsafeProbeVerdict::Ambiguous
        );
    }

    #[test]
    fn compile_probe_classifier_success_with_digest() {
        let stdout = r#"{"wrapper_policy_digest":"abc"}"#;
        assert_eq!(
            classify_finsafe_probe_output(false, "", stdout),
            FinsafeProbeVerdict::Success
        );
    }

    #[test]
    #[should_panic(expected = "FINSAFE_COMPILE_TEST_REQUIRED=1")]
    fn compile_test_required_without_binary_fail_closed() {
        let _ = missing_real_finsafe_is_fatal(true, None);
    }

    #[test]
    fn resolve_true_executable_prefers_existing_path() {
        let p = resolve_true_executable();
        if Path::new("/usr/bin/true").is_file() {
            assert_eq!(p, Path::new("/usr/bin/true"));
        } else if Path::new("/bin/true").is_file() {
            assert_eq!(p, Path::new("/bin/true"));
        } else {
            assert!(p == Path::new("true") || p.is_file());
        }
    }

    #[test]
    fn deny_read_paths_under_writable_are_sandbox_scoped() {
        let roots = sample_roots();
        let globs = deny_read_paths_under_writable(&roots);
        assert!(!globs.is_empty());
        for g in &globs {
            assert!(
                g.contains("sandbox") || g.contains("**"),
                "deny_read globs must live under writable roots: {g}"
            );
        }
    }

    #[test]
    fn ensure_sandbox_deny_read_anchors_creates_expected_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let roots = PolicyRoots {
            sandbox_root: dir.path().join("sandbox"),
            ..sample_roots()
        };
        ensure_sandbox_deny_read_anchors(&roots).expect("anchors");
        let dot_env = roots.sandbox_root.join(DENY_READ_ANCHOR_DIR).join(".env");
        let ssh_anchor = roots
            .sandbox_root
            .join(DENY_READ_ANCHOR_DIR)
            .join(".ssh/_anchor");
        assert!(dot_env.is_file(), "expected .env anchor");
        assert!(ssh_anchor.is_file(), "expected .ssh/** anchor");
    }

    #[test]
    fn environment_https_fetch_policy_allows_host_network() {
        let roots = sample_roots();
        let p = policy_for_environment_https_fetch(&roots, "curl", 120);
        assert_eq!(p.network, "host");
        assert_eq!(p.program_mode, "short-lived");
    }

    #[test]
    fn mcp_server_policy_uses_short_lived_with_run_verb() {
        let roots = sample_roots();
        let mut read_only = roots.host_read_paths();
        read_only.extend(finsafe_allow_program_paths("/tmp/tiny_mcp_stdio"));
        let mut p = shell_policy(
            &roots,
            "short-lived",
            "host",
            read_only,
            vec![finsafe_policy_path(&roots.sandbox_root)],
            None,
            Some(StdioPolicy {
                mode: finsafe_mcp_stdio_mode().into(),
            }),
        );
        p.filesystem.deny_read_paths = deny_read_paths_under_writable(&roots);
        p.resources.pids_max = "256".into();
        p.resources.memory_max = "1G".into();
        assert_eq!(
            p.program_mode, "short-lived",
            "mcp_stdio must use short-lived with finsafe run (not interactive/self-confine)"
        );
        assert_eq!(
            p.stdio.as_ref().map(|s| s.mode.as_str()),
            Some(finsafe_mcp_stdio_mode())
        );
        assert_eq!(p.network, "host");
    }

    #[test]
    fn finsafe_allow_program_paths_includes_absolute_binary() {
        let program = if cfg!(windows) {
            std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into())
        } else {
            "/tmp/fintether/target/debug/tiny_mcp_stdio".into()
        };
        let needle = if cfg!(windows) {
            "cmd.exe"
        } else {
            "tiny_mcp_stdio"
        };
        let paths = finsafe_allow_program_paths(&program);
        assert!(paths.iter().any(|x| x.contains(needle)), "{paths:?}");
    }
}

// Helper for an out-of-scope probe wrapper policy; not yet wired to a call site.
#[allow(dead_code)]
pub fn policy_for_out_of_scope_probe(roots: &PolicyRoots) -> WrapperPolicyFile {
    let mut read_only = roots.host_read_paths();
    read_only.push(finsafe_policy_path(&roots.read_root));
    shell_policy(
        roots,
        "short-lived",
        "none",
        read_only,
        vec![],
        Some(10_000),
        Some(StdioPolicy {
            mode: finsafe_stdio_capture_mode(),
        }),
    )
}

#[cfg(test)]
mod canonicalize_tests {
    use super::*;

    #[test]
    fn canonicalize_existing_path_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("sandbox");
        std::fs::create_dir_all(&p).unwrap();
        let c1 = canonicalize_policy_root(&p);
        let c2 = canonicalize_policy_root(&c1);
        assert_eq!(c1, c2);
    }

    #[test]
    fn canonicalize_policy_root_resolves_symlink_to_same_leaf() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir_all(&target).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            let via_link = link.join("sandbox");
            let via_target = target.join("sandbox");
            std::fs::create_dir_all(&via_link).unwrap();
            assert_eq!(
                canonicalize_policy_root(&via_link),
                canonicalize_policy_root(&via_target)
            );
        }
        #[cfg(not(unix))]
        {
            let p = dir.path().join("sandbox");
            std::fs::create_dir_all(&p).unwrap();
            assert_eq!(
                canonicalize_policy_root(&p),
                std::fs::canonicalize(&p).unwrap()
            );
        }
    }

    #[test]
    fn parse_semver_triple_handles_prerelease() {
        assert_eq!(parse_semver_triple("0.11.17"), Some((0, 11, 17)));
        assert_eq!(parse_semver_triple("v0.11.16-rc1"), Some((0, 11, 16)));
        assert!(semver_at_least("0.11.17", (0, 11, 17)));
        assert!(!semver_at_least("0.11.16", (0, 11, 17)));
    }

    #[test]
    fn deny_read_globs_use_canonical_sandbox_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir_all(&target).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        #[cfg(not(unix))]
        std::fs::create_dir_all(&link).unwrap();
        let sandbox = link.join("sandbox");
        std::fs::create_dir_all(&sandbox).unwrap();
        let roots = PolicyRoots::from_daemon_paths(
            dir.path().join("read"),
            sandbox.clone(),
            dir.path().join("data"),
            dir.path().join("policies"),
        );
        let globs = deny_read_paths_under_writable(&roots);
        let canon = canonicalize_policy_root(&sandbox).display().to_string();
        assert!(
            globs.iter().all(|g| g.starts_with(&format!("{canon}/"))),
            "globs must use canonical sandbox prefix: {globs:?} vs {canon}"
        );
    }
}
