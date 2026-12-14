//! Device allow-list (`access.toml`). The device re-reads the file on every call.
//! A name that is not listed does not run. A file the owner has not approved
//! does not run either when the caller asks for the approval check.

mod computer;
pub use computer::{
    image_mime, ComputerInterface, ComputerSpec, ImageOutput, FINSHIELD_UNVERIFIED, MAX_IMAGE_BYTES,
};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

pub const DEFAULT_TIMEOUT: &str = "30m";
pub const MAX_ENTRIES: usize = 32;
pub(crate) const MAX_OUTPUT: usize = 1_048_576;

pub const SHELL_WARNING: &str = "`in` is the starting directory for this shell or workspace entry, not a confinement wall. A command can still reach anything this user account can reach. FinShield, a separate product, can confine commands.";

/// Written beside `access.toml`. Holds the digest of the file the owner approved.
pub const APPROVAL_FILE: &str = "access.approved";
const MAX_EXTRA_DIRS: usize = 16;
const MAX_ENV_NAMES: usize = 16;
/// Variables every command receives from the daemon's environment. Anything
/// else needs the entry's `env` list.
#[cfg(not(windows))]
const BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "TERM", "TMPDIR",
];
/// Windows programs need the system locations and the user's profile folders
/// to start at all. Names match without regard to case, as Windows does.
#[cfg(windows)]
const BASE_ENV: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "USERNAME",
    "USERDOMAIN",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "LANG",
    "TZ",
];
/// Workspace entries run `/bin/sh -c`. Windows has no such shell, and
/// `cmd.exe` quoting differs enough that the entry does not run there.
#[cfg(windows)]
pub const SHELL_UNSUPPORTED: &str =
    "workspace and batch-file entries need a shell; this device runs only named commands";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AccessError {
    #[error("{0}")]
    Invalid(String),
    #[error("access file must not be group or world accessible")]
    Insecure,
    #[error("access file unavailable")]
    Unavailable,
    #[error("access.toml does not match the approved allow-list; review it and run `fintetherd approve-access`")]
    NotApproved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowKind {
    Command {
        run: Vec<String>,
        args: BTreeMap<String, String>,
        cwd: Option<PathBuf>,
    },
    Workspace {
        folders: Vec<PathBuf>,
    },
    /// An installed computer-use program. The agent calls one allowed action.
    Computer(computer::ComputerSpec),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub name: String,
    pub description: String,
    pub kind: AllowKind,
    pub timeout: Duration,
    pub timeout_label: String,
    /// Used when the device confines commands. The network stays off unless this is set.
    pub network: bool,
    /// Used when the device confines commands. Extra folders the command may read.
    pub read: Vec<PathBuf>,
    /// Used when the device confines commands. Extra folders the command may write.
    pub write: Vec<PathBuf>,
    /// Names copied from the daemon's environment in addition to the base set.
    pub env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessFile {
    pub entries: Vec<AllowEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub error_code: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub timeout_label: String,
    /// Device-side explanation of a refusal. It stays on the device.
    pub detail: Option<String>,
    /// Screenshot or other image. Absent for ordinary command output.
    /// Not written to the audit log.
    pub image: Option<ImageOutput>,
    /// Set for a computer-use call. Ordinary entries leave this empty.
    pub action: Option<String>,
}

/// What `execute_with` starts: a program, its arguments, a starting
/// directory and the complete environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, String)>,
}

/// How the device confines an allowed command before it starts.
pub trait Confinement: Send + Sync {
    /// Recorded in audit lines.
    fn label(&self) -> &'static str;
    /// Rewrites the launch so it runs confined. An error refuses the call;
    /// the command never runs unconfined instead.
    fn wrap(&self, entry: &AllowEntry, launch: Launch) -> Result<Confined, String>;
}

pub struct Confined {
    pub launch: Launch,
    pub monitor: Option<Box<dyn Monitor>>,
}

/// Follows a confining wrapper that shares the command's stderr and reports
/// the command's exit code separately from its own.
pub trait Monitor: Send {
    fn started(&mut self, _pid: Option<u32>) {}
    /// The part of one stderr line that belongs to the command. An empty
    /// result drops the line.
    fn command_part<'a>(&mut self, line: &'a str) -> &'a str;
    fn verdict(&mut self, wrapper_exit: Option<i32>) -> Verdict;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Exited(Option<i32>),
    TimedOut,
    /// The wrapper did not confirm that the command ran confined.
    Failed(String),
}

/// Starts the command as it is. This is the path without FinShield.
pub struct Unconfined;

impl Confinement for Unconfined {
    fn label(&self) -> &'static str {
        "none"
    }
    fn wrap(&self, _entry: &AllowEntry, launch: Launch) -> Result<Confined, String> {
        Ok(Confined {
            launch,
            monitor: None,
        })
    }
}

/// Options for [`execute_with`].
pub struct Exec<'a> {
    pub confinement: &'a dyn Confinement,
    /// Stops the command and its process group when the value becomes true.
    pub cancel: Option<tokio::sync::watch::Receiver<bool>>,
    /// Refuse a file that does not match the owner's approval record.
    pub require_approval: bool,
}

#[derive(Debug, Clone)]
pub struct CommandDraft {
    pub name: String,
    pub description: String,
    pub run: Vec<String>,
    pub in_dir: Option<String>,
    pub timeout: Option<String>,
    pub args: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct WorkspaceDraft {
    pub name: String,
    pub description: String,
    pub folders: Vec<String>,
    pub timeout: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InstallSelection {
    pub workspace: Option<WorkspaceDraft>,
    pub commands: Vec<CommandDraft>,
}

impl InstallSelection {
    pub fn needs_shell_warning(&self) -> bool {
        self.workspace.is_some()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDoc {
    #[serde(default)]
    allow: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    name: String,
    description: String,
    #[serde(default)]
    run: Option<Vec<String>>,
    #[serde(default)]
    shell: bool,
    #[serde(default, rename = "in")]
    in_dir: Option<OneOrMany>,
    #[serde(default)]
    timeout: Option<String>,
    #[serde(default)]
    args: BTreeMap<String, String>,
    #[serde(default)]
    network: bool,
    #[serde(default)]
    read: Vec<String>,
    #[serde(default)]
    write: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    /// Installed computer-use program. Mutually exclusive with `run` and `shell`.
    #[serde(default)]
    program: Option<String>,
    /// Actions the program may perform: screenshot, click, type, key.
    #[serde(default)]
    actions: Vec<String>,
    /// `cli` (default) or `mcp`.
    #[serde(default)]
    interface: Option<String>,
    /// Owner-fixed argv templates for a cli program. Not chosen by the agent.
    #[serde(default)]
    argv: BTreeMap<String, Vec<String>>,
    /// Owner-fixed arguments used to start a local MCP server.
    #[serde(default)]
    mcp_args: Vec<String>,
    /// MCP tool name for an action, when it differs from the action name.
    #[serde(default)]
    mcp_tool: BTreeMap<String, String>,
}

pub fn parse_timeout(raw: &str) -> Result<Duration, AccessError> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.len() > 5 {
        return Err(AccessError::Invalid(format!("bad timeout {raw}")));
    }
    let unit = *bytes.last().unwrap();
    let num = &raw[..raw.len() - 1];
    if !num.bytes().all(|b| b.is_ascii_digit()) || num.starts_with('0') {
        return Err(AccessError::Invalid(format!("bad timeout {raw}")));
    }
    let n: u64 = num
        .parse()
        .map_err(|_| AccessError::Invalid(format!("bad timeout {raw}")))?;
    let secs = match unit {
        b's' => n,
        b'm' => n
            .checked_mul(60)
            .ok_or_else(|| AccessError::Invalid(format!("bad timeout {raw}")))?,
        b'h' => n
            .checked_mul(3600)
            .ok_or_else(|| AccessError::Invalid(format!("bad timeout {raw}")))?,
        _ => return Err(AccessError::Invalid(format!("bad timeout {raw}"))),
    };
    if secs == 0 || secs > 24 * 3600 {
        return Err(AccessError::Invalid(format!("bad timeout {raw}")));
    }
    Ok(Duration::from_secs(secs))
}

fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=64).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

fn placeholders(part: &str) -> Result<Vec<String>, AccessError> {
    let mut out = Vec::new();
    let bytes = part.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        let rest = &part[i + 1..];
        let Some(end) = rest.find('}') else {
            return Err(AccessError::Invalid("unclosed placeholder".into()));
        };
        let name = &rest[..end];
        if name.is_empty()
            || !name.as_bytes()[0].is_ascii_alphabetic()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || name.len() > 32
        {
            return Err(AccessError::Invalid(format!("bad placeholder {{{name}}}")));
        }
        out.push(name.to_string());
        i += end + 2;
    }
    Ok(out)
}

pub(crate) fn expand_path(raw: &str) -> Result<PathBuf, AccessError> {
    if raw.is_empty() || raw.contains('\0') || raw.len() > 1024 {
        return Err(AccessError::Invalid("bad in path".into()));
    }
    if raw == "~" || raw.starts_with("~/") {
        let home = std::env::var_os("HOME")
            .or_else(|| {
                if cfg!(windows) {
                    std::env::var_os("USERPROFILE")
                } else {
                    None
                }
            })
            .ok_or_else(|| AccessError::Invalid("home directory unavailable for ~".into()))?;
        let mut path = PathBuf::from(home);
        if let Some(rest) = raw.strip_prefix("~/") {
            if !rest.is_empty() {
                path.push(rest);
            }
        }
        return Ok(path);
    }
    if raw.starts_with('~') {
        return Err(AccessError::Invalid(
            "only ~/ paths expand; ~user is not accepted".into(),
        ));
    }
    Ok(PathBuf::from(raw))
}

fn dirs_of(value: &Option<OneOrMany>) -> Result<Vec<PathBuf>, AccessError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let raws = match value {
        OneOrMany::One(s) => vec![s.clone()],
        OneOrMany::Many(v) => v.clone(),
    };
    if raws.is_empty() || raws.len() > 16 {
        return Err(AccessError::Invalid(
            "in must list 1 to 16 directories".into(),
        ));
    }
    raws.iter().map(|s| expand_path(s)).collect()
}

fn extra_dirs(entry: &str, field: &str, raws: &[String]) -> Result<Vec<PathBuf>, AccessError> {
    if raws.len() > MAX_EXTRA_DIRS {
        return Err(AccessError::Invalid(format!(
            "{entry}: {field} lists at most {MAX_EXTRA_DIRS} folders"
        )));
    }
    raws.iter()
        .map(|raw| {
            let path = expand_path(raw)?;
            if !path.is_absolute() {
                return Err(AccessError::Invalid(format!(
                    "{entry}: {field} needs absolute or ~/ paths"
                )));
            }
            Ok(path)
        })
        .collect()
}

fn env_names(entry: &str, raws: Vec<String>) -> Result<Vec<String>, AccessError> {
    if raws.len() > MAX_ENV_NAMES {
        return Err(AccessError::Invalid(format!(
            "{entry}: env lists at most {MAX_ENV_NAMES} names"
        )));
    }
    for name in &raws {
        let b = name.as_bytes();
        let ok = (1..=64).contains(&b.len())
            && (b[0].is_ascii_alphabetic() || b[0] == b'_')
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
        if !ok {
            return Err(AccessError::Invalid(format!(
                "{entry}: bad env name {name}"
            )));
        }
    }
    Ok(raws)
}

pub fn load_str(text: &str) -> Result<AccessFile, AccessError> {
    let doc: FileDoc = toml::from_str(text).map_err(|e| AccessError::Invalid(e.to_string()))?;
    if doc.allow.is_empty() || doc.allow.len() > MAX_ENTRIES {
        return Err(AccessError::Invalid(
            "allow-list needs 1 to 32 entries".into(),
        ));
    }
    let mut names = BTreeSet::new();
    let mut entries = Vec::with_capacity(doc.allow.len());
    for raw in doc.allow {
        if !valid_name(&raw.name) {
            return Err(AccessError::Invalid(format!("bad name {}", raw.name)));
        }
        if !names.insert(raw.name.clone()) {
            return Err(AccessError::Invalid(format!("duplicate name {}", raw.name)));
        }
        if raw.description.is_empty() || raw.description.len() > 512 {
            return Err(AccessError::Invalid(format!(
                "bad description on {}",
                raw.name
            )));
        }
        let label = raw.timeout.as_deref().unwrap_or(DEFAULT_TIMEOUT);
        let timeout = parse_timeout(label)?;
        let dirs = dirs_of(&raw.in_dir)?;
        let modes = usize::from(raw.shell)
            + usize::from(raw.run.is_some())
            + usize::from(raw.program.is_some());
        if modes > 1 {
            return Err(AccessError::Invalid(format!(
                "{}: an entry is a workspace, a named command, or computer use",
                raw.name
            )));
        }
        let kind = if raw.program.is_some() {
            let program = raw.program.as_deref().unwrap_or("");
            AllowKind::Computer(computer::parse(computer::ComputerDraft {
                name: &raw.name,
                program,
                actions: &raw.actions,
                interface: raw.interface.as_deref(),
                argv: &raw.argv,
                mcp_args: &raw.mcp_args,
                mcp_tool: &raw.mcp_tool,
                has_in: !dirs.is_empty(),
                has_args: !raw.args.is_empty(),
                network: raw.network,
                has_read: !raw.read.is_empty(),
                has_write: !raw.write.is_empty(),
            })?)
        } else if raw.shell {
            if raw.run.is_some() || !raw.args.is_empty() {
                return Err(AccessError::Invalid(format!(
                    "{}: workspace entries do not take run or args",
                    raw.name
                )));
            }
            if dirs.is_empty() {
                return Err(AccessError::Invalid(format!(
                    "{}: workspace entries need in",
                    raw.name
                )));
            }
            AllowKind::Workspace { folders: dirs }
        } else {
            let run = raw.run.ok_or_else(|| {
                AccessError::Invalid(format!("{}: named command needs run", raw.name))
            })?;
            if run.is_empty()
                || run.len() > 32
                || run
                    .iter()
                    .any(|p| p.is_empty() || p.len() > 4096 || p.contains('\0'))
            {
                return Err(AccessError::Invalid(format!("bad run on {}", raw.name)));
            }
            if dirs.len() > 1 {
                return Err(AccessError::Invalid(format!(
                    "{}: a named command has one starting directory",
                    raw.name
                )));
            }
            let mut used = BTreeSet::new();
            for part in &run {
                for name in placeholders(part)? {
                    used.insert(name);
                }
            }
            if used.len() != raw.args.len() || used.iter().any(|n| !raw.args.contains_key(n)) {
                return Err(AccessError::Invalid(format!(
                    "{}: args must match {{placeholders}} in run",
                    raw.name
                )));
            }
            for (name, desc) in &raw.args {
                if desc.is_empty() || desc.len() > 256 {
                    return Err(AccessError::Invalid(format!(
                        "{}: bad description for {name}",
                        raw.name
                    )));
                }
            }
            AllowKind::Command {
                run,
                args: raw.args,
                cwd: dirs.into_iter().next(),
            }
        };
        let read = extra_dirs(&raw.name, "read", &raw.read)?;
        let write = extra_dirs(&raw.name, "write", &raw.write)?;
        let env = env_names(&raw.name, raw.env)?;
        entries.push(AllowEntry {
            name: raw.name,
            description: raw.description,
            kind,
            timeout,
            timeout_label: label.to_string(),
            network: raw.network,
            read,
            write,
            env,
        });
    }
    let mut advertised = BTreeSet::new();
    for entry in &entries {
        for name in advertised_names(entry) {
            if !advertised.insert(name.clone()) {
                return Err(AccessError::Invalid(format!("duplicate tool name {name}")));
            }
        }
    }
    Ok(AccessFile { entries })
}

/// Names an agent can pass to `call_device_tool` for this entry.
pub fn advertised_names(entry: &AllowEntry) -> Vec<String> {
    match &entry.kind {
        AllowKind::Computer(spec) => spec
            .actions
            .iter()
            .map(|action| computer::tool_name(&entry.name, action))
            .collect(),
        _ => vec![entry.name.clone()],
    }
}

/// The computer-use action behind an advertised tool name.
pub fn computer_action<'a>(file: &'a AccessFile, tool: &str) -> Option<&'a str> {
    call_target(file, tool).and_then(|(_, action)| action)
}

fn call_target<'a>(file: &'a AccessFile, tool: &str) -> Option<(&'a AllowEntry, Option<&'a str>)> {
    if let Some(entry) = file.entries.iter().find(|e| e.name == tool) {
        if matches!(entry.kind, AllowKind::Computer(_)) {
            return None;
        }
        return Some((entry, None));
    }
    for entry in &file.entries {
        if let AllowKind::Computer(spec) = &entry.kind {
            for action in &spec.actions {
                if tool == computer::tool_name(&entry.name, action) {
                    return Some((entry, Some(action.as_str())));
                }
            }
        }
    }
    None
}

pub fn load_path(path: &Path) -> Result<AccessFile, AccessError> {
    secure(path)?;
    let text = std::fs::read_to_string(path).map_err(|_| AccessError::Unavailable)?;
    load_str(&text)
}

/// Digest of the allow-list text, as stored in the approval record.
pub fn digest_of(text: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(text)))
}

fn approval_path(access: &Path) -> PathBuf {
    access.with_file_name(APPROVAL_FILE)
}

/// The digest the owner approved, if a readable private record exists.
pub fn approved_digest(access: &Path) -> Option<String> {
    let record = approval_path(access);
    secure(&record).ok()?;
    let text = std::fs::read_to_string(&record).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let digest = value.get("access_sha256")?.as_str()?;
    (digest.len() == 71 && digest.starts_with("sha256:")).then(|| digest.to_string())
}

/// Record the current `access.toml` as the allow-list the owner approved.
/// Callers show the entries to the owner at a terminal first.
pub fn approve(access: &Path) -> Result<String, AccessError> {
    secure(access)?;
    let text = std::fs::read(access).map_err(|_| AccessError::Unavailable)?;
    load_str(std::str::from_utf8(&text).map_err(|_| AccessError::Invalid("not UTF-8".into()))?)?;
    let digest = digest_of(&text);
    let approved_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let record = json!({
        "version": 1,
        "access_sha256": digest,
        "approved_unix_ms": approved_unix_ms,
    });
    let target = approval_path(access);
    let staged = access.with_file_name(format!("{APPROVAL_FILE}.{}", std::process::id()));
    let _ = std::fs::remove_file(&staged);
    write_bytes_private(&staged, format!("{record}\n").as_bytes())?;
    std::fs::rename(&staged, &target).map_err(|_| {
        let _ = std::fs::remove_file(&staged);
        AccessError::Unavailable
    })?;
    Ok(digest)
}

/// Load the allow-list only if it is the text the owner approved. The text
/// is read once, so the digest and the parsed entries describe the same bytes.
pub fn load_approved(access: &Path) -> Result<(AccessFile, String), AccessError> {
    secure(access)?;
    let text = std::fs::read(access).map_err(|_| AccessError::Unavailable)?;
    let digest = digest_of(&text);
    if approved_digest(access).as_deref() != Some(digest.as_str()) {
        return Err(AccessError::NotApproved);
    }
    let text = std::str::from_utf8(&text).map_err(|_| AccessError::Invalid("not UTF-8".into()))?;
    Ok((load_str(text)?, digest))
}

fn secure(path: &Path) -> Result<(), AccessError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).map_err(|_| AccessError::Unavailable)?;
        if meta.mode() & 0o077 != 0 {
            return Err(AccessError::Insecure);
        }
        let uid = unsafe { libc::getuid() };
        if meta.uid() != uid {
            return Err(AccessError::Insecure);
        }
    }
    #[cfg(windows)]
    {
        return match fintether_runtime::private_fs::check_file(path) {
            Ok(()) => Ok(()),
            Err(fintether_runtime::private_fs::PrivateError::Insecure) => {
                Err(AccessError::Insecure)
            }
            Err(_) => Err(AccessError::Unavailable),
        };
    }
    Ok(())
}

pub fn input_schema(entry: &AllowEntry) -> Value {
    match &entry.kind {
        AllowKind::Workspace { .. } => json!({
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Command line to run"},
                "cwd": {"type": "string", "description": "Starting directory; one of the entry's in paths"}
            },
            "required": ["command"],
            "additionalProperties": false
        }),
        AllowKind::Command { args, .. } => {
            let mut properties = serde_json::Map::new();
            let mut required = Vec::new();
            for (name, desc) in args {
                properties.insert(name.clone(), json!({"type": "string", "description": desc}));
                required.push(Value::String(name.clone()));
            }
            json!({
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false
            })
        }
        AllowKind::Computer(_) => json!({
            "type": "object",
            "additionalProperties": false
        }),
    }
}

/// What `list_devices` shows for one entry. A computer-use entry becomes one
/// tool per allowed action. Those tools are never marked confined: computer
/// use is not run through FinShield.
pub fn advertise(entry: &AllowEntry, confined: bool) -> Vec<Value> {
    match &entry.kind {
        AllowKind::Computer(spec) => spec
            .actions
            .iter()
            .map(|action| {
                let description = format!("{} ({action})", entry.description);
                let description = description.chars().take(512).collect::<String>();
                json!({
                    "name": computer::tool_name(&entry.name, action),
                    "description": description,
                    "input_schema": computer::action_schema(action),
                    "shell": false,
                    "computer": true,
                    "action": action,
                    "confined": false,
                    "finshield": "unverified",
                })
            })
            .collect(),
        _ => {
            let mut tool = json!({
                "name": entry.name,
                "description": entry.description,
                "input_schema": input_schema(entry),
                "shell": matches!(entry.kind, AllowKind::Workspace { .. }),
                "confined": confined,
            });
            if confined {
                tool["network"] = json!(entry.network);
            }
            vec![tool]
        }
    }
}

pub fn render_install(selection: &InstallSelection) -> Result<String, AccessError> {
    #[derive(Serialize)]
    struct OutFile {
        allow: Vec<OutEntry>,
    }
    #[derive(Serialize)]
    struct OutEntry {
        name: String,
        description: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        run: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shell: Option<bool>,
        #[serde(rename = "in", skip_serializing_if = "Option::is_none")]
        in_dir: Option<toml::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout: Option<String>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        args: BTreeMap<String, String>,
    }
    let mut allow = Vec::new();
    if let Some(ws) = &selection.workspace {
        let in_dir = if ws.folders.len() == 1 {
            Some(toml::Value::String(ws.folders[0].clone()))
        } else {
            Some(toml::Value::Array(
                ws.folders
                    .iter()
                    .cloned()
                    .map(toml::Value::String)
                    .collect(),
            ))
        };
        allow.push(OutEntry {
            name: ws.name.clone(),
            description: ws.description.clone(),
            run: None,
            shell: Some(true),
            in_dir,
            timeout: ws.timeout.clone(),
            args: BTreeMap::new(),
        });
    }
    for cmd in &selection.commands {
        allow.push(OutEntry {
            name: cmd.name.clone(),
            description: cmd.description.clone(),
            run: Some(cmd.run.clone()),
            shell: None,
            in_dir: cmd.in_dir.clone().map(toml::Value::String),
            timeout: cmd.timeout.clone(),
            args: cmd.args.clone(),
        });
    }
    let text = toml::to_string_pretty(&OutFile { allow })
        .map_err(|e| AccessError::Invalid(e.to_string()))?;
    load_str(&text)?;
    Ok(text)
}

pub fn write_private(path: &Path, text: &str) -> Result<(), AccessError> {
    load_str(text)?;
    write_bytes_private(path, text.as_bytes())
}

fn write_bytes_private(path: &Path, bytes: &[u8]) -> Result<(), AccessError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| AccessError::Unavailable)?;
        file.write_all(bytes)
            .map_err(|_| AccessError::Unavailable)?;
    }
    #[cfg(windows)]
    {
        fintether_runtime::private_fs::write_file(path, bytes).map_err(|err| match err {
            fintether_runtime::private_fs::PrivateError::Insecure => AccessError::Insecure,
            _ => AccessError::Unavailable,
        })?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::write(path, bytes).map_err(|_| AccessError::Unavailable)?;
    }
    Ok(())
}

/// Run one listed entry without confinement, cancellation or the approval
/// check. Unlisted names return `not_allowed` and do not start a process.
/// The gateway is not consulted.
pub async fn execute<F>(
    path: &Path,
    tool: &str,
    args: &Value,
    on_chunk: F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
    let exec = Exec {
        confinement: &Unconfined,
        cancel: None,
        require_approval: false,
    };
    execute_with(path, tool, args, exec, on_chunk).await
}

/// Run one listed entry. The file is read again on every call. With
/// `require_approval`, a file that differs from the approved one returns
/// `access_file_changed` and starts nothing.
pub async fn execute_with<F>(
    path: &Path,
    tool: &str,
    args: &Value,
    exec: Exec<'_>,
    mut on_chunk: F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
    let file = if exec.require_approval {
        match load_approved(path) {
            Ok((file, _)) => file,
            Err(AccessError::NotApproved) => return Ok(blocked("access_file_changed")),
            Err(e) => return Err(e),
        }
    } else {
        load_path(path)?
    };
    let Some((entry, action)) = call_target(&file, tool) else {
        return Ok(blocked("not_allowed"));
    };
    run_allowed(entry, action, args, exec, &mut on_chunk).await
}

/// Run an entry that did not come from the file. The device uses this to
/// test its confinement with a command of its own before it accepts calls.
pub async fn run_entry<F>(
    entry: &AllowEntry,
    args: &Value,
    exec: Exec<'_>,
    mut on_chunk: F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
    run_allowed(entry, None, args, exec, &mut on_chunk).await
}

fn blocked(code: &str) -> RunOutput {
    RunOutput {
        exit_code: None,
        timed_out: false,
        error_code: Some(code.into()),
        stdout: String::new(),
        stderr: String::new(),
        timeout_label: DEFAULT_TIMEOUT.into(),
        detail: None,
        image: None,
        action: None,
    }
}

fn refused(entry: &AllowEntry, code: &str) -> RunOutput {
    RunOutput {
        exit_code: None,
        timed_out: code == "timed_out",
        error_code: Some(code.into()),
        stdout: String::new(),
        stderr: String::new(),
        timeout_label: entry.timeout_label.clone(),
        detail: None,
        image: None,
        action: None,
    }
}

/// The environment a command starts with. The daemon's own environment is
/// not inherited; only the base names, `LC_*` and the entry's `env` list are copied.
pub fn launch_env(entry: &AllowEntry) -> Vec<(String, String)> {
    let mut names: BTreeSet<String> = BASE_ENV.iter().map(|n| n.to_string()).collect();
    names.extend(entry.env.iter().cloned());
    let listed = |name: &str| {
        if cfg!(windows) {
            names.iter().any(|n| n.eq_ignore_ascii_case(name))
        } else {
            names.contains(name)
        }
    };
    let mut out = Vec::new();
    for (name, value) in std::env::vars_os() {
        let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
            continue;
        };
        if listed(name) || name.starts_with("LC_") {
            out.push((name.to_string(), value.to_string()));
        }
    }
    out.sort();
    out
}

/// A placeholder value that starts with `-` at the start of an argument
/// would be read by the program as one of its own options. Windows
/// programs also take options that start with `/`.
fn starts_an_option(run: &[String], values: &BTreeMap<String, String>) -> bool {
    run.iter().any(|part| {
        let Some(rest) = part.strip_prefix('{') else {
            return false;
        };
        let Some(end) = rest.find('}') else {
            return false;
        };
        values.get(&rest[..end]).is_some_and(|value| {
            value.starts_with('-') || (cfg!(windows) && value.starts_with('/'))
        })
    })
}

async fn run_allowed<F>(
    entry: &AllowEntry,
    action: Option<&str>,
    args: &Value,
    exec: Exec<'_>,
    on_chunk: &mut F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
    if let AllowKind::Computer(spec) = &entry.kind {
        let Some(action) = action else {
            return Ok(blocked("not_allowed"));
        };
        // FinShield is not used. A confined process that can capture the
        // screen and send input has not been shown, so the call does not run.
        if exec.confinement.label() != "none" {
            let mut out = refused(entry, "confinement_failed");
            out.action = Some(action.to_string());
            out.detail = Some(computer::FINSHIELD_UNVERIFIED.into());
            return Ok(out);
        }
        #[cfg(windows)]
        if program_runs_through_cmd(&spec.program.to_string_lossy()) {
            let mut out = refused(entry, "shell_unsupported");
            out.action = Some(action.to_string());
            out.detail = Some(SHELL_UNSUPPORTED.into());
            return Ok(out);
        }
        return Ok(computer::run(entry, spec, action, args, exec.cancel, on_chunk).await);
    }
    let (program, argv, cwd) = match &entry.kind {
        AllowKind::Command {
            run,
            args: spec,
            cwd,
        } => {
            let obj = args
                .as_object()
                .ok_or_else(|| AccessError::Invalid("args must be an object".into()))?;
            if obj.len() != spec.len() || spec.keys().any(|k| !obj.contains_key(k)) {
                return Ok(refused(entry, "invalid_args"));
            }
            let mut values = BTreeMap::new();
            for (key, value) in obj {
                let Some(text) = value.as_str() else {
                    return Ok(refused(entry, "invalid_args"));
                };
                if text.contains('\0') {
                    return Ok(refused(entry, "invalid_args"));
                }
                values.insert(key.clone(), text.to_string());
            }
            if starts_an_option(run, &values) {
                return Ok(refused(entry, "invalid_args"));
            }
            let argv = run
                .iter()
                .map(|part| substitute(part, &values))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| AccessError::Invalid("bad placeholder".into()))?;
            let program = argv[0].clone();
            #[cfg(windows)]
            if runs_through_cmd(&program) {
                let mut out = refused(entry, "shell_unsupported");
                out.detail = Some(SHELL_UNSUPPORTED.into());
                return Ok(out);
            }
            (program, argv, cwd.clone())
        }
        #[cfg(windows)]
        AllowKind::Workspace { .. } => {
            let mut out = refused(entry, "shell_unsupported");
            out.detail = Some(SHELL_UNSUPPORTED.into());
            return Ok(out);
        }
        #[cfg(not(windows))]
        AllowKind::Workspace { folders } => {
            let obj = args
                .as_object()
                .ok_or_else(|| AccessError::Invalid("args must be an object".into()))?;
            if obj.keys().any(|k| k != "command" && k != "cwd") || !obj.contains_key("command") {
                return Ok(refused(entry, "invalid_args"));
            }
            let command = obj["command"]
                .as_str()
                .filter(|s| !s.is_empty() && !s.contains('\0'));
            let Some(command) = command else {
                return Ok(refused(entry, "invalid_args"));
            };
            let cwd = if let Some(cwd) = obj.get("cwd") {
                let Some(cwd) = cwd.as_str() else {
                    return Ok(refused(entry, "invalid_args"));
                };
                let expanded = expand_path(cwd)?;
                if !folders.iter().any(|f| f == &expanded) {
                    return Ok(refused(entry, "invalid_args"));
                }
                expanded
            } else {
                folders[0].clone()
            };
            (
                "/bin/sh".into(),
                vec!["/bin/sh".into(), "-c".into(), command.into()],
                Some(cwd),
            )
        }
        AllowKind::Computer(_) => return Ok(blocked("not_allowed")),
    };
    let launch = Launch {
        program,
        args: argv.into_iter().skip(1).collect(),
        cwd,
        env: launch_env(entry),
    };
    let confined = match exec.confinement.wrap(entry, launch) {
        Ok(confined) => confined,
        Err(detail) => {
            let mut out = refused(entry, "confinement_failed");
            out.detail = Some(detail);
            return Ok(out);
        }
    };
    spawn(
        entry,
        confined.launch,
        confined.monitor,
        exec.cancel,
        on_chunk,
    )
    .await
}

/// Windows starts `.bat` and `.cmd` files through `cmd.exe`, which reads
/// its arguments as shell text. `GetFullPathName` drops trailing dots and
/// spaces before Rust decides that, so the same names are refused here.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn program_runs_through_cmd(program: &str) -> bool {
    let Some(name) = Path::new(program).file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let trimmed = name.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return false;
    }
    Path::new(trimmed)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

#[cfg(windows)]
fn runs_through_cmd(program: &str) -> bool {
    program_runs_through_cmd(program)
}

/// Splits stderr into lines and keeps the part of each that the command wrote.
fn command_stderr(
    pending: &mut String,
    text: &str,
    monitor: &mut dyn Monitor,
    flush: bool,
) -> String {
    const LONGEST_LINE: usize = 16 * 1024;
    pending.push_str(text);
    let mut out = String::new();
    while let Some(pos) = pending.find('\n') {
        let line: String = pending.drain(..=pos).collect();
        let body = line.trim_end_matches(['\n', '\r']);
        let kept = monitor.command_part(body);
        if kept.len() == body.len() {
            out.push_str(&line);
        } else {
            out.push_str(kept);
        }
    }
    if flush || pending.len() > LONGEST_LINE {
        let rest = std::mem::take(pending);
        out.push_str(monitor.command_part(&rest));
    }
    out
}

fn substitute(part: &str, values: &BTreeMap<String, String>) -> Result<String, ()> {
    let mut out = String::new();
    let mut rest = part;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('}').ok_or(())?;
        let key = &after[..end];
        out.push_str(values.get(key).ok_or(())?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn take_chunk<F: FnMut(Stream, &str)>(
    buf: &mut String,
    stream: Stream,
    text: &str,
    on_chunk: &mut F,
) -> bool {
    if buf.len() >= MAX_OUTPUT {
        return true;
    }
    let room = MAX_OUTPUT - buf.len();
    let piece = if text.len() > room {
        let mut cut = room;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        &text[..cut]
    } else {
        text
    };
    buf.push_str(piece);
    if !piece.is_empty() {
        on_chunk(stream, piece);
    }
    text.len() > room
}

/// The child's process group. Killing it also stops anything the command
/// started in the background, which would otherwise keep the pipes open.
#[cfg(unix)]
struct Group(Option<i32>);

/// The job object that holds the child and everything it started.
#[cfg(windows)]
struct Group(Option<crate::win_job::ProcessJob>);

#[cfg(windows)]
impl Group {
    fn kill(&self) {
        if let Some(job) = &self.0 {
            let _ = job.terminate_all();
        }
    }

    fn finish(&mut self) {
        self.kill();
        self.0 = None;
    }
}

#[cfg(unix)]
impl Group {
    fn kill(&self) {
        if let Some(pgid) = self.0 {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }

    /// Final kill. The group id is not used again, so a later process that
    /// reuses the number is never signalled.
    fn finish(&mut self) {
        self.kill();
        self.0 = None;
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

async fn spawn<F>(
    entry: &AllowEntry,
    launch: Launch,
    mut monitor: Option<Box<dyn Monitor>>,
    mut cancel: Option<tokio::sync::watch::Receiver<bool>>,
    on_chunk: &mut F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
    use std::process::Stdio;
    use tokio::process::Command;

    let mut cmd = Command::new(&launch.program);
    cmd.args(&launch.args);
    if let Some(cwd) = &launch.cwd {
        cmd.current_dir(cwd);
    }
    cmd.env_clear()
        .envs(launch.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    cmd.creation_flags(crate::win_job::CREATE_NO_WINDOW | crate::win_job::CREATE_SUSPENDED);
    if cancel.as_ref().is_some_and(|c| *c.borrow()) {
        return Ok(refused(entry, "cancelled"));
    }
    #[cfg(windows)]
    let Ok(job) = crate::win_job::ProcessJob::new() else {
        return Ok(refused(entry, "unavailable"));
    };
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => {
            let code = if monitor.is_some() {
                "confinement_failed"
            } else {
                "unavailable"
            };
            return Ok(refused(entry, code));
        }
    };
    #[cfg(unix)]
    let mut group = Group(child.id().and_then(|id| i32::try_from(id).ok()));
    #[cfg(windows)]
    let mut group = {
        let owned = child.id().is_some_and(|pid| {
            job.assign_process_id(pid).is_ok()
                && crate::win_job::resume_process_threads(pid).is_ok()
        });
        if !owned {
            if let Some(pid) = child.id() {
                let _ = crate::win_job::terminate_pid(pid);
            }
            let _ = job.terminate_all();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            return Ok(refused(entry, "unavailable"));
        }
        Group(Some(job))
    };
    if let Some(monitor) = monitor.as_mut() {
        monitor.started(child.id());
    }
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Stream, String)>();
    let tx_err = tx.clone();
    let stdout_task = tokio::spawn(async move { pump(stdout, Stream::Stdout, tx).await });
    let stderr_task = tokio::spawn(async move { pump(stderr, Stream::Stderr, tx_err).await });
    let deadline = tokio::time::sleep(entry.timeout);
    tokio::pin!(deadline);
    let mut out = String::new();
    let mut err = String::new();
    let mut timed_out = false;
    let mut limit = false;
    let mut cancelled = false;
    let mut pipes_open = true;
    let mut err_pending = String::new();
    let mut take = |stream: Stream,
                    text: String,
                    out: &mut String,
                    err: &mut String,
                    monitor: &mut Option<Box<dyn Monitor>>,
                    flush: bool| {
        match stream {
            Stream::Stdout => take_chunk(out, stream, &text, on_chunk),
            Stream::Stderr => {
                let text = match monitor.as_mut() {
                    Some(monitor) => {
                        command_stderr(&mut err_pending, &text, monitor.as_mut(), flush)
                    }
                    None => text,
                };
                take_chunk(err, stream, &text, on_chunk)
            }
        }
    };
    let status = loop {
        tokio::select! {
            biased;
            chunk = rx.recv(), if pipes_open => {
                let Some((stream, text)) = chunk else {
                    pipes_open = false;
                    continue;
                };
                if take(stream, text, &mut out, &mut err, &mut monitor, false) {
                    limit = true;
                    group.kill();
                    break child.wait().await.ok();
                }
            }
            changed = async {
                match cancel.as_mut() {
                    Some(cancel) => cancel.changed().await.is_ok(),
                    None => std::future::pending().await,
                }
            } => {
                if !changed {
                    cancel = None;
                } else if cancel.as_ref().is_some_and(|c| *c.borrow()) {
                    cancelled = true;
                    group.kill();
                    break child.wait().await.ok();
                }
            }
            _ = &mut deadline => {
                timed_out = true;
                group.kill();
                break child.wait().await.ok();
            }
            status = child.wait() => {
                break status.ok();
            }
        }
    };
    group.finish();
    // A process that left the group can still hold a pipe open.
    let drained = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some((stream, text)) = rx.recv().await {
            if take(stream, text, &mut out, &mut err, &mut monitor, false) {
                limit = true;
            }
        }
    })
    .await;
    if drained.is_err() {
        stdout_task.abort();
        stderr_task.abort();
    }
    if take(
        Stream::Stderr,
        String::new(),
        &mut out,
        &mut err,
        &mut monitor,
        true,
    ) {
        limit = true;
    }
    let wrapper_exit = status.and_then(|s| s.code());
    let stopped = limit || timed_out || cancelled;
    let verdict = match monitor.as_mut() {
        Some(monitor) if !stopped => monitor.verdict(wrapper_exit),
        _ => Verdict::Exited(wrapper_exit),
    };
    let mut detail = None;
    let (exit_code, error_code) = if limit {
        (None, Some("output_limit"))
    } else if timed_out {
        (None, Some("timed_out"))
    } else if cancelled {
        (None, Some("cancelled"))
    } else {
        match verdict {
            Verdict::Exited(code) => (code, None),
            Verdict::TimedOut => {
                timed_out = true;
                (None, Some("timed_out"))
            }
            Verdict::Failed(why) => {
                detail = Some(why);
                (None, Some("confinement_failed"))
            }
        }
    };
    Ok(RunOutput {
        exit_code,
        timed_out,
        error_code: error_code.map(str::to_string),
        stdout: out,
        stderr: err,
        timeout_label: entry.timeout_label.clone(),
        detail,
        image: None,
        action: None,
    })
}

async fn pump<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    stream: Stream,
    tx: tokio::sync::mpsc::UnboundedSender<(Stream, String)>,
) {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 8192];
    let mut pending = Vec::new();
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                let text = take_utf8(&mut pending);
                if !text.is_empty() && tx.send((stream, text)).is_err() {
                    return;
                }
            }
        }
    }
    if !pending.is_empty() {
        let _ = tx.send((stream, String::from_utf8_lossy(&pending).into_owned()));
    }
}

/// Decodes the complete UTF-8 prefix of `pending` and keeps a trailing
/// partial character for the next read. Invalid bytes become U+FFFD.
fn take_utf8(pending: &mut Vec<u8>) -> String {
    let mut out = String::new();
    let mut start = 0;
    while start < pending.len() {
        match std::str::from_utf8(&pending[start..]) {
            Ok(text) => {
                out.push_str(text);
                start = pending.len();
            }
            Err(e) => {
                let valid = e.valid_up_to();
                if let Ok(text) = std::str::from_utf8(&pending[start..start + valid]) {
                    out.push_str(text);
                }
                start += valid;
                match e.error_len() {
                    Some(len) => {
                        out.push('\u{FFFD}');
                        start += len;
                    }
                    None => break,
                }
            }
        }
    }
    pending.drain(..start);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write_sample(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("access.toml");
        write_private(&path, body).unwrap();
        path
    }

    #[test]
    fn windows_batch_names_match_normalized_paths() {
        assert!(program_runs_through_cmd(r"C:\Tools\job.bat"));
        assert!(program_runs_through_cmd(r"C:\Tools\job.CMD"));
        assert!(program_runs_through_cmd(r"C:\Tools\job.bat."));
        assert!(program_runs_through_cmd(r"C:\Tools\job.bat "));
        assert!(program_runs_through_cmd(r"C:\Tools\job.bat..."));
        assert!(program_runs_through_cmd(r"C:\Tools\job.cmd ."));
        assert!(!program_runs_through_cmd(r"C:\Tools\job.exe"));
        assert!(!program_runs_through_cmd(r"C:\Tools\job.bat.txt"));
        assert!(!program_runs_through_cmd(r"C:\Tools\job"));
        assert!(!program_runs_through_cmd(r"C:\Tools\job.bat.txt."));
    }

    #[test]
    fn pins_named_command_workspace_and_default_timeout() {
        let text = r#"
[[allow]]
name = "build_app"
description = "Build my app"
run = ["make", "build"]
in = "~/code/app"

[[allow]]
name = "search_notes"
description = "Search my notes"
run = ["rg", "{query}"]
in = "~/Notes"
args = { query = "text to search for" }
timeout = "5m"

[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app", "~/code/other"]
"#;
        std::env::set_var("HOME", "/home/owner");
        let file = load_str(text).unwrap();
        assert_eq!(file.entries.len(), 3);
        assert_eq!(file.entries[0].timeout, Duration::from_secs(1800));
        assert_eq!(file.entries[0].timeout_label, "30m");
        match &file.entries[0].kind {
            AllowKind::Command { cwd, run, .. } => {
                assert_eq!(run, &vec!["make".to_string(), "build".to_string()]);
                assert_eq!(cwd.as_deref(), Some(Path::new("/home/owner/code/app")));
            }
            _ => panic!("named command"),
        }
        match &file.entries[2].kind {
            AllowKind::Workspace { folders } => assert_eq!(folders.len(), 2),
            _ => panic!("workspace"),
        }
        assert!(load_str(
            "[[allow]]\nname=\"x\"\ndescription=\"d\"\nshell=true\nrun=[\"a\"]\nin=\"/tmp\"\n"
        )
        .is_err());
        assert!(
            load_str("[[allow]]\nname=\"fs_read\"\ndescription=\"d\"\nrun=[\"cat\"]\n").is_ok()
        );
    }

    #[test]
    fn install_choices_render_and_warn_once_for_workspace() {
        let both = InstallSelection {
            workspace: Some(WorkspaceDraft {
                name: "app_workspace".into(),
                description: "Build, test and edit my app".into(),
                folders: vec!["~/code/app".into()],
                timeout: Some("30m".into()),
            }),
            commands: vec![CommandDraft {
                name: "build_app".into(),
                description: "Build my app".into(),
                run: vec!["make".into(), "build".into()],
                in_dir: Some("~/code/app".into()),
                timeout: None,
                args: BTreeMap::new(),
            }],
        };
        assert!(both.needs_shell_warning());
        assert!(SHELL_WARNING.contains("starting directory"));
        assert!(SHELL_WARNING.contains("FinShield"));
        assert!(!SHELL_WARNING.to_ascii_lowercase().contains("enterprise"));
        let text = render_install(&both).unwrap();
        std::env::set_var("HOME", "/home/owner");
        let file = load_str(&text).unwrap();
        assert_eq!(file.entries.len(), 2);
        let commands_only = InstallSelection {
            workspace: None,
            commands: both.commands.clone(),
        };
        assert!(!commands_only.needs_shell_warning());
        assert!(render_install(&InstallSelection {
            workspace: None,
            commands: vec![],
        })
        .is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unlisted_call_does_not_run_even_if_a_gateway_would_forward_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_sample(
            dir.path(),
            "[[allow]]\nname=\"echo_ok\"\ndescription=\"Echo\"\nrun=[\"/bin/echo\",\"hi\"]\ntimeout=\"5s\"\n",
        );
        let mut chunks = 0;
        let out = execute(&path, "fs_read", &json!({}), |_, _| chunks += 1)
            .await
            .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("not_allowed"));
        assert_eq!(chunks, 0);
        assert!(out.stdout.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn listed_command_streams_stdout_and_reports_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_sample(
            dir.path(),
            "[[allow]]\nname=\"slow\"\ndescription=\"Slow\"\nshell=true\nin=[\"/tmp\"]\ntimeout=\"10s\"\n",
        );
        let started = std::time::Instant::now();
        let first = std::sync::Arc::new(std::sync::Mutex::new(None));
        let flag = first.clone();
        let out = execute(
            &path,
            "slow",
            &json!({"command": "echo hello-stream; sleep 0.4; echo bye"}),
            move |stream, chunk| {
                if stream == Stream::Stdout && chunk.contains("hello-stream") {
                    *flag.lock().unwrap() = Some(started.elapsed());
                }
            },
        )
        .await
        .unwrap();
        let first = first.lock().unwrap().expect("chunk");
        assert!(out.stdout.contains("hello-stream"));
        assert!(out.stdout.contains("bye"));
        assert_eq!(out.exit_code, Some(0));
        assert!(out.error_code.is_none());
        assert!(started.elapsed() > first + std::time::Duration::from_millis(200));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_is_a_distinct_result() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_sample(
            dir.path(),
            "[[allow]]\nname=\"nap\"\ndescription=\"Nap\"\nshell=true\nin=[\"/tmp\"]\ntimeout=\"1s\"\n",
        );
        let out = execute(&path, "nap", &json!({"command": "sleep 5"}), |_, _| {})
            .await
            .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.error_code.as_deref(), Some("timed_out"));
        assert!(out.exit_code.is_none());
        assert_eq!(out.timeout_label, "1s");
    }

    #[cfg(unix)]
    fn workspace_file(dir: &Path, timeout: &str) -> PathBuf {
        write_sample(
            dir,
            &format!(
                "[[allow]]\nname=\"w\"\ndescription=\"Workspace\"\nshell=true\nin=[\"/tmp\"]\ntimeout=\"{timeout}\"\n"
            ),
        )
    }

    #[cfg(unix)]
    fn alive(pid: i32) -> bool {
        unsafe { libc::kill(pid, 0) == 0 }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_stops_the_whole_process_tree() {
        let dir = tempfile::tempdir().unwrap();
        let path = workspace_file(dir.path(), "1s");
        let pid_file = dir.path().join("pid");
        let args = json!({
            "command": format!("sleep 30 & echo $! > {}; wait", pid_file.display())
        });
        let started = std::time::Instant::now();
        let out = execute(&path, "w", &args, |_, _| {}).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(out.timed_out);
        assert_eq!(out.error_code.as_deref(), Some("timed_out"));
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!alive(pid), "background child survived the timeout");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_holds_when_the_shell_has_a_grandchild() {
        let dir = tempfile::tempdir().unwrap();
        let path = workspace_file(dir.path(), "1s");
        let args = json!({"command": "sleep 30; true"});
        let started = std::time::Instant::now();
        let out = execute(&path, "w", &args, |_, _| {}).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(out.timed_out);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn background_job_does_not_hold_the_call_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = workspace_file(dir.path(), "30m");
        let pid_file = dir.path().join("pid");
        let args = json!({
            "command": format!("sleep 30 & echo $! > {}; echo started", pid_file.display())
        });
        let started = std::time::Instant::now();
        let out = execute(&path, "w", &args, |_, _| {}).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.contains("started"));
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!alive(pid), "background child outlived the call");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn output_limit_cuts_on_a_character_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let path = workspace_file(dir.path(), "30s");
        let args = json!({"command": "printf a; yes 'é' | head -c 3000000"});
        let mut streamed = String::new();
        let out = execute(&path, "w", &args, |_, chunk| streamed.push_str(chunk))
            .await
            .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("output_limit"));
        assert!(out.stdout.len() <= MAX_OUTPUT);
        assert!(MAX_OUTPUT - out.stdout.len() < 4);
        assert!(!out.stdout.contains('\u{FFFD}'));
        assert_eq!(streamed, out.stdout);
    }

    #[test]
    fn utf8_decoder_keeps_split_characters_whole() {
        let bytes = "aé€😀".as_bytes();
        let mut pending = Vec::new();
        let mut out = String::new();
        for byte in bytes {
            pending.push(*byte);
            out.push_str(&take_utf8(&mut pending));
        }
        assert!(pending.is_empty());
        assert_eq!(out, "aé€😀");
        let mut bad = vec![b'x', 0xff, b'y'];
        assert_eq!(take_utf8(&mut bad), "x\u{FFFD}y");
    }

    #[cfg(unix)]
    #[test]
    fn confinement_fields_parse_and_reject_bad_values() {
        std::env::set_var("HOME", "/home/owner");
        let file = load_str(
            "[[allow]]\nname=\"w\"\ndescription=\"d\"\nshell=true\nin=\"/srv/app\"\nnetwork=true\nread=[\"~/.cargo\"]\nwrite=[\"/var/cache/app\"]\nenv=[\"CARGO_HOME\"]\n",
        )
        .unwrap();
        let entry = &file.entries[0];
        assert!(entry.network);
        assert_eq!(entry.read, vec![PathBuf::from("/home/owner/.cargo")]);
        assert_eq!(entry.write, vec![PathBuf::from("/var/cache/app")]);
        assert_eq!(entry.env, vec!["CARGO_HOME".to_string()]);
        let plain = load_str("[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[\"true\"]\n").unwrap();
        assert!(!plain.entries[0].network);
        assert!(plain.entries[0].read.is_empty());
        for bad in [
            "read=[\"relative/dir\"]",
            "write=[\"\"]",
            "env=[\"1BAD\"]",
            "env=[\"A=B\"]",
            "network=\"yes\"",
        ] {
            let text = format!("[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[\"true\"]\n{bad}\n");
            assert!(load_str(&text).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn commands_start_with_a_cleared_environment() {
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("FINTETHER_TEST_SECRET", "do-not-leak");
        std::env::set_var("FINTETHER_TEST_PASSED", "passed-on");
        let path = write_sample(
            dir.path(),
            "[[allow]]\nname=\"w\"\ndescription=\"d\"\nshell=true\nin=[\"/tmp\"]\ntimeout=\"10s\"\nenv=[\"FINTETHER_TEST_PASSED\"]\n",
        );
        let out = execute(&path, "w", &json!({"command": "env"}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.stdout.contains("do-not-leak"), "{}", out.stdout);
        assert!(out.stdout.contains("FINTETHER_TEST_PASSED=passed-on"));
        assert!(out.stdout.contains("PATH="));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn placeholder_value_cannot_become_an_option() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_sample(
            dir.path(),
            "[[allow]]\nname=\"show\"\ndescription=\"d\"\nrun=[\"/bin/echo\",\"{text}\",\"--tag={tag}\"]\ntimeout=\"5s\"\nargs={text=\"text\",tag=\"tag\"}\n",
        );
        let refused = execute(
            &path,
            "show",
            &json!({"text": "--help", "tag": "x"}),
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(refused.error_code.as_deref(), Some("invalid_args"));
        assert!(refused.stdout.is_empty());
        let ok = execute(
            &path,
            "show",
            &json!({"text": "a-b", "tag": "-inside"}),
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(ok.exit_code, Some(0));
        assert_eq!(ok.stdout, "a-b --tag=-inside\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn changed_allow_list_does_not_run_until_approved_again() {
        let dir = tempfile::tempdir().unwrap();
        let body = "[[allow]]\nname=\"echo_ok\"\ndescription=\"Echo\"\nrun=[\"/bin/echo\",\"hi\"]\ntimeout=\"5s\"\n";
        let path = write_sample(dir.path(), body);
        let exec = || Exec {
            confinement: &Unconfined,
            cancel: None,
            require_approval: true,
        };
        let before = execute_with(&path, "echo_ok", &json!({}), exec(), |_, _| {})
            .await
            .unwrap();
        assert_eq!(before.error_code.as_deref(), Some("access_file_changed"));
        assert_eq!(load_approved(&path).unwrap_err(), AccessError::NotApproved);

        let digest = approve(&path).unwrap();
        assert_eq!(digest, digest_of(body.as_bytes()));
        assert_eq!(approved_digest(&path), Some(digest.clone()));
        let ok = execute_with(&path, "echo_ok", &json!({}), exec(), |_, _| {})
            .await
            .unwrap();
        assert_eq!(ok.exit_code, Some(0));

        let widened = format!(
            "{body}\n[[allow]]\nname=\"anything\"\ndescription=\"Shell\"\nshell=true\nin=[\"/tmp\"]\n"
        );
        write_sample(dir.path(), &widened);
        let mut chunks = 0;
        for tool in ["anything", "echo_ok"] {
            let args = if tool == "anything" {
                json!({"command": "echo pwned"})
            } else {
                json!({})
            };
            let out = execute_with(&path, tool, &args, exec(), |_, _| chunks += 1)
                .await
                .unwrap();
            assert_eq!(out.error_code.as_deref(), Some("access_file_changed"));
        }
        assert_eq!(chunks, 0);

        approve(&path).unwrap();
        let out = execute_with(
            &path,
            "anything",
            &json!({"command": "echo fine"}),
            exec(),
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(out.stdout, "fine\n");
    }

    #[cfg(unix)]
    #[test]
    fn approval_record_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = write_sample(
            dir.path(),
            "[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[\"true\"]\n",
        );
        approve(&path).unwrap();
        let record = dir.path().join(APPROVAL_FILE);
        assert_eq!(
            std::fs::metadata(&record).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(approved_digest(&path), None);
        assert_eq!(load_approved(&path).unwrap_err(), AccessError::NotApproved);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancel_stops_the_whole_process_tree() {
        let dir = tempfile::tempdir().unwrap();
        let path = workspace_file(dir.path(), "30m");
        let pid_file = dir.path().join("pid");
        let args = json!({
            "command": format!("sleep 30 & echo $! > {}; echo ready; wait", pid_file.display())
        });
        let (stop, cancel) = tokio::sync::watch::channel(false);
        let exec = Exec {
            confinement: &Unconfined,
            cancel: Some(cancel),
            require_approval: false,
        };
        let started = std::time::Instant::now();
        let out = execute_with(&path, "w", &args, exec, move |_, chunk| {
            if chunk.contains("ready") {
                let _ = stop.send(true);
            }
        })
        .await
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(out.error_code.as_deref(), Some("cancelled"));
        assert!(out.exit_code.is_none());
        assert!(!out.timed_out);
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!alive(pid), "background child survived the cancel");
    }

    #[cfg(windows)]
    mod windows_runner {
        use super::*;

        /// A testkit binary. CI builds them first and exports their paths.
        /// Otherwise they sit beside this test's `deps` folder.
        fn testkit(name: &str) -> String {
            let path = std::env::var_os(format!("CARGO_BIN_EXE_{name}"))
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let exe = std::env::current_exe().unwrap();
                    exe.parent()
                        .and_then(Path::parent)
                        .unwrap()
                        .join(format!("{name}.exe"))
                });
            assert!(
                path.is_file(),
                "run `cargo build -p fintether-testkit --bin {name}` first: {}",
                path.display()
            );
            format!("'{}'", path.display())
        }

        fn alive(pid: u32) -> bool {
            use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
            use windows_sys::Win32::System::Threading::{
                OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
            };
            let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            if process.is_null() {
                return false;
            }
            let state = unsafe { WaitForSingleObject(process, 0) };
            unsafe {
                CloseHandle(process);
            }
            state == WAIT_TIMEOUT
        }

        async fn gone(pids: &[u32]) -> bool {
            for _ in 0..40 {
                if pids.iter().all(|pid| !alive(*pid)) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        }

        fn pids(file: &Path) -> Vec<u32> {
            std::fs::read_to_string(file)
                .unwrap()
                .lines()
                .map(|line| line.trim().parse().unwrap())
                .collect()
        }

        fn command(dir: &Path, run: &str, extra: &str) -> PathBuf {
            write_sample(
                dir,
                &format!("[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[{run}]\n{extra}\n"),
            )
        }

        #[tokio::test]
        async fn named_command_gets_its_argv_without_a_shell() {
            let dir = tempfile::tempdir().unwrap();
            let run = format!("{}, '{{text}}', 'fixed arg'", testkit("ftest_echo"));
            let path = command(dir.path(), &run, "timeout=\"30s\"\nargs={text=\"text\"}");
            let text = r#"x y "quoted" & echo pwned %PATH% ^| > out.txt trailing\"#;
            let out = execute(&path, "t", &json!({ "text": text }), |_, _| {})
                .await
                .unwrap();
            assert_eq!(out.error_code, None, "{out:?}");
            assert_eq!(out.exit_code, Some(0));
            let printed: Value = serde_json::from_str(out.stdout.trim()).unwrap();
            assert_eq!(printed["argv"], json!([text, "fixed arg"]));
            assert!(!dir.path().join("out.txt").exists());
        }

        #[tokio::test]
        async fn exit_code_and_stderr_come_back() {
            let dir = tempfile::tempdir().unwrap();
            let run = format!("{}, 'exit', '7', 'went wrong'", testkit("ftest_probe"));
            let path = command(dir.path(), &run, "timeout=\"30s\"");
            let out = execute(&path, "t", &json!({}), |_, _| {}).await.unwrap();
            assert_eq!(out.error_code, None, "{out:?}");
            assert_eq!(out.exit_code, Some(7));
            assert_eq!(out.stdout.trim(), "out");
            assert_eq!(out.stderr.trim(), "went wrong");
        }

        #[tokio::test]
        async fn workspace_entry_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let path = write_sample(
                dir.path(),
                &format!(
                    "[[allow]]\nname=\"w\"\ndescription=\"d\"\nshell=true\nin=['{}']\n",
                    dir.path().display()
                ),
            );
            let out = execute(&path, "w", &json!({"command": "echo hi"}), |_, _| {})
                .await
                .unwrap();
            assert_eq!(out.error_code.as_deref(), Some("shell_unsupported"));
            assert_eq!(out.detail.as_deref(), Some(SHELL_UNSUPPORTED));
            assert!(out.stdout.is_empty());
        }

        #[tokio::test]
        async fn batch_file_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let marker = dir.path().join("ran.txt");
            for ext in ["bat", "CMD"] {
                let script = dir.path().join(format!("job.{ext}"));
                std::fs::write(&script, format!("@echo ran > \"{}\"\r\n", marker.display()))
                    .unwrap();
                let path = command(dir.path(), &format!("'{}'", script.display()), "");
                let out = execute(&path, "t", &json!({}), |_, _| {}).await.unwrap();
                assert_eq!(
                    out.error_code.as_deref(),
                    Some("shell_unsupported"),
                    "{ext}"
                );
                assert!(!marker.exists(), "{ext}");
            }
        }

        #[tokio::test]
        async fn timeout_stops_the_whole_process_tree() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pids");
            let run = format!(
                "{}, 'parent', '60', '{}'",
                testkit("ftest_tree"),
                pid_file.display()
            );
            let path = command(dir.path(), &run, "timeout=\"2s\"");
            let started = std::time::Instant::now();
            let out = execute(&path, "t", &json!({}), |_, _| {}).await.unwrap();
            assert!(started.elapsed() < Duration::from_secs(15));
            assert!(out.timed_out);
            assert_eq!(out.error_code.as_deref(), Some("timed_out"));
            assert!(out.exit_code.is_none());
            let pids = pids(&pid_file);
            assert_eq!(pids.len(), 2);
            assert!(
                gone(&pids).await,
                "a process survived the timeout: {pids:?}"
            );
        }

        #[tokio::test]
        async fn cancel_stops_the_whole_process_tree() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pids");
            let run = format!(
                "{}, 'parent', '60', '{}'",
                testkit("ftest_tree"),
                pid_file.display()
            );
            let path = command(dir.path(), &run, "timeout=\"30m\"");
            let (stop, cancel) = tokio::sync::watch::channel(false);
            let watched = pid_file.clone();
            tokio::spawn(async move {
                while std::fs::read_to_string(&watched).map_or(true, |s| s.lines().count() < 2) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let _ = stop.send(true);
            });
            let exec = Exec {
                confinement: &Unconfined,
                cancel: Some(cancel),
                require_approval: false,
            };
            let started = std::time::Instant::now();
            let out = execute_with(&path, "t", &json!({}), exec, |_, _| {})
                .await
                .unwrap();
            assert!(started.elapsed() < Duration::from_secs(15));
            assert_eq!(out.error_code.as_deref(), Some("cancelled"));
            assert!(out.exit_code.is_none());
            let pids = pids(&pid_file);
            assert!(gone(&pids).await, "a process survived the cancel: {pids:?}");
        }

        #[tokio::test]
        async fn child_left_behind_does_not_hold_the_call_open() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pids");
            let run = format!(
                "{}, 'orphan', '60', '{}'",
                testkit("ftest_probe"),
                pid_file.display()
            );
            let path = command(dir.path(), &run, "timeout=\"30m\"");
            let started = std::time::Instant::now();
            let out = execute(&path, "t", &json!({}), |_, _| {}).await.unwrap();
            assert!(started.elapsed() < Duration::from_secs(15));
            assert_eq!(out.exit_code, Some(0), "{out:?}");
            assert!(out.stdout.contains("started"));
            let pids = pids(&pid_file);
            assert!(gone(&pids).await, "the child outlived the call: {pids:?}");
        }

        #[tokio::test]
        async fn output_limit_stops_the_call() {
            let dir = tempfile::tempdir().unwrap();
            let run = format!("{}, '3000000'", testkit("ftest_large"));
            let path = command(dir.path(), &run, "timeout=\"30s\"");
            let mut streamed = 0;
            let out = execute(&path, "t", &json!({}), |_, chunk| streamed += chunk.len())
                .await
                .unwrap();
            assert_eq!(out.error_code.as_deref(), Some("output_limit"));
            assert_eq!(out.stdout.len(), MAX_OUTPUT);
            assert_eq!(streamed, MAX_OUTPUT);
        }

        #[tokio::test]
        async fn commands_start_with_a_cleared_environment() {
            let dir = tempfile::tempdir().unwrap();
            std::env::set_var("FINTETHER_TEST_SECRET", "do-not-leak");
            std::env::set_var("FINTETHER_TEST_PASSED", "passed-on");
            let run = format!("{}, 'env'", testkit("ftest_probe"));
            let path = command(
                dir.path(),
                &run,
                "timeout=\"30s\"\nenv=[\"fintether_test_passed\"]",
            );
            let out = execute(&path, "t", &json!({}), |_, _| {}).await.unwrap();
            assert_eq!(out.exit_code, Some(0), "{out:?}");
            let lower = out.stdout.to_ascii_lowercase();
            assert!(!out.stdout.contains("do-not-leak"), "{}", out.stdout);
            assert!(lower.contains("fintether_test_passed=passed-on"));
            assert!(lower.contains("systemroot="));
            assert!(lower.contains("path="));
        }

        #[tokio::test]
        async fn placeholder_value_cannot_become_an_option() {
            let dir = tempfile::tempdir().unwrap();
            let run = format!("{}, '{{text}}'", testkit("ftest_echo"));
            let path = command(dir.path(), &run, "timeout=\"30s\"\nargs={text=\"text\"}");
            for bad in ["/s", "-x", "--help"] {
                let out = execute(&path, "t", &json!({ "text": bad }), |_, _| {})
                    .await
                    .unwrap();
                assert_eq!(out.error_code.as_deref(), Some("invalid_args"), "{bad}");
            }
            let ok = execute(&path, "t", &json!({"text": "a/b"}), |_, _| {})
                .await
                .unwrap();
            assert_eq!(ok.exit_code, Some(0));
        }

        #[test]
        fn loose_allow_list_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("access.toml");
            let body = "[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[\"true\"]\n";
            std::fs::write(&path, body).unwrap();
            assert_eq!(load_path(&path).unwrap_err(), AccessError::Insecure);
            // A loose file is left unchanged. Rewriting it would replace
            // bytes that may not be the owner's.
            assert_eq!(
                write_private(&path, body).unwrap_err(),
                AccessError::Insecure
            );
            assert_eq!(std::fs::read(&path).unwrap(), body.as_bytes());
            std::fs::remove_file(&path).unwrap();
            write_private(&path, body).unwrap();
            assert!(load_path(&path).is_ok());
            approve(&path).unwrap();
            let record = dir.path().join(APPROVAL_FILE);
            fintether_runtime::ensure_private_file(&record).unwrap();
            assert!(load_approved(&path).is_ok());
        }

        #[tokio::test]
        async fn batch_names_with_trailing_dots_or_spaces_are_refused() {
            let dir = tempfile::tempdir().unwrap();
            for name in ["job.bat.", "job.bat ", "job.cmd ."] {
                let program = dir.path().join(name);
                let path = command(dir.path(), &format!("'{}'", program.display()), "");
                let out = execute(&path, "t", &json!({}), |_, _| {}).await.unwrap();
                assert_eq!(
                    out.error_code.as_deref(),
                    Some("shell_unsupported"),
                    "{name:?}"
                );
            }
        }

        #[tokio::test]
        async fn command_starts_in_its_directory() {
            let dir = tempfile::tempdir().unwrap();
            let work = dir.path().join("work");
            std::fs::create_dir(&work).unwrap();
            let run = format!("{}, 'cwd'", testkit("ftest_probe"));
            let path = command(
                dir.path(),
                &run,
                &format!("timeout=\"30s\"\nin='{}'", work.display()),
            );
            let out = execute(&path, "t", &json!({}), |_, _| {}).await.unwrap();
            assert_eq!(out.exit_code, Some(0), "{out:?}");
            assert_eq!(
                std::fs::canonicalize(out.stdout.trim()).unwrap(),
                work.canonicalize().unwrap()
            );
        }

        #[tokio::test]
        async fn dropping_the_call_stops_the_process_tree() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pids");
            let run = format!(
                "{}, 'parent', '60', '{}'",
                testkit("ftest_tree"),
                pid_file.display()
            );
            let path = command(dir.path(), &run, "timeout=\"30m\"");
            let running = path.clone();
            let task = tokio::spawn(async move {
                let _ = execute(&running, "t", &json!({}), |_, _| {}).await;
            });
            for _ in 0..100 {
                if std::fs::read_to_string(&pid_file)
                    .map(|text| text.lines().count() >= 2)
                    .unwrap_or(false)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            task.abort();
            let pids = pids(&pid_file);
            assert_eq!(pids.len(), 2);
            assert!(
                gone(&pids).await,
                "a process survived dropping the call: {pids:?}"
            );
        }

        fn program(name: &str) -> String {
            testkit(name).trim_matches('\'').to_string()
        }

        #[tokio::test]
        async fn computer_cli_runs_the_named_program() {
            let dir = tempfile::tempdir().unwrap();
            let path = write_sample(
                dir.path(),
                &format!(
                    "[[allow]]\nname=\"desk\"\ndescription=\"d\"\nprogram='{}'\nactions=[\"key\"]\n[allow.argv]\nkey=[\"{{key}}\"]\n",
                    program("ftest_echo")
                ),
            );
            let out = execute(&path, "desk_key", &json!({"key": "a"}), |_, _| {})
                .await
                .unwrap();
            assert_eq!(out.error_code, None, "{out:?}");
            assert_eq!(out.exit_code, Some(0));
            assert!(out.stdout.contains("\"a\""), "{}", out.stdout);
        }

        #[tokio::test]
        async fn computer_batch_program_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let path = write_sample(
                dir.path(),
                &format!(
                    "[[allow]]\nname=\"desk\"\ndescription=\"d\"\nprogram='{}'\nactions=[\"key\"]\n[allow.argv]\nkey=[\"press\",\"{{key}}\"]\n",
                    dir.path().join("job.bat.").display()
                ),
            );
            let out = execute(&path, "desk_key", &json!({"key": "a"}), |_, _| {})
                .await
                .unwrap();
            assert_eq!(out.error_code.as_deref(), Some("shell_unsupported"));
        }

        #[tokio::test]
        async fn computer_cancel_stops_the_process_tree() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pids");
            let path = write_sample(
                dir.path(),
                &format!(
                    "[[allow]]\nname=\"desk\"\ndescription=\"d\"\nprogram='{}'\nactions=[\"key\"]\n[allow.argv]\nkey=[\"parent\",\"60\",\"{}\",\"{{key}}\"]\n",
                    program("ftest_tree"),
                    pid_file.display().to_string().replace('\\', "\\\\")
                ),
            );
            let (stop, cancel) = tokio::sync::watch::channel(false);
            let watched = pid_file.clone();
            tokio::spawn(async move {
                while std::fs::read_to_string(&watched)
                    .map_or(true, |text| text.lines().count() < 2)
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let _ = stop.send(true);
            });
            let exec = Exec {
                confinement: &Unconfined,
                cancel: Some(cancel),
                require_approval: false,
            };
            let out = execute_with(&path, "desk_key", &json!({"key": "a"}), exec, |_, _| {})
                .await
                .unwrap();
            assert_eq!(out.error_code.as_deref(), Some("cancelled"), "{out:?}");
            let pids = pids(&pid_file);
            assert!(gone(&pids).await, "a process survived the cancel: {pids:?}");
        }

        #[tokio::test]
        async fn computer_mcp_action_is_stopped_with_the_server() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pid");
            let path = write_sample(
                dir.path(),
                &format!(
                    "[[allow]]\nname=\"desk\"\ndescription=\"d\"\nprogram='{}'\ninterface=\"mcp\"\nactions=[\"key\"]\nmcp_args=[\"mcp\",\"{}\"]\n",
                    program("ftest_probe"),
                    pid_file.display().to_string().replace('\\', "\\\\")
                ),
            );
            let out = execute(&path, "desk_key", &json!({"key": "a"}), |_, _| {})
                .await
                .unwrap();
            assert_eq!(out.error_code, None, "{out:?}");
            assert!(out.stdout.contains("pressed"), "{}", out.stdout);
            let pid: u32 = std::fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(gone(&[pid]).await, "mcp server survived the call: {pid}");
        }
    }

    /// Stands in for a confining wrapper: `/bin/sh` prints wrapper lines on
    /// stderr around the command and always exits 0 itself.
    #[cfg(unix)]
    struct FakeWrapper {
        trailer: &'static str,
    }

    #[cfg(unix)]
    struct FakeMonitor {
        seen: Option<i32>,
    }

    #[cfg(unix)]
    impl Monitor for FakeMonitor {
        fn command_part<'a>(&mut self, line: &'a str) -> &'a str {
            match line.find("wrapper: ") {
                Some(at) => {
                    if let Some(code) = line[at..].strip_prefix("wrapper: exit=") {
                        self.seen = code.parse().ok();
                    }
                    &line[..at]
                }
                None => line,
            }
        }
        fn verdict(&mut self, wrapper_exit: Option<i32>) -> Verdict {
            match (wrapper_exit, self.seen) {
                (Some(0), Some(code)) => Verdict::Exited(Some(code)),
                _ => Verdict::Failed("no wrapper result".into()),
            }
        }
    }

    #[cfg(unix)]
    impl Confinement for FakeWrapper {
        fn label(&self) -> &'static str {
            "fake"
        }
        fn wrap(&self, _entry: &AllowEntry, launch: Launch) -> Result<Confined, String> {
            if launch.args.iter().any(|a| a.contains("refuse-me")) {
                return Err("policy refused".into());
            }
            let script = format!(
                "echo 'wrapper: starting' >&2; \"$@\"; code=$?; printf '{}' \"$code\" >&2; exit 0",
                self.trailer
            );
            let mut args = vec!["-c".to_string(), script, "sh".to_string(), launch.program];
            args.extend(launch.args);
            Ok(Confined {
                launch: Launch {
                    program: "/bin/sh".into(),
                    args,
                    ..launch
                },
                monitor: Some(Box::new(FakeMonitor { seen: None })),
            })
        }
    }

    #[cfg(unix)]
    async fn run_wrapped(wrapper: &FakeWrapper, command: &str) -> RunOutput {
        let dir = tempfile::tempdir().unwrap();
        let path = workspace_file(dir.path(), "10s");
        let exec = Exec {
            confinement: wrapper,
            cancel: None,
            require_approval: false,
        };
        execute_with(&path, "w", &json!({"command": command}), exec, |_, _| {})
            .await
            .unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wrapped_command_reports_its_own_exit_code_and_clean_stderr() {
        let wrapper = FakeWrapper {
            trailer: "wrapper: exit=%s\\n",
        };
        let out = run_wrapped(
            &wrapper,
            "echo out; echo warn >&2; printf partial >&2; exit 7",
        )
        .await;
        assert_eq!(out.exit_code, Some(7));
        assert!(out.error_code.is_none());
        assert_eq!(out.stdout, "out\n");
        assert_eq!(out.stderr, "warn\npartial");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wrapper_without_a_result_fails_closed() {
        let silent = FakeWrapper {
            trailer: "wrapper: gave up %s\\n",
        };
        let out = run_wrapped(&silent, "exit 0").await;
        assert_eq!(out.exit_code, None);
        assert_eq!(out.error_code.as_deref(), Some("confinement_failed"));
        assert_eq!(out.detail.as_deref(), Some("no wrapper result"));

        let wrapper = FakeWrapper {
            trailer: "wrapper: exit=%s\\n",
        };
        let refused = run_wrapped(&wrapper, "echo refuse-me").await;
        assert_eq!(refused.error_code.as_deref(), Some("confinement_failed"));
        assert_eq!(refused.detail.as_deref(), Some("policy refused"));
        assert!(refused.stdout.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_group_readable_allow_list() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.toml");
        std::fs::write(
            &path,
            "[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[\"true\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load_path(&path).unwrap_err(), AccessError::Insecure);
    }

    const PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x05, 0xFE, 0x02, 0xFE, 0xDC, 0xCC,
        0x59, 0xE7, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    fn python() -> &'static str {
        if Path::new("/usr/bin/python3").is_file() {
            "/usr/bin/python3"
        } else {
            "python3"
        }
    }

    fn computer_file(dir: &Path, body: &str) -> PathBuf {
        write_sample(dir, body)
    }

    #[test]
    fn computer_entry_is_separate_from_a_command_and_a_workspace() {
        // Absolute on the host this test compiles for. A leading slash is not
        // absolute on Windows.
        let program = if cfg!(windows) {
            "C:/Tools/usecomputer.exe"
        } else {
            "/usr/local/bin/usecomputer"
        };
        let text = format!(
            r#"
[[allow]]
name = "desk"
description = "This screen"
program = "{program}"
actions = ["screenshot", "click", "type", "key"]
env = ["DISPLAY"]
timeout = "30s"

[allow.argv]
screenshot = ["screenshot", "{{output}}", "--json"]
click = ["click", "-x", "{{x}}", "-y", "{{y}}"]
type = ["type", "{{text}}"]
key = ["press", "{{key}}"]
"#
        );
        let file = load_str(&text).unwrap();
        assert_eq!(file.entries.len(), 1);
        let tools = advertise(&file.entries[0], true);
        assert_eq!(tools.len(), 4);
        assert_eq!(tools[0]["name"], "desk_screenshot");
        assert_eq!(tools[0]["action"], "screenshot");
        assert_eq!(tools[0]["computer"], true);
        assert_eq!(tools[0]["shell"], false);
        assert_eq!(tools[0]["confined"], false);
        assert_eq!(tools[0]["finshield"], "unverified");
        assert!(tools[0].get("network").is_none());
        assert_eq!(tools[3]["name"], "desk_key");
        assert_eq!(
            computer_action(&file, "desk_screenshot"),
            Some("screenshot")
        );
        assert_eq!(computer_action(&file, "desk"), None);
        assert!(load_str(
            "[[allow]]\nname=\"d\"\ndescription=\"d\"\nprogram=\"/bin/tool\"\nshell=true\nactions=[\"screenshot\"]\nin=\"/tmp\"\n"
        )
        .is_err());
        assert!(load_str(
            "[[allow]]\nname=\"d\"\ndescription=\"d\"\nprogram=\"/bin/sh\"\nactions=[\"type\"]\n"
        )
        .is_err());
        assert!(load_str(
            "[[allow]]\nname=\"d\"\ndescription=\"d\"\nprogram=\"tool\"\nactions=[\"screenshot\"]\n"
        )
        .is_err());
        assert!(load_str(
            "[[allow]]\nname=\"d\"\ndescription=\"d\"\nprogram=\"/bin/tool\"\nactions=[\"drag\"]\n"
        )
        .is_err());
        assert!(load_str(
            "[[allow]]\nname=\"desk_screenshot\"\ndescription=\"d\"\nrun=[\"/bin/true\"]\n\n[[allow]]\nname=\"desk\"\ndescription=\"d\"\nprogram=\"/bin/tool\"\nactions=[\"screenshot\"]\n"
        )
        .is_err());
    }

    #[cfg(unix)]
    fn write_stub(dir: &Path, source: &str) -> PathBuf {
        let path = dir.join("stub.py");
        std::fs::write(&path, source).unwrap();
        path
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn screenshot_returns_an_image_and_disallowed_calls_do_not_run() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let child_pid = dir.path().join("child");
        let stub = write_stub(
            dir.path(),
            &format!(
                r#"
import os, pathlib, sys
marker = pathlib.Path({marker:?})
png = bytes({png:?})
kind = sys.argv[1]
marker.write_text("\n".join(sys.argv))
if kind == "screenshot":
    pathlib.Path(sys.argv[2]).write_bytes(png)
    sys.stdout.write('{{"ok": true}}\n')
elif kind == "png":
    sys.stdout.buffer.write(png)
elif kind == "b64":
    import base64
    sys.stdout.write(base64.b64encode(png).decode())
elif kind == "big":
    pathlib.Path(sys.argv[2]).write_bytes(b"\x89PNG\r\n\x1a\n" + b"x" * ({limit} + 8))
elif kind == "child":
    pid = os.fork()
    if pid == 0:
        import time
        time.sleep(30)
        os._exit(0)
    pathlib.Path({child:?}).write_text(str(pid))
    pathlib.Path(sys.argv[2]).write_bytes(png)
elif kind == "env":
    marker.write_text(os.environ.get("DISPLAY", "MISSING"))
    pathlib.Path(sys.argv[2]).write_bytes(png)
"#,
                marker = marker,
                png = PNG,
                limit = MAX_IMAGE_BYTES,
                child = child_pid,
            ),
        );
        let toml = format!(
            r#"
[[allow]]
name = "desk"
description = "This screen"
program = "{python}"
actions = ["screenshot", "click", "type", "key"]
timeout = "30s"

[allow.argv]
screenshot = ["{stub}", "screenshot", "{{output}}"]
click = ["{stub}", "click", "{{x}}", "{{y}}"]
type = ["{stub}", "type", "{{text}}"]
key = ["{stub}", "key", "{{key}}"]
"#,
            python = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &toml);
        let out = execute(&path, "desk_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0), "{out:?} stderr={}", out.stderr);
        assert!(out.error_code.is_none());
        assert_eq!(out.action.as_deref(), Some("screenshot"));
        let image = out.image.expect("image");
        assert_eq!(image.mime, "image/png");
        assert_eq!(image.bytes, PNG);
        assert!(out.stdout.contains("ok"));
        assert!(!out.stdout.contains("PNG"));
        let recorded = std::fs::read_to_string(&marker).unwrap();
        let shot = recorded.lines().nth(2).unwrap();
        assert!(
            !Path::new(shot).exists(),
            "screenshot file was kept: {shot}"
        );
        assert!(!recorded.contains("/bin/sh"));

        let _ = std::fs::remove_file(&marker);
        let refused = execute(
            &path,
            "desk_screenshot",
            &json!({"program": "/bin/sh", "command": "id"}),
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(refused.error_code.as_deref(), Some("invalid_args"));
        assert!(refused.image.is_none());
        assert!(!marker.exists(), "disallowed program ran");

        let missing = execute(&path, "desk_scroll", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(missing.error_code.as_deref(), Some("not_allowed"));
        assert!(!marker.exists());

        let dash = execute(&path, "desk_type", &json!({"text": "-rf /"}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(dash.error_code.as_deref(), Some("invalid_args"));
        assert!(!marker.exists());

        let typed = execute(&path, "desk_type", &json!({"text": "hello"}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(typed.exit_code, Some(0), "{}", typed.stderr);
        let ran = std::fs::read_to_string(&marker).unwrap();
        assert!(ran.contains("hello"));
        assert!(!ran.contains("/bin/sh -c"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stdout_png_and_base64_are_images_not_command_text() {
        let dir = tempfile::tempdir().unwrap();
        let stub = write_stub(
            dir.path(),
            &format!(
                "import sys\npng = bytes({png:?})\nkind = sys.argv[1]\n\
                 \nif kind == 'png':\n    sys.stdout.buffer.write(png)\n\
                 elif kind == 'b64':\n    import base64\n    sys.stdout.write(base64.b64encode(png).decode())\n",
                png = PNG,
            ),
        );
        let toml = format!(
            "[[allow]]\nname=\"see\"\ndescription=\"Shot\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\ntimeout=\"30s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\", \"png\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &toml);
        let out = execute(&path, "see_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(out.stdout, "");
        assert_eq!(out.image.unwrap().bytes, PNG);

        let b64 = format!(
            "[[allow]]\nname=\"see\"\ndescription=\"Shot\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\ntimeout=\"30s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\", \"b64\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &b64);
        let out = execute(&path, "see_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(out.stdout, "");
        assert_eq!(out.image.expect("base64 image").bytes, PNG);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn base64_screenshot_larger_than_the_text_cap_is_still_an_image() {
        let dir = tempfile::tempdir().unwrap();
        let stub = write_stub(
            dir.path(),
            "import base64, sys\n\
             png = b'\\x89PNG\\r\\n\\x1a\\n' + b'x' * 1_100_000\n\
             sys.stdout.write(base64.b64encode(png).decode())\n",
        );
        let toml = format!(
            "[[allow]]\nname=\"see\"\ndescription=\"Shot\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\ntimeout=\"20s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &toml);
        let mut chunks = Vec::new();
        let out = execute(&path, "see_screenshot", &json!({}), |stream, text| {
            chunks.push((stream, text.to_string()));
        })
        .await
        .unwrap();
        assert_eq!(out.error_code, None, "{}", out.stderr);
        assert_eq!(out.stdout, "");
        assert!(chunks.is_empty(), "image bytes were sent as text");
        let image = out.image.expect("image");
        assert_eq!(image.mime, "image/png");
        assert!(image.bytes.len() > MAX_OUTPUT);
        assert!(image.bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn oversized_screenshot_is_image_limit_and_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let stub = write_stub(
            dir.path(),
            &format!(
                "import pathlib, sys\npathlib.Path({marker:?}).write_text(sys.argv[1])\n\
                 pathlib.Path(sys.argv[1]).write_bytes(b'\\x89PNG\\r\\n\\x1a\\n' + b'x' * ({limit} + 8))\n",
                marker = marker,
                limit = MAX_IMAGE_BYTES,
            ),
        );
        let toml = format!(
            "[[allow]]\nname=\"see\"\ndescription=\"Shot\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\ntimeout=\"20s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\", \"{{output}}\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &toml);
        let out = execute(&path, "see_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("image_limit"));
        assert!(out.image.is_none());
        let shot = std::fs::read_to_string(&marker).unwrap();
        assert!(!Path::new(shot.trim()).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn finsafe_does_not_run_computer_use() {
        struct Label;
        impl Confinement for Label {
            fn label(&self) -> &'static str {
                "finsafe"
            }
            fn wrap(&self, _: &AllowEntry, _: Launch) -> Result<Confined, String> {
                panic!("computer use was wrapped");
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let stub = write_stub(
            dir.path(),
            &format!(
                "import pathlib, sys\npathlib.Path({marker:?}).write_text('ran')\n",
                marker = marker
            ),
        );
        let toml = format!(
            "[[allow]]\nname=\"desk\"\ndescription=\"Screen\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\ntimeout=\"5s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &toml);
        let exec = Exec {
            confinement: &Label,
            cancel: None,
            require_approval: false,
        };
        let out = execute_with(&path, "desk_screenshot", &json!({}), exec, |_, _| {})
            .await
            .unwrap();
        assert_eq!(out.error_code.as_deref(), Some("confinement_failed"));
        assert_eq!(out.detail.as_deref(), Some(FINSHIELD_UNVERIFIED));
        assert!(!marker.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_server_handles_one_action_and_then_exits() {
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("seen");
        let pidfile = dir.path().join("pid");
        let stub = write_stub(
            dir.path(),
            &format!(
                r#"
import base64, json, os, sys, time
open({pidfile:?}, "w").write(str(os.getpid()))
png = base64.b64encode(bytes({png:?})).decode()
while True:
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocolVersion":"2024-11-05","capabilities":{{}},"serverInfo":{{"name":"fake","version":"0"}}}}}}) + "\n")
        sys.stdout.flush()
    elif msg.get("method") == "tools/call":
        open({seen:?}, "w").write(msg["params"]["name"])
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"content":[{{"type":"text","text":"seen"}},{{"type":"image","data":png,"mimeType":"image/png"}}],"isError":False}}}}) + "\n")
        sys.stdout.flush()
        time.sleep(30)
"#,
                pidfile = pidfile,
                png = PNG,
                seen = seen,
            ),
        );
        let toml = format!(
            r#"
[[allow]]
name = "hands"
description = "Desktop MCP"
program = "{py}"
interface = "mcp"
mcp_args = ["{stub}"]
actions = ["screenshot"]
timeout = "30s"

[allow.mcp_tool]
screenshot = "capture_display"
"#,
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &toml);
        let out = execute(&path, "hands_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert_eq!(out.stdout, "seen");
        assert!(!out.stdout.contains("iVBORw0KGgo"));
        assert_eq!(out.image.expect("mcp image").bytes, PNG);
        assert_eq!(std::fs::read_to_string(&seen).unwrap(), "capture_display");
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!alive(pid), "mcp server still running");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn display_is_passed_only_when_the_entry_lists_it() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("display");
        let stub = write_stub(
            dir.path(),
            &format!(
                "import os, pathlib, sys\npathlib.Path({marker:?}).write_text(os.environ.get('DISPLAY', 'MISSING'))\npathlib.Path(sys.argv[2]).write_bytes(bytes({png:?}))\n",
                marker = marker,
                png = PNG,
            ),
        );
        let without = format!(
            "[[allow]]\nname=\"see\"\ndescription=\"Shot\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\ntimeout=\"30s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\", \"env\", \"{{output}}\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &without);
        let out = execute(&path, "see_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert!(out.image.is_some(), "{out:?}");
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "MISSING");

        let with = format!(
            "[[allow]]\nname=\"see\"\ndescription=\"Shot\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\nenv=[\"DISPLAY\"]\ntimeout=\"30s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\", \"env\", \"{{output}}\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &with);
        execute(&path, "see_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        let recorded = std::fs::read_to_string(&marker).unwrap();
        match std::env::var("DISPLAY") {
            Ok(display) => assert_eq!(recorded, display),
            Err(_) => assert_eq!(recorded, "MISSING"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_background_child_of_one_action_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let child_pid = dir.path().join("child");
        let stub = write_stub(
            dir.path(),
            &format!(
                r#"
import os, pathlib, sys, time
png = bytes({png:?})
pid = os.fork()
if pid == 0:
    time.sleep(30)
    os._exit(0)
pathlib.Path({child:?}).write_text(str(pid))
pathlib.Path(sys.argv[1]).write_bytes(png)
"#,
                png = PNG,
                child = child_pid,
            ),
        );
        let toml = format!(
            "[[allow]]\nname=\"see\"\ndescription=\"Shot\"\nprogram=\"{py}\"\nactions=[\"screenshot\"]\ntimeout=\"30s\"\n\n[allow.argv]\nscreenshot=[\"{stub}\", \"{{output}}\"]\n",
            py = python(),
            stub = stub.display(),
        );
        let path = computer_file(dir.path(), &toml);
        let out = execute(&path, "see_screenshot", &json!({}), |_, _| {})
            .await
            .unwrap();
        assert!(out.image.is_some(), "{out:?}");
        let pid: i32 = std::fs::read_to_string(&child_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!alive(pid), "background child survived the action");
    }

    /// Bytes with no newline. `poll_read` reports EOF only after `cap` bytes,
    /// so a reader that slurps the line would pull `cap`, not stop at `limit`.
    #[cfg(unix)]
    struct Flood {
        produced: usize,
        cap: usize,
    }

    #[cfg(unix)]
    impl tokio::io::AsyncRead for Flood {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if this.produced >= this.cap {
                return std::task::Poll::Ready(Ok(()));
            }
            let n = buf.remaining().min(this.cap - this.produced);
            buf.put_slice(&vec![b'{'; n]);
            this.produced += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn newline_less_mcp_reply_stops_at_the_line_cap() {
        let limit = 256;
        let capacity = 64;
        let flood_cap = 2_000_000;
        let mut reader = tokio::io::BufReader::with_capacity(
            capacity,
            Flood {
                produced: 0,
                cap: flood_cap,
            },
        );
        let mut cancel = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let stop = computer::read_id(&mut reader, &mut cancel, deadline, 1, limit).await;
        assert!(matches!(stop, computer::ReadStop::TooLarge));
        let produced = reader.get_ref().produced;
        assert!(
            produced <= limit + capacity,
            "read {produced} bytes past the cap {limit}"
        );
        assert!(produced < flood_cap);

        let line = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
        let mut reader = tokio::io::BufReader::new(std::io::Cursor::new(line.to_vec()));
        let stop = computer::read_id(
            &mut reader,
            &mut cancel,
            deadline,
            1,
            computer::mcp_line_limit(),
        )
        .await;
        match stop {
            computer::ReadStop::Message(msg) => assert_eq!(msg["id"], 1),
            other => panic!("expected the matching line, got {other:?}"),
        }

        let mut reader = tokio::io::BufReader::new(std::io::Cursor::new(b"\xff\n".to_vec()));
        let stop = computer::read_id(&mut reader, &mut cancel, deadline, 1, limit).await;
        assert!(matches!(stop, computer::ReadStop::Failed));

        let mut reader = tokio::io::BufReader::new(std::io::Cursor::new(Vec::<u8>::new()));
        let stop = computer::read_id(&mut reader, &mut cancel, deadline, 1, limit).await;
        assert!(matches!(stop, computer::ReadStop::Failed));
    }
}
