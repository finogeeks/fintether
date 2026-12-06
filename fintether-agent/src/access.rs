//! Device allow-list (`access.toml`). The device re-reads the file on every call.
//! A name that is not listed does not run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

pub const DEFAULT_TIMEOUT: &str = "30m";
pub const MAX_ENTRIES: usize = 32;
const MAX_OUTPUT: usize = 1_048_576;

pub const SHELL_WARNING: &str = "`in` is the starting directory for this shell or workspace entry, not a confinement wall. A command can still reach anything this user account can reach. FinShield, a separate product, can confine commands.";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AccessError {
    #[error("{0}")]
    Invalid(String),
    #[error("access file must not be group or world accessible")]
    Insecure,
    #[error("access file unavailable")]
    Unavailable,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub name: String,
    pub description: String,
    pub kind: AllowKind,
    pub timeout: Duration,
    pub timeout_label: String,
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

fn expand_path(raw: &str) -> Result<PathBuf, AccessError> {
    if raw.is_empty() || raw.contains('\0') || raw.len() > 1024 {
        return Err(AccessError::Invalid("bad in path".into()));
    }
    if raw == "~" || raw.starts_with("~/") {
        let home = std::env::var_os("HOME")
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
        let kind = if raw.shell {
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
        entries.push(AllowEntry {
            name: raw.name,
            description: raw.description,
            kind,
            timeout,
            timeout_label: label.to_string(),
        });
    }
    Ok(AccessFile { entries })
}

pub fn load_path(path: &Path) -> Result<AccessFile, AccessError> {
    secure(path)?;
    let text = std::fs::read_to_string(path).map_err(|_| AccessError::Unavailable)?;
    load_str(&text)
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
        file.write_all(text.as_bytes())
            .map_err(|_| AccessError::Unavailable)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, text).map_err(|_| AccessError::Unavailable)?;
    }
    Ok(())
}

/// Run one listed entry. Unlisted names return `not_allowed` and do not start a process.
/// The gateway is not consulted.
pub async fn execute<F>(
    path: &Path,
    tool: &str,
    args: &Value,
    mut on_chunk: F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
    let file = load_path(path)?;
    let Some(entry) = file.entries.iter().find(|e| e.name == tool) else {
        return Ok(RunOutput {
            exit_code: None,
            timed_out: false,
            error_code: Some("not_allowed".into()),
            stdout: String::new(),
            stderr: String::new(),
            timeout_label: DEFAULT_TIMEOUT.into(),
        });
    };
    #[cfg(not(unix))]
    {
        let _ = (args, &mut on_chunk);
        return Ok(refused(entry, "unavailable"));
    }
    #[cfg(unix)]
    {
        run_unix(entry, args, &mut on_chunk).await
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
    }
}

#[cfg(unix)]
async fn run_unix<F>(
    entry: &AllowEntry,
    args: &Value,
    on_chunk: &mut F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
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
            let argv = run
                .iter()
                .map(|part| substitute(part, &values))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| AccessError::Invalid("bad placeholder".into()))?;
            let program = argv[0].clone();
            (program, argv, cwd.clone())
        }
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
    };
    spawn(entry, &program, &argv, cwd.as_deref(), on_chunk).await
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

#[cfg(unix)]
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

#[cfg(unix)]
impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(unix)]
async fn spawn<F>(
    entry: &AllowEntry,
    program: &str,
    argv: &[String],
    cwd: Option<&Path>,
    on_chunk: &mut F,
) -> Result<RunOutput, AccessError>
where
    F: FnMut(Stream, &str) + Send,
{
    use std::process::Stdio;
    use tokio::process::Command;

    let mut cmd = Command::new(program);
    if argv.len() > 1 {
        cmd.args(&argv[1..]);
    }
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => return Ok(refused(entry, "unavailable")),
    };
    let mut group = Group(child.id().and_then(|id| i32::try_from(id).ok()));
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
    let mut pipes_open = true;
    let status = loop {
        tokio::select! {
            biased;
            chunk = rx.recv(), if pipes_open => {
                let Some((stream, text)) = chunk else {
                    pipes_open = false;
                    continue;
                };
                let hit = match stream {
                    Stream::Stdout => take_chunk(&mut out, stream, &text, on_chunk),
                    Stream::Stderr => take_chunk(&mut err, stream, &text, on_chunk),
                };
                if hit {
                    limit = true;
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
            let hit = match stream {
                Stream::Stdout => take_chunk(&mut out, stream, &text, on_chunk),
                Stream::Stderr => take_chunk(&mut err, stream, &text, on_chunk),
            };
            if hit {
                limit = true;
            }
        }
    })
    .await;
    if drained.is_err() {
        stdout_task.abort();
        stderr_task.abort();
    }
    let exit_code = status.and_then(|s| s.code());
    let error_code = if limit {
        Some("output_limit".into())
    } else if timed_out {
        Some("timed_out".into())
    } else {
        None
    };
    Ok(RunOutput {
        exit_code: if timed_out || limit { None } else { exit_code },
        timed_out,
        error_code,
        stdout: out,
        stderr: err,
        timeout_label: entry.timeout_label.clone(),
    })
}

#[cfg(unix)]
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
#[cfg_attr(not(unix), allow(dead_code))]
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
}
