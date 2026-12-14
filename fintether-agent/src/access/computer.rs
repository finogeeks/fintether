//! Computer-use entries. The owner names one installed program and the actions
//! it may perform. The agent picks an allowed action and its fields. It does
//! not choose the program and it does not pass a shell command.
//!
//! One call runs one action. A command-line program is expected to exit. A
//! local MCP server is started for that call, sent one `tools/call`, and then
//! stopped. Screenshots are images with their own size limit. They are not
//! command text and they are not written to the audit log.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use super::{expand_path, AccessError, AllowEntry, Stream, MAX_OUTPUT};

/// A screenshot or other image returned to the agent. The audit log records
/// the length, not these bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ImageOutput {
    pub mime: String,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for ImageOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageOutput")
            .field("mime", &self.mime)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Separate from the 1 MiB text-stream cap. Shared with the gateway so the
/// two sides use one cap. Larger images stop the call with `image_limit`.
pub use fintether_protocol::session_policy::MAX_COMPUTER_IMAGE_BYTES as MAX_IMAGE_BYTES;
pub const ACTIONS: &[&str] = &["screenshot", "click", "type", "key"];

/// Shown on the device when FinShield was requested. The call does not run.
pub const FINSHIELD_UNVERIFIED: &str = "computer use is not run through FinShield; whether a confined process can capture the screen and send input is unverified";

const MAX_TEXT: usize = 4_000;
const MAX_COORD: i64 = 100_000;
const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "cmd.exe",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComputerInterface {
    Cli,
    Mcp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerSpec {
    pub program: PathBuf,
    pub interface: ComputerInterface,
    pub actions: Vec<String>,
    /// Owner-fixed argv for each action, including defaults. Placeholders
    /// remain; the agent never supplies this list.
    pub argv: BTreeMap<String, Vec<String>>,
    pub mcp_args: Vec<String>,
    /// MCP tool name for each action. Defaults to the action name.
    pub mcp_tool: BTreeMap<String, String>,
}

pub fn image_mime(bytes: &[u8]) -> Option<&'static str> {
    fintether_protocol::session_policy::computer_image_mime(bytes)
}

pub fn action_schema(action: &str) -> Value {
    match action {
        "screenshot" => json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        "click" => json!({
            "type": "object",
            "properties": {
                "x": {"type": "integer", "minimum": 0, "maximum": MAX_COORD},
                "y": {"type": "integer", "minimum": 0, "maximum": MAX_COORD},
                "button": {"type": "string", "enum": ["left", "right", "middle"]}
            },
            "required": ["x", "y"],
            "additionalProperties": false
        }),
        "type" => json!({
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT}
            },
            "required": ["text"],
            "additionalProperties": false
        }),
        "key" => json!({
            "type": "object",
            "properties": {
                "key": {"type": "string", "minLength": 1, "maxLength": 64}
            },
            "required": ["key"],
            "additionalProperties": false
        }),
        _ => json!({"type": "object", "additionalProperties": false}),
    }
}

pub fn tool_name(entry: &str, action: &str) -> String {
    format!("{entry}_{action}")
}

pub struct ComputerDraft<'a> {
    pub name: &'a str,
    pub program: &'a str,
    pub actions: &'a [String],
    pub interface: Option<&'a str>,
    pub argv: &'a BTreeMap<String, Vec<String>>,
    pub mcp_args: &'a [String],
    pub mcp_tool: &'a BTreeMap<String, String>,
    pub has_in: bool,
    pub has_args: bool,
    pub network: bool,
    pub has_read: bool,
    pub has_write: bool,
}

pub fn parse(draft: ComputerDraft<'_>) -> Result<ComputerSpec, AccessError> {
    let name = draft.name;
    if draft.has_in || draft.has_args || draft.network || draft.has_read || draft.has_write {
        return Err(AccessError::Invalid(format!(
            "{name}: computer use does not take in, args, network, read, or write"
        )));
    }
    let program = expand_path(draft.program)?;
    if !program.is_absolute() {
        return Err(AccessError::Invalid(format!(
            "{name}: program must be an absolute path"
        )));
    }
    if is_shell(program.as_path()) {
        return Err(AccessError::Invalid(format!(
            "{name}: program must be the computer-use tool, not a shell"
        )));
    }
    if draft.actions.is_empty() || draft.actions.len() > ACTIONS.len() {
        return Err(AccessError::Invalid(format!(
            "{name}: actions must list screenshot, click, type, or key"
        )));
    }
    let mut seen = BTreeSet::new();
    for action in draft.actions {
        if !ACTIONS.contains(&action.as_str()) {
            return Err(AccessError::Invalid(format!(
                "{name}: unknown computer action {action}"
            )));
        }
        if !seen.insert(action.clone()) {
            return Err(AccessError::Invalid(format!(
                "{name}: duplicate action {action}"
            )));
        }
    }
    let interface = match draft.interface.unwrap_or("cli") {
        "cli" => ComputerInterface::Cli,
        "mcp" => ComputerInterface::Mcp,
        other => {
            return Err(AccessError::Invalid(format!(
                "{name}: interface must be cli or mcp, not {other}"
            )));
        }
    };
    if !draft.mcp_args.is_empty() && interface != ComputerInterface::Mcp {
        return Err(AccessError::Invalid(format!(
            "{name}: mcp_args is only for interface mcp"
        )));
    }
    if !draft.argv.is_empty() && interface != ComputerInterface::Cli {
        return Err(AccessError::Invalid(format!(
            "{name}: argv is only for interface cli"
        )));
    }
    let mcp_args = if interface == ComputerInterface::Mcp {
        check_fixed_args(name, "mcp_args", draft.mcp_args)?
    } else {
        Vec::new()
    };
    let mut argv = BTreeMap::new();
    let mut mcp_tool = BTreeMap::new();
    for action in draft.actions {
        match interface {
            ComputerInterface::Cli => {
                let template = draft
                    .argv
                    .get(action)
                    .cloned()
                    .unwrap_or_else(|| default_template(action));
                check_template(name, action, &template)?;
                argv.insert(action.clone(), template);
            }
            ComputerInterface::Mcp => {
                let tool = draft
                    .mcp_tool
                    .get(action)
                    .cloned()
                    .unwrap_or_else(|| action.clone());
                if !valid_tool(&tool) {
                    return Err(AccessError::Invalid(format!(
                        "{name}: bad MCP tool name for {action}"
                    )));
                }
                mcp_tool.insert(action.clone(), tool);
            }
        }
    }
    for key in draft.argv.keys() {
        if !seen.contains(key) {
            return Err(AccessError::Invalid(format!(
                "{name}: argv for an action that is not allowed ({key})"
            )));
        }
    }
    for key in draft.mcp_tool.keys() {
        if !seen.contains(key) {
            return Err(AccessError::Invalid(format!(
                "{name}: mcp_tool for an action that is not allowed ({key})"
            )));
        }
    }
    Ok(ComputerSpec {
        program,
        interface,
        actions: draft.actions.to_vec(),
        argv,
        mcp_args,
        mcp_tool,
    })
}

fn default_template(action: &str) -> Vec<String> {
    match action {
        "screenshot" => vec!["screenshot".into(), "--output".into(), "{output}".into()],
        "click" => vec![
            "click".into(),
            "--x".into(),
            "{x}".into(),
            "--y".into(),
            "{y}".into(),
        ],
        "type" => vec!["type".into(), "--text".into(), "{text}".into()],
        "key" => vec!["key".into(), "--key".into(), "{key}".into()],
        _ => Vec::new(),
    }
}

fn valid_tool(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=64).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

fn is_shell(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| SHELLS.iter().any(|s| s.eq_ignore_ascii_case(name)))
}

fn check_fixed_args(entry: &str, field: &str, args: &[String]) -> Result<Vec<String>, AccessError> {
    if args.len() > 16 {
        return Err(AccessError::Invalid(format!(
            "{entry}: {field} has at most 16 arguments"
        )));
    }
    for arg in args {
        if !clean_arg(arg) || is_shell_flag(arg) {
            return Err(AccessError::Invalid(format!(
                "{entry}: {field} must not be a shell command"
            )));
        }
    }
    Ok(args.to_vec())
}

fn clean_arg(arg: &str) -> bool {
    !arg.is_empty() && arg.len() <= 1024 && !arg.contains('\0') && !arg.contains('\n')
}

fn is_shell_flag(arg: &str) -> bool {
    let base = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
    SHELLS.iter().any(|s| s.eq_ignore_ascii_case(base))
        || matches!(arg, "-c" | "--command" | "-lc" | "-ic")
}

fn check_template(entry: &str, action: &str, template: &[String]) -> Result<(), AccessError> {
    if template.is_empty() || template.len() > 16 {
        return Err(AccessError::Invalid(format!(
            "{entry}: argv for {action} needs 1 to 16 arguments"
        )));
    }
    let allowed: &[&str] = match action {
        "screenshot" => &["output"],
        "click" => &["x", "y", "button"],
        "type" => &["text"],
        "key" => &["key"],
        _ => &[],
    };
    let required: &[&str] = match action {
        "click" => &["x", "y"],
        "type" => &["text"],
        "key" => &["key"],
        _ => &[],
    };
    let mut used = BTreeSet::new();
    for arg in template {
        if !clean_arg(arg) || is_shell_flag(arg) {
            return Err(AccessError::Invalid(format!(
                "{entry}: argv for {action} must not be a shell command"
            )));
        }
        for name in placeholders(arg)
            .map_err(|why| AccessError::Invalid(format!("{entry}: argv for {action}: {why}")))?
        {
            if !allowed.contains(&name.as_str()) {
                return Err(AccessError::Invalid(format!(
                    "{entry}: argv for {action} cannot use {{{name}}}"
                )));
            }
            used.insert(name);
        }
    }
    for name in required {
        if !used.contains(*name) {
            return Err(AccessError::Invalid(format!(
                "{entry}: argv for {action} must include {{{name}}}"
            )));
        }
    }
    Ok(())
}

fn placeholders(part: &str) -> Result<Vec<String>, String> {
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
            return Err("unclosed placeholder".into());
        };
        let name = &rest[..end];
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return Err(format!("bad placeholder {{{name}}}"));
        }
        out.push(name.to_string());
        i += end + 2;
    }
    Ok(out)
}

struct Prepared {
    values: BTreeMap<String, String>,
    output: bool,
}

fn prepare(spec: &ComputerSpec, action: &str, args: &Value) -> Result<Prepared, ()> {
    let obj = args.as_object().ok_or(())?;
    let mut values = BTreeMap::new();
    let output = spec.interface == ComputerInterface::Cli
        && spec
            .argv
            .get(action)
            .is_some_and(|argv| argv.iter().any(|p| p.contains("{output}")));
    match action {
        "screenshot" => {
            if !obj.is_empty() {
                return Err(());
            }
        }
        "click" => {
            if obj.keys().any(|k| k != "x" && k != "y" && k != "button")
                || !obj.contains_key("x")
                || !obj.contains_key("y")
            {
                return Err(());
            }
            values.insert("x".into(), coord(obj.get("x").ok_or(())?)?);
            values.insert("y".into(), coord(obj.get("y").ok_or(())?)?);
            if let Some(button) = obj.get("button") {
                let button = button
                    .as_str()
                    .filter(|s| matches!(*s, "left" | "right" | "middle"));
                let Some(button) = button else {
                    return Err(());
                };
                let template_has_button = spec
                    .argv
                    .get(action)
                    .is_some_and(|argv| argv.iter().any(|p| p.contains("{button}")));
                if spec.interface == ComputerInterface::Cli && !template_has_button {
                    return Err(());
                }
                values.insert("button".into(), button.into());
            } else if spec.interface == ComputerInterface::Cli
                && spec.argv.get(action).is_some_and(|argv| {
                    argv.iter().any(|part| {
                        placeholders(part)
                            .ok()
                            .is_some_and(|names| names.iter().any(|name| name == "button"))
                    })
                })
            {
                values.insert("button".into(), "left".into());
            }
        }
        "type" => {
            if obj.len() != 1 || !obj.contains_key("text") {
                return Err(());
            }
            let text = obj["text"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= MAX_TEXT && !s.contains('\0'));
            let Some(text) = text else {
                return Err(());
            };
            values.insert("text".into(), text.into());
        }
        "key" => {
            if obj.len() != 1 || !obj.contains_key("key") {
                return Err(());
            }
            let key = obj["key"].as_str().filter(|s| valid_key(s));
            let Some(key) = key else {
                return Err(());
            };
            values.insert("key".into(), key.into());
        }
        _ => return Err(()),
    }
    Ok(Prepared { values, output })
}

fn coord(value: &Value) -> Result<String, ()> {
    let n = value.as_i64().filter(|n| (0..=MAX_COORD).contains(n));
    n.map(|n| n.to_string()).ok_or(())
}

fn valid_key(key: &str) -> bool {
    let b = key.as_bytes();
    (1..=64).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'+' || *c == b'-')
}

fn fill(template: &[String], values: &BTreeMap<String, String>) -> Result<Vec<String>, ()> {
    let mut out = Vec::with_capacity(template.len());
    for part in template {
        if let Some(name) = part
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
        {
            let value = values.get(name).ok_or(())?;
            if value.starts_with('-') {
                return Err(());
            }
            out.push(value.clone());
            continue;
        }
        let mut filled = String::new();
        let mut rest = part.as_str();
        while let Some(start) = rest.find('{') {
            filled.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let end = after.find('}').ok_or(())?;
            filled.push_str(values.get(&after[..end]).ok_or(())?);
            rest = &after[end + 1..];
        }
        filled.push_str(rest);
        if filled.contains('\0') {
            return Err(());
        }
        out.push(filled);
    }
    Ok(out)
}

fn refused(entry: &AllowEntry, code: &str, action: &str) -> super::RunOutput {
    super::RunOutput {
        exit_code: None,
        timed_out: code == "timed_out",
        error_code: Some(code.into()),
        stdout: String::new(),
        stderr: String::new(),
        timeout_label: entry.timeout_label.clone(),
        detail: None,
        image: None,
        action: Some(action.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn text_output(
    entry: &AllowEntry,
    action: &str,
    exit_code: Option<i32>,
    error_code: Option<&str>,
    stdout: String,
    stderr: String,
    image: Option<ImageOutput>,
    timed_out: bool,
) -> super::RunOutput {
    super::RunOutput {
        exit_code,
        timed_out,
        error_code: error_code.map(str::to_string),
        stdout,
        stderr,
        timeout_label: entry.timeout_label.clone(),
        detail: None,
        image,
        action: Some(action.to_string()),
    }
}

fn base64_image_ceiling() -> usize {
    MAX_IMAGE_BYTES.div_ceil(3) * 4 + 4
}

/// Decode a whole-stdout base64 payload when it is an image and nothing else.
fn image_from_base64_text(text: &str) -> Option<ImageOutput> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 32 || compact.len() > MAX_IMAGE_BYTES * 2 {
        return None;
    }
    if !compact
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return None;
    }
    let bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        compact.as_bytes(),
    )
    .ok()?;
    if bytes.len() > MAX_IMAGE_BYTES {
        return None;
    }
    let mime = image_mime(&bytes)?;
    Some(ImageOutput {
        mime: mime.to_string(),
        bytes,
    })
}

struct TempShot {
    dir: PathBuf,
    file: PathBuf,
}

impl TempShot {
    fn create() -> Option<Self> {
        let dir = std::env::temp_dir().join(format!(
            "fintether-computer-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
        }
        #[cfg(windows)]
        {
            fintether_runtime::private_fs::ensure_dir(&dir).ok()?;
        }
        #[cfg(not(any(unix, windows)))]
        {
            std::fs::create_dir(&dir).ok()?;
        }
        Some(Self {
            file: dir.join("screen.png"),
            dir,
        })
    }
}

impl Drop for TempShot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn read_image_file(path: &Path) -> Result<Option<ImageOutput>, &'static str> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) => return Ok(None),
    };
    if !meta.is_file() {
        return Ok(None);
    }
    #[cfg(windows)]
    if fintether_runtime::private_fs::check_file(path).is_err() {
        return Err("unavailable");
    }
    if meta.len() > MAX_IMAGE_BYTES as u64 {
        return Err("image_limit");
    }
    let bytes = std::fs::read(path).map_err(|_| "unavailable")?;
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err("image_limit");
    }
    Ok(image_mime(&bytes).map(|mime| ImageOutput {
        mime: mime.to_string(),
        bytes,
    }))
}

pub async fn run<F>(
    entry: &AllowEntry,
    spec: &ComputerSpec,
    action: &str,
    args: &Value,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
    on_chunk: &mut F,
) -> super::RunOutput
where
    F: FnMut(Stream, &str) + Send,
{
    let prepared = match prepare(spec, action, args) {
        Ok(prepared) => prepared,
        Err(()) => return refused(entry, "invalid_args", action),
    };
    if cancel.as_ref().is_some_and(|c| *c.borrow()) {
        return refused(entry, "cancelled", action);
    }
    match spec.interface {
        ComputerInterface::Cli => run_cli(entry, spec, action, prepared, cancel, on_chunk).await,
        ComputerInterface::Mcp => run_mcp(entry, spec, action, prepared, cancel, on_chunk).await,
    }
}

struct Group {
    child: tokio::process::Child,
    #[cfg(unix)]
    pgid: Option<i32>,
    #[cfg(windows)]
    job: Option<crate::win_job::ProcessJob>,
}

impl Group {
    fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            let _ = job.terminate_all();
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

fn spawn_group(
    program: &Path,
    args: &[String],
    env: &[(String, String)],
    stdin: std::process::Stdio,
) -> Result<Group, ()> {
    use std::process::Stdio;
    use tokio::process::Command;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(crate::win_job::CREATE_SUSPENDED);
    }
    let child = cmd.spawn().map_err(|_| ())?;
    #[cfg(unix)]
    {
        let pgid = child.id().and_then(|id| i32::try_from(id).ok());
        Ok(Group { child, pgid })
    }
    #[cfg(windows)]
    {
        let Some(pid) = child.id() else {
            return Err(());
        };
        let job = match crate::win_job::ProcessJob::new() {
            Ok(job) => job,
            Err(_) => {
                let _ = crate::win_job::terminate_pid(pid);
                return Err(());
            }
        };
        if job
            .assign_process_id(pid)
            .and_then(|_| crate::win_job::resume_process_threads(pid))
            .is_err()
        {
            let _ = crate::win_job::terminate_pid(pid);
            let _ = job.terminate_all();
            return Err(());
        }
        Ok(Group {
            child,
            job: Some(job),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = child;
        Err(())
    }
}

async fn read_capped(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    text_limit: usize,
    image_limit: Option<usize>,
) -> (Vec<u8>, bool) {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut limit = text_limit;
    let mut decided = image_limit.is_none();
    loop {
        match reader.read(&mut tmp).await {
            Ok(0) | Err(_) => return (buf, false),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if !decided && buf.len() >= 8 {
                    if image_mime(&buf).is_some() {
                        if let Some(image_limit) = image_limit {
                            limit = image_limit;
                        }
                    } else if buf.starts_with(b"iVBORw0K") || buf.starts_with(b"/9j/") {
                        // Base64 PNG/JPEG does not carry the image magic until
                        // it is decoded, and it is larger than the text cap.
                        limit = base64_image_ceiling();
                    }
                    decided = true;
                }
                if buf.len() > limit {
                    buf.truncate(limit);
                    return (buf, true);
                }
            }
        }
    }
}

/// Wait until the child exits, the pipes hit a cap, the call is cancelled, or
/// the entry timeout. The process group is killed on every stop.
async fn wait_group(
    group: &mut Group,
    stdout: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    stderr: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    stdout_limit: usize,
    mut cancel: Option<tokio::sync::watch::Receiver<bool>>,
    timeout: Duration,
) -> Waited {
    let mut stdout_task = tokio::spawn(read_capped(stdout, MAX_OUTPUT, Some(stdout_limit)));
    let mut stderr_task = tokio::spawn(read_capped(stderr, MAX_OUTPUT, None));
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    let mut timed_out = false;
    let mut cancelled = false;
    let mut stdout_done: Option<(Vec<u8>, bool)> = None;
    let mut stderr_done: Option<(Vec<u8>, bool)> = None;
    let status = loop {
        tokio::select! {
            biased;
            joined = &mut stdout_task, if stdout_done.is_none() => {
                let value = joined.unwrap_or_else(|_| (Vec::new(), true));
                let over = value.1;
                stdout_done = Some(value);
                if over {
                    group.kill();
                    break group.child.wait().await.ok();
                }
            }
            joined = &mut stderr_task, if stderr_done.is_none() => {
                let value = joined.unwrap_or_else(|_| (Vec::new(), true));
                let over = value.1;
                stderr_done = Some(value);
                if over {
                    group.kill();
                    break group.child.wait().await.ok();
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
                    break group.child.wait().await.ok();
                }
            }
            _ = &mut deadline => {
                timed_out = true;
                group.kill();
                break group.child.wait().await.ok();
            }
            status = group.child.wait() => break status.ok(),
        }
    };
    group.kill();
    let stdout = match stdout_done {
        Some(value) => value,
        None => finish_read(stdout_task).await,
    };
    let stderr = match stderr_done {
        Some(value) => value,
        None => finish_read(stderr_task).await,
    };
    Waited {
        status,
        stdout,
        stderr,
        timed_out,
        cancelled,
    }
}

struct Waited {
    status: Option<std::process::ExitStatus>,
    stdout: (Vec<u8>, bool),
    stderr: (Vec<u8>, bool),
    timed_out: bool,
    cancelled: bool,
}

async fn finish_read(task: tokio::task::JoinHandle<(Vec<u8>, bool)>) -> (Vec<u8>, bool) {
    match tokio::time::timeout(Duration::from_secs(2), task).await {
        Ok(Ok(value)) => value,
        _ => (Vec::new(), true),
    }
}

async fn run_cli<F>(
    entry: &AllowEntry,
    spec: &ComputerSpec,
    action: &str,
    prepared: Prepared,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
    on_chunk: &mut F,
) -> super::RunOutput
where
    F: FnMut(Stream, &str) + Send,
{
    use std::process::Stdio;

    let temp = if prepared.output {
        match TempShot::create() {
            Some(temp) => Some(temp),
            None => return refused(entry, "unavailable", action),
        }
    } else {
        None
    };
    let mut values = prepared.values;
    if let Some(temp) = &temp {
        values.insert("output".into(), temp.file.display().to_string());
    }
    let template = spec.argv.get(action).cloned().unwrap_or_default();
    let Ok(argv) = fill(&template, &values) else {
        return refused(entry, "invalid_args", action);
    };
    let mut group = match spawn_group(
        &spec.program,
        &argv,
        &super::launch_env(entry),
        Stdio::null(),
    ) {
        Ok(group) => group,
        Err(()) => return refused(entry, "unavailable", action),
    };
    let stdout = group.child.stdout.take().unwrap();
    let stderr = group.child.stderr.take().unwrap();
    let waited = wait_group(
        &mut group,
        stdout,
        stderr,
        MAX_IMAGE_BYTES,
        cancel,
        entry.timeout,
    )
    .await;

    let (out_bytes, out_over) = waited.stdout;
    let (err_bytes, err_over) = waited.stderr;
    let mut err_text = String::from_utf8_lossy(&err_bytes).into_owned();
    if err_text.len() > MAX_OUTPUT {
        err_text = trim_text(&err_text, MAX_OUTPUT);
    }
    if !err_text.is_empty() {
        on_chunk(Stream::Stderr, &err_text);
    }

    let mut image_limit = out_over && image_mime(&out_bytes).is_some();
    let text_limit = err_over || (out_over && !image_limit && image_mime(&out_bytes).is_none());
    let (mut stdout_text, mut image) = classify_stdout(&out_bytes);
    // A base64 prefix is allowed to exceed the text cap so it can be decoded.
    // Anything that is not an image still stops at the text cap.
    let text_limit = text_limit || (image.is_none() && out_bytes.len() > MAX_OUTPUT);
    if let Some(temp) = &temp {
        match read_image_file(&temp.file) {
            Ok(Some(file_image)) => {
                // The file is the screenshot. Text on stdout stays text
                // unless that text was itself the image bytes.
                if image_mime(&out_bytes).is_some()
                    || image_from_base64_text(&stdout_text).is_some()
                {
                    stdout_text.clear();
                }
                image = Some(file_image);
            }
            Ok(None) => {}
            Err("image_limit") => {
                image_limit = true;
                image = None;
            }
            Err(_) => {}
        }
    }
    if image_limit {
        image = None;
        stdout_text.clear();
    }
    if !stdout_text.is_empty() && !text_limit && !image_limit {
        on_chunk(Stream::Stdout, &stdout_text);
    }
    let code = if image_limit {
        Some("image_limit")
    } else if text_limit {
        Some("output_limit")
    } else if waited.timed_out {
        Some("timed_out")
    } else if waited.cancelled {
        Some("cancelled")
    } else {
        None
    };
    let exit_code = if code.is_some() {
        None
    } else {
        waited.status.and_then(|s| s.code())
    };
    text_output(
        entry,
        action,
        exit_code,
        code,
        if text_limit {
            trim_text(&stdout_text, MAX_OUTPUT)
        } else {
            stdout_text
        },
        err_text,
        image,
        waited.timed_out,
    )
}

fn trim_text(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut cut = max;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text[..cut].to_string()
}

fn classify_stdout(bytes: &[u8]) -> (String, Option<ImageOutput>) {
    if let Some(mime) = image_mime(bytes) {
        if bytes.len() > MAX_IMAGE_BYTES {
            return (String::new(), None);
        }
        return (
            String::new(),
            Some(ImageOutput {
                mime: mime.to_string(),
                bytes: bytes.to_vec(),
            }),
        );
    }
    // Decode before trimming. A base64 screenshot is larger than the text cap,
    // and trimming it first would accept a short, broken image.
    let full = String::from_utf8_lossy(bytes);
    if let Some(image) = image_from_base64_text(&full) {
        return (String::new(), Some(image));
    }
    (trim_text(&full, MAX_OUTPUT), None)
}

async fn run_mcp<F>(
    entry: &AllowEntry,
    spec: &ComputerSpec,
    action: &str,
    prepared: Prepared,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
    on_chunk: &mut F,
) -> super::RunOutput
where
    F: FnMut(Stream, &str) + Send,
{
    use std::process::Stdio;
    use tokio::io::BufReader;

    let tool = spec
        .mcp_tool
        .get(action)
        .cloned()
        .unwrap_or_else(|| action.to_string());
    let arguments = mcp_arguments(action, &prepared.values);
    let mut group = match spawn_group(
        &spec.program,
        &spec.mcp_args,
        &super::launch_env(entry),
        Stdio::piped(),
    ) {
        Ok(group) => group,
        Err(()) => return refused(entry, "unavailable", action),
    };
    let mut stdin = group.child.stdin.take().unwrap();
    let stdout = group.child.stdout.take().unwrap();
    let stderr = group.child.stderr.take().unwrap();
    let stderr_task = tokio::spawn(read_capped(stderr, MAX_OUTPUT, None));
    let mut reader = BufReader::new(stdout);
    let mut cancel = cancel;
    let deadline = tokio::time::Instant::now() + entry.timeout;
    let line_limit = mcp_line_limit();

    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "fintetherd", "version": "0"}
        }
    });
    if write_message(&mut stdin, &init).await.is_err() {
        group.kill();
        return refused(entry, "unavailable", action);
    }
    let init_msg = match read_id(&mut reader, &mut cancel, deadline, 1, line_limit).await {
        ReadStop::Message(msg) => msg,
        ReadStop::Cancelled => {
            group.kill();
            return refused(entry, "cancelled", action);
        }
        ReadStop::TimedOut => {
            group.kill();
            return refused(entry, "timed_out", action);
        }
        ReadStop::Failed => {
            group.kill();
            return refused(entry, "unavailable", action);
        }
        ReadStop::TooLarge => {
            group.kill();
            return refused(entry, "image_limit", action);
        }
    };
    if init_msg.get("result").is_none() {
        group.kill();
        return refused(entry, "unavailable", action);
    }
    let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    });
    if write_message(&mut stdin, &note).await.is_err()
        || write_message(&mut stdin, &call).await.is_err()
    {
        group.kill();
        return refused(entry, "unavailable", action);
    }
    let result = match read_id(&mut reader, &mut cancel, deadline, 2, line_limit).await {
        ReadStop::Message(msg) => msg,
        ReadStop::Cancelled => {
            group.kill();
            return refused(entry, "cancelled", action);
        }
        ReadStop::TimedOut => {
            group.kill();
            return refused(entry, "timed_out", action);
        }
        ReadStop::Failed => {
            group.kill();
            return refused(entry, "unavailable", action);
        }
        ReadStop::TooLarge => {
            group.kill();
            return refused(entry, "image_limit", action);
        }
    };
    // The server was started for this one action. Stop it before returning.
    group.kill();
    let _ = tokio::time::timeout(Duration::from_secs(2), group.child.wait()).await;
    let (err_bytes, _) = finish_read(stderr_task).await;
    let err_text = trim_text(&String::from_utf8_lossy(&err_bytes), MAX_OUTPUT);
    if !err_text.is_empty() {
        on_chunk(Stream::Stderr, &err_text);
    }
    if result.get("error").is_some() || result.get("result").is_none() {
        return refused(entry, "unavailable", action);
    }
    let (stdout, image, is_error) = mcp_content(result.get("result").unwrap_or(&Value::Null));
    if !stdout.is_empty() {
        on_chunk(Stream::Stdout, &stdout);
    }
    text_output(
        entry,
        action,
        Some(if is_error { 1 } else { 0 }),
        None,
        stdout,
        err_text,
        image,
        false,
    )
}

#[derive(Debug)]
pub(crate) enum ReadStop {
    Message(Value),
    Cancelled,
    TimedOut,
    Failed,
    TooLarge,
}

/// One JSON-RPC line, including a base64 screenshot, plus a little slack.
/// Checked while the bytes are read, not after the whole line is buffered.
pub(crate) fn mcp_line_limit() -> usize {
    MAX_IMAGE_BYTES * 2 + 65_536
}

enum LineStop {
    TooLarge,
    Failed,
}

/// Read one line, stopping at `limit` bytes. A reply with no newline is
/// rejected once it would pass the cap; the rest is not copied into memory.
async fn read_bounded_line<R>(
    reader: &mut tokio::io::BufReader<R>,
    limit: usize,
) -> Result<Option<String>, LineStop>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncBufReadExt;
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|_| LineStop::Failed)?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| LineStop::Failed);
        }
        let take = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|pos| pos + 1)
            .unwrap_or(available.len());
        let room = limit.saturating_sub(buf.len());
        if take > room {
            return Err(LineStop::TooLarge);
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if buf.last() == Some(&b'\n') {
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| LineStop::Failed);
        }
    }
}

pub(crate) async fn read_id<R>(
    reader: &mut tokio::io::BufReader<R>,
    cancel: &mut Option<tokio::sync::watch::Receiver<bool>>,
    deadline: tokio::time::Instant,
    id: i64,
    limit: usize,
) -> ReadStop
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        tokio::select! {
            biased;
            read = read_bounded_line(reader, limit) => {
                match read {
                    Ok(None) | Err(LineStop::Failed) => return ReadStop::Failed,
                    Err(LineStop::TooLarge) => return ReadStop::TooLarge,
                    Ok(Some(line)) => {
                        if let Some(msg) = message_with_id(&line, id) {
                            return ReadStop::Message(msg);
                        }
                    }
                }
            }
            changed = async {
                match cancel.as_mut() {
                    Some(cancel) => cancel.changed().await.is_ok(),
                    None => std::future::pending().await,
                }
            } => {
                if !changed {
                    *cancel = None;
                } else if cancel.as_ref().is_some_and(|c| *c.borrow()) {
                    return ReadStop::Cancelled;
                }
            }
            _ = tokio::time::sleep_until(deadline) => return ReadStop::TimedOut,
        }
    }
}

async fn write_message(stdin: &mut tokio::process::ChildStdin, value: &Value) -> Result<(), ()> {
    use tokio::io::AsyncWriteExt;
    let mut line = value.to_string();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await.map_err(|_| ())?;
    stdin.flush().await.map_err(|_| ())
}
fn message_with_id(line: &str, id: i64) -> Option<Value> {
    let value: Value = serde_json::from_str(line.trim()).ok()?;
    let found = value.get("id").and_then(|v| v.as_i64());
    (found == Some(id)).then_some(value)
}

fn mcp_arguments(action: &str, values: &BTreeMap<String, String>) -> Value {
    match action {
        "click" => {
            let x: i64 = values.get("x").and_then(|s| s.parse().ok()).unwrap_or(0);
            let y: i64 = values.get("y").and_then(|s| s.parse().ok()).unwrap_or(0);
            let mut args = json!({"x": x, "y": y});
            if let Some(button) = values.get("button") {
                args["button"] = json!(button);
            }
            args
        }
        "type" => json!({"text": values.get("text").cloned().unwrap_or_default()}),
        "key" => json!({"key": values.get("key").cloned().unwrap_or_default()}),
        _ => json!({}),
    }
}

fn mcp_content(result: &Value) -> (String, Option<ImageOutput>, bool) {
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut text = String::new();
    let mut image = None;
    let content = result.get("content").and_then(|v| v.as_array());
    let Some(content) = content else {
        return (text, image, is_error);
    };
    for block in content {
        let kind = block.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if kind == "text" {
            if let Some(piece) = block.get("text").and_then(|v| v.as_str()) {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(piece);
            }
        } else if kind == "image" && image.is_none() {
            let mime = block
                .get("mimeType")
                .and_then(|v| v.as_str())
                .unwrap_or("image/png");
            let data = block.get("data").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(parsed) = decode_image(mime, data) {
                image = Some(parsed);
            }
        }
    }
    if text.len() > MAX_OUTPUT {
        text = trim_text(&text, MAX_OUTPUT);
    }
    (text, image, is_error)
}

fn decode_image(mime: &str, data: &str) -> Option<ImageOutput> {
    if mime != "image/png" && mime != "image/jpeg" {
        return None;
    }
    let bytes =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data.as_bytes()).ok()?;
    if bytes.len() > MAX_IMAGE_BYTES || image_mime(&bytes).is_none() {
        return None;
    }
    Some(ImageOutput {
        mime: mime.to_string(),
        bytes,
    })
}
