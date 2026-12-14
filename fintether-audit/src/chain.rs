use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::redact::{hash_json, redact_value};

const GENESIS: &str = "genesis";

#[derive(Debug, Clone)]
pub struct JsonlOptions {
    pub fsync_each: bool,
    pub max_bytes: u64,
}

impl Default for JsonlOptions {
    fn default() -> Self {
        Self {
            fsync_each: true,
            max_bytes: 10 * 1024 * 1024,
        }
    }
}

fn audit_io_lock() -> parking_lot::MutexGuard<'static, ()> {
    static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    LOCK.lock()
}

/// Append a complete JSON object as one JSONL line, serialized with chained-log I/O.
/// Used by sidecar writers (e.g. MCP stdio diagnostics) so they cannot race ChainedJsonl::open.
pub fn append_sidecar_jsonl(path: &Path, value: &Value) -> anyhow::Result<()> {
    let _io = audit_io_lock();
    #[cfg(windows)]
    {
        if let Some(parent) = path.parent() {
            fintether_runtime::private_fs::ensure_dir(parent).map_err(|err| {
                anyhow::anyhow!(match err {
                    fintether_runtime::private_fs::PrivateError::Insecure => {
                        "audit directory is not private"
                    }
                    _ => "audit directory unavailable",
                })
            })?;
        }
        let mut file = open_append(path)?;
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        let _ = file.sync_data();
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        let _ = file.sync_data();
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainRecord {
    pub ts_unix_ms: i64,
    pub kind: String,
    pub prev_hash: String,
    pub record_hash: String,
    pub payload: Value,
}

#[derive(Debug)]
struct WriterState {
    path: PathBuf,
    base_stem: String,
    segment: u64,
    bytes_written: u64,
    prev_hash: String,
    writer: BufWriter<File>,
    opts: JsonlOptions,
}

pub struct RotationState {
    pub segment: u64,
    pub prev_hash: String,
}

pub struct ChainedJsonl {
    inner: Mutex<WriterState>,
}

impl ChainedJsonl {
    pub fn open(path: PathBuf, opts: JsonlOptions) -> anyhow::Result<Self> {
        let _io = audit_io_lock();
        if let Some(parent) = path.parent() {
            #[cfg(windows)]
            {
                fintether_runtime::private_fs::ensure_dir(parent).map_err(|err| {
                    anyhow::anyhow!(match err {
                        fintether_runtime::private_fs::PrivateError::Insecure => {
                            "audit directory is not private"
                        }
                        _ => "audit directory unavailable",
                    })
                })?;
            }
            #[cfg(not(windows))]
            {
                fs::create_dir_all(parent)?;
            }
        }
        let base_stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("audit")
            .to_string();
        let (prev_hash, segment, continue_path) = recover_chain(&path)?;
        let file = open_append(&continue_path)?;
        let bytes_written = fs::metadata(&continue_path)?.len();
        Ok(Self {
            inner: Mutex::new(WriterState {
                path,
                base_stem,
                segment,
                bytes_written,
                prev_hash,
                writer: BufWriter::new(file),
                opts,
            }),
        })
    }

    /// Current chain tip (for tests).
    pub fn tip_hash(&self) -> String {
        self.inner.lock().prev_hash.clone()
    }

    pub fn rotation_state(&self) -> RotationState {
        let g = self.inner.lock();
        RotationState {
            segment: g.segment,
            prev_hash: g.prev_hash.clone(),
        }
    }

    pub fn append(&self, kind: &str, mut fields: Value) -> anyhow::Result<ChainRecord> {
        let _io = audit_io_lock();
        fields = redact_value(fields);
        let ts = fintether_protocol::envelope::now_ms();
        let mut g = self.inner.lock();
        if g.bytes_written >= g.opts.max_bytes && g.bytes_written > 0 {
            rotate_segment(&mut g)?;
        }
        let body = json!({
            "ts_unix_ms": ts,
            "kind": kind,
            "prev_hash": g.prev_hash,
            "payload": fields,
        });
        let record_hash = hash_json(&body);
        let line = json!({
            "ts_unix_ms": ts,
            "kind": kind,
            "prev_hash": g.prev_hash,
            "record_hash": record_hash,
            "payload": fields,
        });
        let bytes = serde_json::to_vec(&line)?;
        g.writer.write_all(&bytes)?;
        g.writer.write_all(b"\n")?;
        if g.opts.fsync_each {
            g.writer.flush()?;
            g.writer.get_ref().sync_data()?;
        }
        g.bytes_written += bytes.len() as u64 + 1;
        let prev_out = g.prev_hash.clone();
        g.prev_hash = record_hash.clone();
        Ok(ChainRecord {
            ts_unix_ms: ts,
            kind: kind.to_string(),
            prev_hash: prev_out,
            record_hash,
            payload: fields,
        })
    }
}

fn open_append(path: &Path) -> anyhow::Result<File> {
    #[cfg(windows)]
    {
        use fintether_runtime::private_fs::{self, PrivateError};
        let refused = |err: PrivateError| {
            anyhow::anyhow!(match err {
                PrivateError::Insecure => "audit file is not private",
                _ => "audit file unavailable",
            })
        };
        match std::fs::symlink_metadata(path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                private_fs::write_file(path, b"").map_err(refused)?;
            }
            Ok(_) => private_fs::check_file(path).map_err(refused)?,
            Err(_) => anyhow::bail!("audit file unavailable"),
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .open(path)?;
    restrict(path)?;
    Ok(file)
}

/// Unix files are mode 0600. Windows files get a protected owner-and-SYSTEM
/// DACL, and a file that still grants anyone else is not opened.
fn restrict(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        fintether_runtime::apply_private_dacl(path)?;
        fintether_runtime::ensure_private_file(path)?;
    }
    Ok(())
}

/// Windows-safe rotation: flush/close active file, append to a new segment path (no rename of open file).
fn rotate_segment(g: &mut WriterState) -> anyhow::Result<()> {
    g.writer.flush()?;
    g.writer.get_ref().sync_data()?;
    g.segment += 1;
    let new_path = segment_path(&g.path, &g.base_stem, g.segment);
    let file = open_append(&new_path)?;
    g.writer = BufWriter::new(file);
    g.bytes_written = fs::metadata(&new_path)?.len();
    Ok(())
}

fn segment_path(main: &Path, stem: &str, segment: u64) -> PathBuf {
    if segment == 0 {
        return main.to_path_buf();
    }
    let parent = main.parent().unwrap_or(Path::new("."));
    parent.join(format!("{stem}.{segment:04}.jsonl"))
}

fn recover_chain(main: &Path) -> anyhow::Result<(String, u64, PathBuf)> {
    if !main.exists() {
        return Ok((GENESIS.into(), 0, main.to_path_buf()));
    }
    let parent = main.parent().unwrap_or(Path::new("."));
    let stem = main.file_stem().and_then(|s| s.to_str()).unwrap_or("audit");
    let mut segments: Vec<(u64, PathBuf)> = vec![(0, main.to_path_buf())];
    if parent.is_dir() {
        for ent in fs::read_dir(parent)? {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            let prefix = format!("{stem}.");
            if name.starts_with(&prefix)
                && name.ends_with(".jsonl")
                && name != format!("{stem}.jsonl")
            {
                if let Ok(seg) = name
                    .trim_start_matches(&prefix)
                    .trim_end_matches(".jsonl")
                    .parse::<u64>()
                {
                    segments.push((seg, ent.path()));
                }
            }
        }
    }
    segments.sort_by_key(|(s, _)| *s);
    // A crash/SIGKILL during fsync_each can leave a torn last line on the active
    // segment. Trim only that trailing line; earlier corrupt lines still fail open.
    if let Some((_, last_path)) = segments.last() {
        trim_torn_trailing_jsonl(last_path)?;
    }
    let mut prev = GENESIS.to_string();
    let mut last_seg = 0u64;
    let mut last_path = main.to_path_buf();
    for (seg, path) in segments {
        if let Some((h, _)) = last_record_in_file(&path)? {
            prev = h;
            last_seg = seg;
            last_path = path;
        }
    }
    Ok((prev, last_seg, last_path))
}

fn trim_torn_trailing_jsonl(path: &Path) -> anyhow::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let data = fs::read(path)?;
    if data.is_empty() {
        return Ok(());
    }
    let mut last_nonempty: Option<(usize, usize)> = None;
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            if !is_blank_jsonl_line(&data[start..i]) {
                last_nonempty = Some((start, i));
            }
            start = i + 1;
        }
    }
    if start < data.len() && !is_blank_jsonl_line(&data[start..]) {
        last_nonempty = Some((start, data.len()));
    }
    let Some((line_start, line_end)) = last_nonempty else {
        return Ok(());
    };
    let mut line = &data[line_start..line_end];
    if let Some(stripped) = line.strip_suffix(b"\r") {
        line = stripped;
    }
    let intact = std::str::from_utf8(line)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .is_some();
    if intact {
        return Ok(());
    }
    let dropped_bytes = data.len() - line_start;
    fs::write(path, &data[..line_start])?;
    tracing::warn!(
        path = %path.display(),
        dropped_bytes,
        torn_line_start = line_start,
        "trimmed a torn trailing JSONL line from the audit log; earlier records are unchanged"
    );
    Ok(())
}

fn is_blank_jsonl_line(content: &[u8]) -> bool {
    content
        .iter()
        .all(|&b| b == b' ' || b == b'\t' || b == b'\r')
}

fn last_record_in_file(path: &Path) -> anyhow::Result<Option<(String, Value)>> {
    let text = fs::read_to_string(path)?;
    let mut last: Option<Value> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        last = Some(serde_json::from_str(line)?);
    }
    if let Some(v) = last {
        let rh = v
            .get("record_hash")
            .and_then(|x| x.as_str())
            .unwrap_or(GENESIS)
            .to_string();
        return Ok(Some((rh, v)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    std::thread_local! {
        static CAPTURED_WARNINGS: std::cell::RefCell<Vec<u8>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Writes formatted tracing output into a buffer owned by the emitting thread,
    /// so each test only sees the warnings its own code logged.
    struct ThreadLocalWarnWriter;

    impl std::io::Write for ThreadLocalWarnWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            CAPTURED_WARNINGS.with(|b| b.borrow_mut().extend_from_slice(buf));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Installs one process-wide WARN subscriber for this test binary.
    ///
    /// tracing caches each callsite's `Interest` globally. With a thread-scoped
    /// `with_default` subscriber, a parallel test that reaches the same `warn!`
    /// callsite with no subscriber can cache `Interest::never`, silently dropping
    /// the warning for every thread. A single global dispatcher makes the cached
    /// interest identical on every thread; per-thread buffers keep captures isolated.
    /// Every test that can reach the trim warning must call this before opening a log.
    fn install_warning_capture() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(|| ThreadLocalWarnWriter)
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .finish();
            tracing::subscriber::set_global_default(subscriber)
                .expect("no other global tracing subscriber in fintether-audit tests");
        });
    }

    fn take_captured_warnings() -> String {
        let bytes = CAPTURED_WARNINGS.with(|b| std::mem::take(&mut *b.borrow_mut()));
        String::from_utf8(bytes).unwrap()
    }

    /// The log lives under a directory `open` creates. On Windows that directory
    /// has to be born private; a pre-existing temp directory is refused.
    fn log_path(dir: &TempDir) -> PathBuf {
        dir.path().join("audit").join("events.jsonl")
    }

    #[test]
    fn chain_and_tamper_detected_on_verify() {
        let dir = TempDir::new().unwrap();
        let path = log_path(&dir);
        let log = ChainedJsonl::open(path.clone(), JsonlOptions::default()).unwrap();
        log.append("connect", json!({"device_id": "d1"})).unwrap();
        log.append("tool_call", json!({"call_id": "c1", "args_hash": "abc"}))
            .unwrap();
        let report = crate::verify::verify_chain(&path).unwrap();
        assert!(report.ok, "{:?}", report);
        let mut lines = std::fs::read_to_string(&path).unwrap();
        lines.push_str("{\"ts_unix_ms\":1,\"kind\":\"fake\",\"prev_hash\":\"x\",\"record_hash\":\"y\",\"payload\":{}}\n");
        std::fs::write(&path, lines).unwrap();
        let bad = crate::verify::verify_chain(&path).unwrap();
        assert!(!bad.ok);
    }

    #[test]
    fn rotation_keeps_chain() {
        let dir = TempDir::new().unwrap();
        let path = log_path(&dir);
        let log = ChainedJsonl::open(
            path.clone(),
            JsonlOptions {
                fsync_each: false,
                max_bytes: 200,
            },
        )
        .unwrap();
        for i in 0..8 {
            log.append("event", json!({"n": i})).unwrap();
        }
        assert!(log.rotation_state().segment >= 1);
        let report = crate::verify::verify_chain(&path).unwrap();
        assert!(report.ok, "{:?}", report);
        assert!(report.records >= 6, "records {}", report.records);
    }

    #[test]
    fn open_tolerates_truncated_last_line() {
        let dir = TempDir::new().unwrap();
        let path = log_path(&dir);
        let log = ChainedJsonl::open(path.clone(), JsonlOptions::default()).unwrap();
        log.append("connect", json!({"device_id": "d1"})).unwrap();
        log.append("tool_call", json!({"call_id": "c1", "args_hash": "abc"}))
            .unwrap();
        drop(log);
        let tip_before = {
            let text = std::fs::read_to_string(&path).unwrap();
            let last = text.lines().rfind(|l| !l.trim().is_empty()).unwrap();
            serde_json::from_str::<Value>(last).unwrap()["record_hash"]
                .as_str()
                .unwrap()
                .to_string()
        };
        // Simulate SIGKILL mid-fsync_each of the next record: torn last line.
        let mut text = std::fs::read_to_string(&path).unwrap();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        let torn = r#"{"ts_unix_ms":1,"kind":"tool_call","prev_hash":"abc"#;
        let expected_start = text.len();
        text.push_str(torn);
        std::fs::write(&path, &text).unwrap();
        install_warning_capture();
        let _ = take_captured_warnings();
        let reopened = ChainedJsonl::open(path.clone(), JsonlOptions::default())
            .expect("reopen must tolerate a torn trailing jsonl line");
        let logged = take_captured_warnings();
        assert!(
            logged.contains("trimmed a torn trailing JSONL line"),
            "expected a visible trim warning, got: {logged}"
        );
        assert!(
            logged.contains(&format!("dropped_bytes={}", torn.len())),
            "warning must include dropped byte count, got: {logged}"
        );
        assert!(
            logged.contains(&format!("torn_line_start={expected_start}")),
            "warning must include torn line offset, got: {logged}"
        );
        assert_eq!(reopened.tip_hash(), tip_before);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        // Compare exactly: a substring check on `"prev_hash":"abc` also matches an
        // intact record whose random prev_hash happens to start with "abc".
        assert_eq!(
            on_disk,
            text[..expected_start],
            "torn tail must be trimmed before append, leaving earlier records unchanged"
        );
        reopened
            .append("tool_call", json!({"call_id": "c2", "args_hash": "def"}))
            .unwrap();
        let report = crate::verify::verify_chain(&path).unwrap();
        assert!(report.ok, "{:?}", report);
    }

    #[test]
    fn open_still_rejects_corrupt_middle_line() {
        let dir = TempDir::new().unwrap();
        let path = log_path(&dir);
        let log = ChainedJsonl::open(path.clone(), JsonlOptions::default()).unwrap();
        log.append("connect", json!({"device_id": "d1"})).unwrap();
        log.append("tool_call", json!({"call_id": "c1", "args_hash": "abc"}))
            .unwrap();
        drop(log);
        let mut lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|l| l.to_string())
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert!(lines.len() >= 2);
        let last = lines.pop().unwrap();
        lines.push("{\"ts_unix_ms\":1,\"kind\":\"not-json".to_string());
        lines.push(last);
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let err = match ChainedJsonl::open(path, JsonlOptions::default()) {
            Ok(_) => panic!("corrupt middle line must still fail open"),
            Err(err) => err,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("expected")
                || msg.contains("parse")
                || msg.contains("EOF")
                || msg.contains("json"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn open_tolerates_torn_sidecar_last_line() {
        install_warning_capture();
        let dir = TempDir::new().unwrap();
        let path = log_path(&dir);
        let log = ChainedJsonl::open(path.clone(), JsonlOptions::default()).unwrap();
        log.append("connect", json!({"device_id": "d1"})).unwrap();
        drop(log);
        let mut text = std::fs::read_to_string(&path).unwrap();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        // Observed in practice: a mid-object sidecar write starting at a JSON string.
        text.push_str(
            "\"rebuild_ok\",\"detail\":\"flat_tools=\",\"kind\":\"mcp_stdio_finsafe\",\"server\":\"_initial\"}\n",
        );
        std::fs::write(&path, &text).unwrap();
        ChainedJsonl::open(path.clone(), JsonlOptions::default())
            .expect("reopen must tolerate a torn sidecar last line");
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(
            !on_disk.contains("rebuild_ok"),
            "torn sidecar tail must be trimmed: {on_disk}"
        );
    }

    #[test]
    fn redacts_secrets() {
        let dir = TempDir::new().unwrap();
        let path = log_path(&dir);
        let log = ChainedJsonl::open(path.clone(), JsonlOptions::default()).unwrap();
        log.append(
            "enroll",
            json!({
                "device_token": "super-secret-token-value-here",
                "user_id": "u1",
            }),
        )
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("super-secret-token"));
        assert!(text.contains("u1"));
    }
}
