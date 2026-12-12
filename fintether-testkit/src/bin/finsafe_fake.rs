//! Test double for the external `finsafe` CLI (`--json --policy <yaml> run <prog> [args]`).
//! Not a security boundary — enforces deny_globs from wrapper policy for integration tests.

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
struct WrapperPolicyFile {
    #[serde(default)]
    filesystem: FilesystemPolicy,
}

#[derive(Debug, Deserialize, Default)]
struct FilesystemPolicy {
    #[serde(default)]
    read_only_paths: Vec<String>,
    #[serde(default)]
    read_write_paths: Vec<String>,
    #[serde(default)]
    deny_globs: Vec<String>,
    #[serde(default)]
    deny_read_paths: Vec<String>,
    #[serde(default, rename = "deny_write_globs")]
    deny_write_globs: Vec<String>,
}

#[derive(Serialize)]
struct FinSafeInnerLine {
    exit_code: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    stdout: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    stderr: String,
    timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    termination_reason: Option<String>,
}

#[derive(Serialize)]
struct FinSafeEnvelopeLine {
    inner: FinSafeInnerLine,
}

#[derive(Serialize)]
struct FinSafeJsonLine {
    envelope: FinSafeEnvelopeLine,
    mode: String,
    wrapper_policy_digest: String,
    attestation: serde_json::Value,
}

fn main() -> anyhow::Result<()> {
    let mut args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: finsafe_fake [--json] --policy <file> (run|self-confine) [--stdio MODE] <program> [args...]"
        );
        std::process::exit(2);
    }
    args.remove(0);
    if args.first().map(String::as_str) == Some("--version") {
        println!("finsafe 0.11.19");
        return Ok(());
    }
    let json_mode = match args.first().map(String::as_str) {
        Some("--json") => {
            args.remove(0);
            true
        }
        _ => false,
    };
    let policy = parse_flag(&mut args, "--policy")?;
    let policy_path = PathBuf::from(policy);
    let policy_yaml = std::fs::read_to_string(&policy_path)?;
    let digest = policy_digest(&policy_yaml);
    let policy: WrapperPolicyFile = serde_yaml::from_str(&policy_yaml)?;
    let subcmd = args
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing run|self-confine"))?
        .clone();
    if subcmd != "run" && subcmd != "self-confine" {
        anyhow::bail!("expected run or self-confine, got {subcmd}");
    }
    args.remove(0);
    let stdio_mode = take_stdio_flag(&mut args);
    let program = args
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing program"))?
        .clone();
    args.remove(0);
    let finsafe_mode = if subcmd == "self-confine" {
        "self-confine"
    } else {
        "run"
    };
    if let Err(msg) = reject_finsafe_flags_after_program(&args) {
        if json_mode {
            emit_json(
                finsafe_mode,
                FinSafeInnerLine {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: msg,
                    timed_out: false,
                    termination_reason: Some("invalid_invocation".into()),
                },
                digest,
                serde_json::json!({"fake": true}),
            );
            return Ok(());
        }
        anyhow::bail!("{msg}");
    }
    if path_denied_by_policy(&policy.filesystem, &program, &args) {
        if json_mode {
            emit_json(
                finsafe_mode,
                FinSafeInnerLine {
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: "finsafe_fake: path denied by policy".into(),
                    timed_out: false,
                    termination_reason: Some("policy_denied".into()),
                },
                digest,
                serde_json::json!({"fake": true}),
            );
        } else {
            eprintln!("finsafe_fake: policy denied");
            std::process::exit(126);
        }
        return Ok(());
    }
    if matches!(
        stdio_mode.as_deref(),
        Some("pipe-inherit") | Some("inherit")
    ) {
        let mut child = Command::new(&program);
        child
            .args(&args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let mut child = child.spawn()?;
        let status = child.wait()?;
        std::process::exit(status.code().unwrap_or(1));
    }
    let started = Instant::now();
    let timeout = Duration::from_secs(120);
    let mut child = Command::new(&program);
    child
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = child.spawn()?;
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let status = child
        .wait_timeout(timeout)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let timed_out = status.is_none();
    if timed_out {
        let _ = child.kill();
        let _ = child.wait();
    }
    let stdout = read_cap(out, 4 * 1024 * 1024)?;
    let stderr = read_cap(err, 1024 * 1024)?;
    let exit_code = if timed_out {
        -1
    } else {
        status.unwrap().code().unwrap_or(-1)
    };
    let inner = FinSafeInnerLine {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        timed_out,
        termination_reason: if timed_out {
            Some("timeout".into())
        } else {
            None
        },
    };
    // Test switch: print the child streams and skip the RunOutputV1 envelope.
    if std::env::var_os("FINSAFE_FAKE_OMIT_ENVELOPE").is_some() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(&stdout);
        let mut err = io::stderr().lock();
        let _ = err.write_all(&stderr);
        return Ok(());
    }
    if json_mode {
        emit_json(
            finsafe_mode,
            inner,
            digest,
            serde_json::json!({
                "fake": true,
                "duration_ms": started.elapsed().as_millis(),
            }),
        );
    } else if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

fn reject_finsafe_flags_after_program(argv: &[String]) -> Result<(), String> {
    for a in argv {
        if a == "--stdio" || a.starts_with("--stdio=") || a == "--json" || a == "--policy" {
            return Err(format!(
                "finsafe_fake: FinSafe flags must appear before program (found {a} in child argv)"
            ));
        }
    }
    Ok(())
}

fn take_stdio_flag(args: &mut Vec<String>) -> Option<String> {
    if let Some(idx) = args.iter().position(|a| a == "--stdio") {
        args.remove(idx);
        if idx < args.len() {
            return Some(args.remove(idx));
        }
    }
    None
}

fn emit_json(mode: &str, inner: FinSafeInnerLine, digest: String, attestation: serde_json::Value) {
    let line = FinSafeJsonLine {
        envelope: FinSafeEnvelopeLine { inner },
        mode: mode.into(),
        wrapper_policy_digest: digest,
        attestation,
    };
    let line = serde_json::to_string(&line).expect("json");
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{line}");
}

fn policy_digest(yaml: &str) -> String {
    let mut h = Sha256::new();
    h.update(yaml.as_bytes());
    format!("sha256:{}", hex::encode(h.finalize()))
}

fn parse_flag(args: &mut Vec<String>, flag: &str) -> anyhow::Result<String> {
    let idx = args
        .iter()
        .position(|a| a == flag)
        .ok_or_else(|| anyhow::anyhow!("missing {flag}"))?;
    args.remove(idx);
    if idx >= args.len() {
        anyhow::bail!("{flag} requires value");
    }
    Ok(args.remove(idx))
}

/// Rough FinSafe posture check: read denials apply to all path tokens; write denials do not
/// block paths that remain inside declared `read_write_paths` (so staged `cp` argv works).
fn path_denied_by_policy(fs: &FilesystemPolicy, program: &str, argv: &[String]) -> bool {
    let mut write_denies = fs.deny_globs.clone();
    write_denies.extend(fs.deny_write_globs.clone());
    let candidates = path_candidates(program, argv);
    for c in candidates {
        if glob_matches_any(&fs.deny_read_paths, &c) {
            return true;
        }
        // A literal read denial covers the whole folder it names.
        let literal: Vec<String> = fs
            .deny_read_paths
            .iter()
            .filter(|p| !p.contains('*'))
            .cloned()
            .collect();
        if path_under_read_write_roots(&literal, &c) {
            return true;
        }
        if glob_matches_any(&write_denies, &c)
            && !path_under_read_write_roots(&fs.read_write_paths, &c)
            && !path_under_read_write_roots(&fs.read_only_paths, &c)
        {
            return true;
        }
    }
    false
}

fn path_candidates(program: &str, argv: &[String]) -> HashSet<String> {
    let mut candidates: HashSet<String> = HashSet::new();
    candidates.insert(program.to_string());
    for a in argv {
        candidates.insert(a.clone());
        if let Ok(c) = std::fs::canonicalize(a) {
            candidates.insert(c.display().to_string());
        }
    }
    candidates
}

fn glob_matches_any(globs: &[String], path: &str) -> bool {
    globs.iter().any(|g| glob_match(g, path))
}

fn path_under_read_write_roots(roots: &[String], path: &str) -> bool {
    let norm = path.replace('\\', "/");
    roots.iter().any(|base| {
        let b = base.replace('\\', "/").trim_end_matches('/').to_string();
        norm == b || norm.starts_with(&(b.clone() + "/"))
    })
}

fn glob_match(glob: &str, path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let glob = glob.replace('\\', "/");
    if !glob.contains("**") {
        return norm == glob.trim_end_matches('*') || norm.ends_with(glob.trim_start_matches('*'));
    }
    let parts: Vec<&str> = glob.split("**").collect();
    let mut rest = norm.as_str();
    for (i, part) in parts.iter().enumerate() {
        let part = if i == 0 {
            part.trim_end_matches('/')
        } else {
            part.trim_matches('/')
        };
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            if !rest.starts_with(part) {
                return false;
            }
            rest = &rest[part.len()..];
            continue;
        }
        match rest.find(part) {
            Some(idx) => rest = &rest[idx + part.len()..],
            None => return false,
        }
    }
    true
}

fn read_cap(mut r: impl io::Read, cap: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = r.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        let room = cap.saturating_sub(buf.len());
        if room == 0 {
            continue;
        }
        buf.extend_from_slice(&tmp[..n.min(room)]);
    }
    Ok(buf)
}

trait WaitTimeout {
    fn wait_timeout(&mut self, d: Duration) -> io::Result<Option<std::process::ExitStatus>>;
}

impl WaitTimeout for std::process::Child {
    fn wait_timeout(&mut self, d: Duration) -> io::Result<Option<std::process::ExitStatus>> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(Some(status));
            }
            if start.elapsed() >= d {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
