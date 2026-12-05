//! Per-subprocess execution metadata for guarded workspace preparation and runs.

use super::*;
use crate::declared_tools::process::ExecResult;
use std::sync::{Arc, Mutex};

pub(super) type SharedSubprocessTrace = Arc<Mutex<SubprocessTrace>>;

pub(super) fn shared_subprocess_trace() -> SharedSubprocessTrace {
    Arc::new(Mutex::new(SubprocessTrace::default()))
}

pub(super) fn record_shared_command(
    trace: &SharedSubprocessTrace,
    service: &Service,
    phase: &str,
    result: &ExecResult,
) {
    if let Ok(mut guard) = trace.lock() {
        guard.record_command(service, phase, result);
    }
}

pub(super) fn finalize_verification(trace: &SharedSubprocessTrace, verification: Value) -> Value {
    match trace.lock() {
        Ok(guard) => guard.attach(verification),
        Err(_) => verification,
    }
}

#[derive(Default)]
pub(super) struct SubprocessTrace {
    entries: Vec<Value>,
}

impl SubprocessTrace {
    pub fn record_command(&mut self, service: &Service, phase: &str, result: &ExecResult) {
        self.entries
            .push(subprocess_record(service, phase, result, true));
    }

    pub fn record_daemon_phase(&mut self, service: &Service, phase: &str, detail: &str) {
        if !service.guarded_workspace_runs() {
            return;
        }
        self.entries.push(json!({
            "phase": phase,
            "execution_backend": "daemon",
            "protection": service.protection_label(),
            "isolation_mode": service.protection_label(),
            "finsafe_wrapped": false,
            "detail": detail,
        }));
    }

    pub fn attach(&self, mut verification: Value) -> Value {
        if self.entries.is_empty() {
            return verification;
        }
        // The signed environment reply is capped at 10_000 bytes. Keep a short
        // prefix of the trace and say when the rest was omitted.
        const MAX_PUBLIC_ENTRIES: usize = 12;
        let truncated = self.entries.len() > MAX_PUBLIC_ENTRIES;
        let shown: Vec<Value> = self
            .entries
            .iter()
            .take(MAX_PUBLIC_ENTRIES)
            .cloned()
            .collect();
        if let Some(obj) = verification.as_object_mut() {
            obj.insert("subprocess_execution".into(), Value::Array(shown));
            if truncated {
                obj.insert(
                    "subprocess_execution_omitted".into(),
                    json!(self.entries.len() - MAX_PUBLIC_ENTRIES),
                );
            }
        }
        verification
    }
}

pub(super) fn workspace_step_record(
    service: &Service,
    index: usize,
    result: &ExecResult,
    cancelled: bool,
) -> Value {
    let mut step = json!({
        "index": index,
        "exit_code": result.exit_code,
        "duration_ms": result.duration_ms,
        "timed_out": result.timed_out,
        "cancelled": cancelled,
    });
    if let Some(obj) = step.as_object_mut() {
        obj.extend(
            subprocess_record(service, "workspace_task_step", result, false)
                .as_object()
                .cloned()
                .unwrap_or_default(),
        );
    }
    step
}

fn subprocess_record(
    service: &Service,
    phase: &str,
    result: &ExecResult,
    include_phase_only: bool,
) -> Value {
    let exec = result
        .value
        .get("__fintether_exec")
        .cloned()
        .unwrap_or_else(|| {
            json!({
                "execution_backend": "builtin",
                "selected_backend": service.workspace_task_execution_backend(),
                "duration_ms": result.duration_ms,
            })
        });
    let wrapped = exec.get("execution_backend").and_then(|v| v.as_str()) == Some("finsafe");
    let mut record = json!({
        "phase": phase,
        "protection": service.protection_label(),
        "finsafe_wrapped": wrapped,
        "execution": {
            "execution_backend": exec.get("execution_backend").cloned().unwrap_or(json!("builtin")),
            "exit_code": exec.get("exit_code").cloned().unwrap_or(json!(result.exit_code)),
            "duration_ms": exec.get("duration_ms").cloned().unwrap_or(json!(result.duration_ms)),
            "program": program_basename(&result.program),
            "arg_count": result.arg_count,
        },
    });
    if let Some(digest) = exec.get("policy_digest").and_then(|v| v.as_str()) {
        if let Some(obj) = record.get_mut("execution").and_then(|v| v.as_object_mut()) {
            obj.insert(
                "policy_digest".into(),
                digest.chars().take(80).collect::<String>().into(),
            );
        }
    }
    if exec.get("finsafe_wrapper_exit_code").is_some()
        && exec.get("exit_code").is_some()
        && exec.get("finsafe_wrapper_exit_code") != exec.get("exit_code")
    {
        if let Some(obj) = record.as_object_mut() {
            obj.insert("wrap_mismatch".into(), true.into());
        }
    }
    if !include_phase_only {
        record.as_object_mut().map(|o| o.remove("phase"));
    }
    record
}

fn program_basename(program: &str) -> String {
    std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or(program)
        .to_string()
}

pub(super) fn preparation_error_code(err: &anyhow::Error) -> &'static str {
    let message = format!("{err:#}");
    if message.contains("guarded_platform_unsupported") {
        "guarded_platform_unsupported"
    } else if message.contains("finsafe_wrap_mismatch") {
        "finsafe_wrap_mismatch"
    } else if message.contains("finsafe_invoke_failed") {
        "finsafe_invoke_failed"
    } else if message.contains("finsafe") && message.contains("policy") {
        "finsafe_policy_failed"
    } else if message.contains("preparation_timed_out") {
        "preparation_timed_out"
    } else if message.contains("cancelled") {
        "cancelled_or_authorization_ended"
    } else {
        "preparation_failed"
    }
}
