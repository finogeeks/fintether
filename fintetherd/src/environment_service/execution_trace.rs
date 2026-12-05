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
        if let Some(obj) = verification.as_object_mut() {
            obj.insert(
                "subprocess_execution".into(),
                Value::Array(self.entries.clone()),
            );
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
                "resolved_command": result.resolved_command,
                "duration_ms": result.duration_ms,
            })
        });
    let wrapped = exec.get("execution_backend").and_then(|v| v.as_str()) == Some("finsafe");
    let mut record = json!({
        "phase": phase,
        "protection": service.protection_label(),
        "isolation_mode": service.protection_label(),
        "effective_mode": service.protection_label(),
        "finsafe_wrapped": wrapped,
        "execution": exec.clone(),
    });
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
