//! One bounded, read-only operation per authenticated device connection.
use super::*;
use crate::pairing_store::McpAuthorization;
use fintether_protocol::owner_read::{ReadArguments, ReadCall, ReadResult};
use fintether_protocol::tool::ToolIntent;
use tokio::sync::{mpsc, oneshot};
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    #[serde(default)]
    pub call_id: Option<String>,
    pub device_id: String,
    pub tool: String,
    pub args: ReadArguments,
    #[serde(default = "read_intent")]
    pub intent: ToolIntent,
}
fn read_intent() -> ToolIntent {
    ToolIntent::Read
}
pub(super) struct PendingRead {
    pub call: ReadCall,
    pub access: String,
    pub recovery: bool,
    pub approval: Option<fintether_protocol::owner_read::ApprovalDecision>,
    pub reply: oneshot::Sender<Result<ReadResult, &'static str>>,
    pub deadline: tokio::time::Instant,
    pub _permit: tokio::sync::OwnedSemaphorePermit,
}
pub(super) type Channels = Arc<Mutex<std::collections::HashMap<String, mpsc::Sender<PendingRead>>>>;
pub(super) async fn admitted(
    app: &OwnerApp,
    access: &str,
    call: &ReadCall,
) -> Result<(), StatusCode> {
    let access = access.to_owned();
    let call = call.clone();
    app.pairing_work(None, move |store, owner, now| {
        let c = store.authorize_mcp(&owner, &access, now)?;
        if !c.authorizes_file(&call) || !call.valid(&call.device_id, now) {
            return Err(crate::pairing_store::PairingError::Denied);
        }
        Ok(())
    })
    .await
}
pub(super) async fn dispatch(
    app: &OwnerApp,
    context: &McpAuthorization,
    access: &str,
    id: &str,
    target: Target,
) -> Result<ReadResult, &'static str> {
    let Target {
        call_id,
        device_id: device,
        tool,
        args,
        intent,
    } = target;
    let _permit = app
        .read_jobs
        .clone()
        .try_acquire_owned()
        .map_err(|_| "read_limit")?;
    let call = ReadCall {
        call_id: call_id.unwrap_or_else(|| id.into()),
        client_id: context.client_id().into(),
        grant_id: context.grant_id().into(),
        device_id: device.clone(),
        tool,
        args_digest: ReadCall::args_digest(&args).map_err(|_| "invalid_arguments")?,
        arguments: args,
        intent,
        expires_at: app.clock.now().saturating_mul(1000) + 10000,
    };
    if !context.authorizes_file(&call) {
        return Err("grant_denied");
    }
    admitted(app, access, &call)
        .await
        .map_err(|_| "authorization_ended")?;
    let saved = call.clone();
    let access_owned = access.to_owned();
    let device_key = context.device().public_key_hex.clone();
    let signing = app.signer.signing_key_id().to_owned();
    let claim = app
        .pairing_work(None, move |s, o, n| {
            s.claim_mcp_request(
                &o,
                &access_owned,
                &saved,
                crate::pairing_store::ApprovalKeys {
                    device_key,
                    gateway_signing_key_id: signing,
                },
                n,
            )
        })
        .await
        .map_err(|_| "request_conflict_or_refused")?;
    if let crate::pairing_store::McpRequestClaim::Existing(result) = claim {
        app.owner_audit
            .read(&call, "request_redelivered")
            .map_err(|_| "audit_unavailable")?;
        return Ok(*result);
    }
    app.owner_audit
        .read(&call, "request_claimed")
        .map_err(|_| "audit_unavailable")?;
    let original = call.clone();
    let channel = app
        .read_channels
        .lock()
        .get(&device)
        .cloned()
        .ok_or("device_unavailable")?;
    let (sender, receiver) = oneshot::channel();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    channel
        .try_send(PendingRead {
            call,
            access: access.into(),
            recovery: false,
            approval: None,
            reply: sender,
            deadline,
            _permit,
        })
        .map_err(|_| "device_busy")?;
    let result = tokio::time::timeout_at(deadline, receiver)
        .await
        .map_err(|_| "timed_out")?
        .map_err(|_| "device_unavailable")??;
    let terminal = result.clone();
    let access = access.to_owned();
    app.pairing_work(None, move |s, o, n| {
        s.complete_mcp_request(&o, &access, &original, &terminal, n)
    })
    .await
    .map_err(|_| "terminal_persistence_refused")?;
    Ok(result)
}

/// Approved reads use the stored typed call/grant, not an owner credential as agent authority.
pub(super) async fn admitted_job(app: &OwnerApp, job: &PendingRead) -> Result<(), StatusCode> {
    if let Some(decision) = &job.approval {
        let d = fintether_protocol::owner_read::ApprovalDispatch {
            call: job.call.clone(),
            decision: decision.clone(),
        };
        let key = app.signer.signing_key_id().to_owned();
        app.pairing_work(None, move |s, owner, now| {
            s.check_approval_dispatch(&owner, &d, &key, now)
        })
        .await
    } else {
        admitted(app, &job.access, &job.call).await
    }
}
pub(super) async fn continue_approval(
    app: &OwnerApp,
    r: &crate::pairing_store::ApprovalRecord,
) -> Result<bool, StatusCode> {
    approval_transport(app, r, false).await
}
pub(super) async fn recover_approval(
    app: &OwnerApp,
    r: &crate::pairing_store::ApprovalRecord,
) -> Result<bool, StatusCode> {
    approval_transport(app, r, true).await
}
/// Test seam: the next N resume passes refuse admission, as a full fail-fast pool would.
#[cfg(test)]
pub(super) static RESUME_ADMISSION_REFUSALS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn resume_admission_refused() -> bool {
    #[cfg(test)]
    {
        use std::sync::atomic::Ordering::Relaxed;
        if RESUME_ADMISSION_REFUSALS.load(Relaxed) > 0 {
            RESUME_ADMISSION_REFUSALS.fetch_sub(1, Relaxed);
            return true;
        }
    }
    false
}

pub(super) async fn resume_results(app: Arc<OwnerApp>, device: String, paused: Vec<String>) {
    // ONLY the freshly signed in-memory set may resume a prior owner decision.
    // Executing/uncertain rows below always take the DATA-only recovery path.
    // Admission is fail-fast. One refusal used to end this pass, so an approval
    // made while the device was partitioned stayed "approved" after reconnect.
    loop {
        if !app.read_channels.lock().contains_key(&device) {
            return;
        }
        if resume_admission_refused() || resume_once(&app, &device, &paused).await {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            continue;
        }
        return;
    }
}

/// Returns true when the admission pool refused the pass and it must be repeated.
async fn resume_once(app: &Arc<OwnerApp>, device: &str, paused: &[String]) -> bool {
    for id in paused {
        if !app.read_channels.lock().contains_key(device) {
            return false;
        }
        let id = id.clone();
        match app
            .pairing_work(None, move |s, o, n| s.approval_detail(&o, &id, n))
            .await
        {
            Err(StatusCode::SERVICE_UNAVAILABLE) => return true,
            Ok(row)
                if row.call.device_id == device
                    && row.result.is_none()
                    && matches!(row.state.as_str(), "approved" | "denied")
                    && continue_approval(app, &row).await
                        == Err(StatusCode::SERVICE_UNAVAILABLE) =>
            {
                return true;
            }
            _ => {}
        }
    }
    if !app.read_channels.lock().contains_key(device) {
        return false;
    }
    let device_owned = device.to_owned();
    match app
        .pairing_work(None, move |s, o, _| {
            s.pending_terminal_results(&o, &device_owned)
        })
        .await
    {
        Err(StatusCode::SERVICE_UNAVAILABLE) => true,
        Ok(rows) => {
            for row in rows {
                if !app.read_channels.lock().contains_key(device) {
                    return false;
                }
                if recover_approval(app, &row).await == Err(StatusCode::SERVICE_UNAVAILABLE) {
                    return true;
                }
            }
            false
        }
        Err(_) => false,
    }
}
async fn approval_transport(
    app: &OwnerApp,
    r: &crate::pairing_store::ApprovalRecord,
    recovery: bool,
) -> Result<bool, StatusCode> {
    let Some(channel) = app.read_channels.lock().get(&r.call.device_id).cloned() else {
        return Ok(false);
    };
    let permit = app
        .read_jobs
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let id = r.needs.request_id.clone();
    let row = app
        .pairing_work(None, move |s, o, n| {
            if recovery {
                s.approval_detail(&o, &id, n)
            } else {
                s.start_approval(&o, &id, n)
            }
        })
        .await?;
    if !matches!(row.state.as_str(), "executing" | "deciding") {
        return Ok(false);
    }
    let mut decision = fintether_protocol::owner_read::ApprovalDecision::from_needs(
        &row.needs,
        if row.state == "executing" {
            "approve"
        } else {
            "deny"
        },
        row.decided_at.unwrap_or(0),
    );
    decision.grant_signature = row.grant_signature.clone();
    decision.signer_id = row.signer_id.clone();
    let (reply, rx) = oneshot::channel();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let job = PendingRead {
        call: row.call,
        access: String::new(),
        recovery,
        approval: Some(decision),
        reply,
        deadline,
        _permit: permit,
    };
    let result = if channel.try_send(job).is_ok() {
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(Ok(v))) => Some(v),
            _ => None,
        }
    } else {
        None
    };
    let completed = result.is_some();
    if !completed {
        let id = r.needs.request_id.clone();
        app.pairing_work(None, move |s, o, n| s.finish_approval(&o, &id, None, n))
            .await?;
    }
    // Device WS stores terminal data durably BEFORE ACK and before replying here.
    Ok(completed)
}
