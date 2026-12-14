//! Gateway side of the optional extension hooks in `crate::operator_hooks`.
//! Every hook call runs in a spawned task holding one of `HOOK_TASK_LIMIT`
//! permits, so a client disconnect never cancels it half-way. Hook error
//! values and panic payloads are never logged or returned; only fixed codes.
use super::pairing::{pairing_error, OwnerGuard, PairingWorker};
use super::*;
use crate::operator_hooks::{
    ApprovalChannel, ApprovalGate, ApprovalGateInput, OwnerRouteAudit, OwnerRouteContext,
    OwnerRouteMount, OwnerRouteRequest, OWNER_ROUTE_REPLY_LIMIT,
};
use crate::pairing_store::{ApprovalRecord, PairingError};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;

/// Facts about one gated approve, owned so they can move into the hook task.
#[derive(Clone)]
pub(super) struct GateFacts {
    pub(super) owner: Principal,
    pub(super) session_ref: Option<String>,
    pub(super) request_id: String,
    pub(super) args_digest: String,
    pub(super) channel: ApprovalChannel,
    pub(super) password_confirmed: bool,
    pub(super) grant_signature: Option<String>,
    pub(super) signer_id: Option<String>,
}

fn channel_name(channel: ApprovalChannel) -> &'static str {
    match channel {
        ApprovalChannel::Form => "form",
        ApprovalChannel::Json => "json",
        ApprovalChannel::SignedAssertion => "signed_assertion",
    }
}

/// Who owns an allowed approve: the waiting request, or nobody because the
/// request timed out or was dropped first.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Handoff {
    Waiting,
    Claimed,
    Abandoned(&'static str),
}

/// Marks the handoff abandoned if the request is dropped while the gate is
/// still running.
struct AbandonOnDrop(Arc<parking_lot::Mutex<Handoff>>);
impl Drop for AbandonOnDrop {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        if *state == Handoff::Waiting {
            *state = Handoff::Abandoned("disconnected");
        }
    }
}

enum Gated {
    Refused,
    Failed,
    AuditFailed,
    Decided(Result<Box<ApprovalRecord>, StatusCode>),
}

/// Everything the hook task needs, owned so it outlives the request.
struct GateTask {
    facts: GateFacts,
    guard: Option<OwnerGuard>,
    key: String,
    pairing: PairingWorker,
    audit: Arc<owner_audit::OwnerAudit>,
    handoff: Arc<parking_lot::Mutex<Handoff>>,
}

impl GateTask {
    async fn run(self, gate: Arc<dyn ApprovalGate>, tx: tokio::sync::oneshot::Sender<Gated>) {
        let call_facts = self.facts.clone();
        let call = tokio::spawn(async move {
            let f = &call_facts;
            let input = ApprovalGateInput {
                owner: &f.owner,
                session_ref: f.session_ref.as_deref(),
                request_id: &f.request_id,
                args_digest: &f.args_digest,
                channel: f.channel,
                password_confirmed: f.password_confirmed,
                grant_signature: f.grant_signature.as_deref(),
                signer_id: f.signer_id.as_deref(),
            };
            gate.check_approve(&input).await.is_ok()
        })
        .await;
        match call {
            Ok(true) => {}
            Ok(false) => {
                let _ = tx.send(Gated::Refused);
                return;
            }
            Err(_) => {
                let _ = tx.send(Gated::Failed);
                return;
            }
        }
        let abandoned = {
            let mut state = self.handoff.lock();
            if let Handoff::Abandoned(reason) = *state {
                Some(reason)
            } else {
                *state = Handoff::Claimed;
                None
            }
        };
        if let Some(reason) = abandoned {
            self.orphan(reason);
            return;
        }
        let f = &self.facts;
        if self
            .audit
            .approval_gate(
                &f.owner,
                &f.request_id,
                &f.args_digest,
                channel_name(f.channel),
                "ok",
                None,
            )
            .is_err()
        {
            self.orphan("store_error");
            let _ = tx.send(Gated::AuditFailed);
            return;
        }
        let result = self.decide().await.map(Box::new);
        let _ = tx.send(Gated::Decided(result));
    }

    fn orphan(&self, reason: &str) {
        let f = &self.facts;
        let _ = self
            .audit
            .approval_gate_orphaned(&f.owner, &f.request_id, &f.args_digest, reason);
    }

    /// `decide_approval` after the gate allowed it. Any failure records no
    /// decision and writes one `approval_gate_orphaned` with a fixed reason.
    async fn decide(&self) -> Result<ApprovalRecord, StatusCode> {
        let key = self.key.clone();
        let request = self.facts.request_id.clone();
        let digest = self.facts.args_digest.clone();
        let grant_signature = self.facts.grant_signature.clone();
        let signer_id = self.facts.signer_id.clone();
        let guard = self.guard.as_ref().map(|g| OwnerGuard {
            id: g.id.clone(),
            csrf: g.csrf.clone(),
            fresh: g.fresh,
        });
        let result = self
            .pairing
            .run(guard, move |s, owner, now| {
                Ok(
                    match s.decide_approval_with_grant_signature(
                        &owner,
                        &request,
                        &digest,
                        "approve",
                        &key,
                        now,
                        grant_signature,
                        signer_id,
                    ) {
                        Ok(record) => Ok(record),
                        Err(error) => {
                            let reason = match error {
                                PairingError::Expired => {
                                    match s.approval_detail(&owner, &request, now) {
                                        Ok(r)
                                            if r.state == "cancelled"
                                                && r.gateway_signing_key_id != key =>
                                        {
                                            "key_mismatch"
                                        }
                                        _ => "expired",
                                    }
                                }
                                PairingError::Storage => "store_error",
                                _ => "conflict",
                            };
                            Err((error, reason))
                        }
                    },
                )
            })
            .await;
        let (status, reason) = match result {
            Ok(Ok(record)) => return Ok(record),
            Ok(Err((error, reason))) => (pairing_error(error), reason),
            Err(status @ (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)) => {
                (status, "session_invalid")
            }
            Err(status) => (status, "store_error"),
        };
        self.orphan(reason);
        Err(status)
    }
}

impl OwnerApp {
    pub(super) fn hook_timeout(&self) -> Duration {
        Duration::from_millis(self.hook_timeout_ms.load(Ordering::SeqCst))
    }

    #[cfg(test)]
    pub(super) fn set_hook_timeout_for_test(&self, timeout: Duration) {
        self.hook_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::SeqCst);
    }

    /// Writes `approval_gate`/`denied` and returns `status`; the decision is
    /// refused whether or not the audit write succeeds.
    pub(super) fn refuse_approve(
        &self,
        facts: &GateFacts,
        status: StatusCode,
        reason: &'static str,
    ) -> StatusCode {
        let _ = self.owner_audit.approval_gate(
            &facts.owner,
            &facts.request_id,
            &facts.args_digest,
            channel_name(facts.channel),
            "denied",
            Some(reason),
        );
        status
    }

    /// Reserves one hook task slot. Taken before any password check so a busy
    /// gateway refuses without spending a sign-in attempt.
    pub(super) fn hook_permit(
        &self,
        facts: &GateFacts,
    ) -> Result<OwnedSemaphorePermit, StatusCode> {
        self.hook_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| self.refuse_approve(facts, StatusCode::SERVICE_UNAVAILABLE, "hook_busy"))
    }

    /// Runs `check_approve` under `HOOK_TIMEOUT` and, only if it allows while
    /// the request is still waiting, records the approve. The decision and
    /// any `approval_gate_orphaned` record are written by the hook task, so
    /// they complete even if the request is dropped. A gate result that
    /// arrives after the request ended never reaches `decide_approval`.
    pub(super) async fn gated_approve(
        &self,
        gate: Arc<dyn ApprovalGate>,
        facts: &GateFacts,
        guard: Option<OwnerGuard>,
        permit: OwnedSemaphorePermit,
    ) -> Result<ApprovalRecord, StatusCode> {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let handoff = Arc::new(parking_lot::Mutex::new(Handoff::Waiting));
        let _abandon_on_drop = AbandonOnDrop(handoff.clone());
        let task = GateTask {
            facts: facts.clone(),
            guard,
            key: self.signer.signing_key_id().to_owned(),
            pairing: self.pairing_worker(),
            audit: self.owner_audit.clone(),
            handoff: handoff.clone(),
        };
        tokio::spawn(async move {
            let _permit = permit;
            task.run(gate, tx).await;
        });
        let gated = match tokio::time::timeout(self.hook_timeout(), &mut rx).await {
            Ok(gated) => gated,
            Err(_) => {
                let abandoned = {
                    let mut state = handoff.lock();
                    let waiting = *state == Handoff::Waiting;
                    if waiting {
                        *state = Handoff::Abandoned("timeout");
                    }
                    waiting
                };
                if abandoned {
                    return Err(self.refuse_approve(
                        facts,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "gate_timeout",
                    ));
                }
                // The gate allowed in time and the decision is under way.
                rx.await
            }
        };
        match gated {
            Ok(Gated::Decided(result)) => result.map(|record| *record),
            Ok(Gated::Refused) => {
                Err(self.refuse_approve(facts, StatusCode::FORBIDDEN, "gate_refused"))
            }
            Ok(Gated::AuditFailed) => Err(StatusCode::SERVICE_UNAVAILABLE),
            Ok(Gated::Failed) | Err(_) => {
                Err(self.refuse_approve(facts, StatusCode::SERVICE_UNAVAILABLE, "gate_failed"))
            }
        }
    }

    /// Mounted owner route. The shared pre-filter in `route_inner` has already
    /// enforced Host, no forwarded headers, no Authorization, no query, the
    /// body limit, GET/POST only, exact `application/json` and Origin on POST.
    pub(super) async fn owner_route(
        &self,
        mount: &OwnerRouteMount,
        peer: SocketAddr,
        req: Request<String>,
        auth: Option<String>,
        diag: &Diag,
    ) -> Result<Response<String>, StatusCode> {
        if !routes::mount_path_is_safe(req.uri().path()) {
            return Err(diag.deny(StatusCode::NOT_FOUND, "owner_route_path_unsafe"));
        }
        if req.method() != "POST" {
            return Err(diag.deny(StatusCode::METHOD_NOT_ALLOWED, "owner_route_method"));
        }
        let id =
            auth.ok_or_else(|| diag.deny(StatusCode::UNAUTHORIZED, "owner_route_no_session"))?;
        let guard = |csrf: Option<&str>| OwnerGuard {
            id: id.clone(),
            csrf: csrf.map(str::to_owned),
            fresh: false,
        };
        self.check_owner_guard(&guard(None))
            .map_err(|s| diag.deny(s, "owner_route_session_invalid"))?;
        let csrf = one_header(&req, "x-csrf-token")
            .ok_or_else(|| diag.deny(StatusCode::FORBIDDEN, "owner_route_csrf_missing"))?;
        self.check_owner_guard(&guard(Some(csrf)))
            .map_err(|s| diag.deny(s, "owner_route_csrf_mismatch"))?;
        let owner = self
            .state
            .lock()
            .owner
            .clone()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let permit = self
            .hook_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| diag.deny(StatusCode::SERVICE_UNAVAILABLE, "owner_route_busy"))?;
        let ctx = RouteContext {
            owner: owner.clone(),
            session_ref: session::storage_key(&id),
            prefix: mount.prefix().to_owned(),
            source: peer.ip(),
            passwords: self.password_worker(),
            audit: self.owner_audit.clone(),
        };
        let handler = mount.handler();
        let path = req.uri().path().to_owned();
        let body = req.into_body();
        let task = tokio::spawn(async move {
            let _permit = permit;
            handler
                .handle(
                    &ctx,
                    OwnerRouteRequest {
                        path: &path,
                        body: &body,
                    },
                )
                .await
        });
        let (status, outcome, reply) = match tokio::time::timeout(self.hook_timeout(), task).await {
            Ok(Ok(Ok(Some(reply)))) => {
                if reply.body.len() <= OWNER_ROUTE_REPLY_LIMIT
                    && serde_json::from_str::<serde_json::Value>(&reply.body).is_ok()
                {
                    let status = StatusCode::from_u16(reply.status.as_u16())
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    let outcome = if status.is_success() {
                        "ok"
                    } else if status.is_client_error() {
                        "denied"
                    } else {
                        "error"
                    };
                    (status, outcome, Some(reply.body))
                } else {
                    (StatusCode::INTERNAL_SERVER_ERROR, "invalid_reply", None)
                }
            }
            Ok(Ok(Ok(None))) => (StatusCode::NOT_FOUND, "not_found", None),
            Ok(Ok(Err(_))) => (StatusCode::INTERNAL_SERVER_ERROR, "error", None),
            Ok(Err(_)) => (StatusCode::SERVICE_UNAVAILABLE, "failed", None),
            Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "timeout", None),
        };
        self.owner_audit
            .owner_route_receipt(&owner, mount.prefix(), status.as_u16(), outcome)
            .map_err(|_| diag.deny(StatusCode::SERVICE_UNAVAILABLE, "owner_route_audit"))?;
        match reply {
            Some(body) => Ok(response(status, &body, "application/json")),
            None => Err(diag.deny(
                status,
                match outcome {
                    "not_found" => "owner_route_not_found",
                    "invalid_reply" => "owner_route_invalid_reply",
                    "timeout" => "owner_route_timeout",
                    "failed" => "owner_route_failed",
                    _ => "owner_route_error",
                },
            )),
        }
    }
}

struct RouteContext {
    owner: Principal,
    session_ref: String,
    prefix: String,
    source: std::net::IpAddr,
    passwords: PasswordWorker,
    audit: Arc<owner_audit::OwnerAudit>,
}

#[async_trait::async_trait]
impl OwnerRouteContext for RouteContext {
    fn owner(&self) -> &Principal {
        &self.owner
    }
    fn session_ref(&self) -> &str {
        &self.session_ref
    }
    async fn verify_owner_password(&self, password: &str) -> anyhow::Result<bool> {
        match self
            .passwords
            .run(self.source, PasswordWork::Verify(password.to_owned()))
            .await
        {
            Ok(principal) => Ok(principal == self.owner),
            Err(StatusCode::UNAUTHORIZED) => Ok(false),
            Err(StatusCode::TOO_MANY_REQUESTS) => anyhow::bail!("password attempts limited"),
            Err(_) => anyhow::bail!("password check unavailable"),
        }
    }
    fn record_audit(&self, record: &OwnerRouteAudit<'_>) -> anyhow::Result<()> {
        validate_route_audit(record)?;
        self.audit
            .owner_route_event(&self.owner, &self.prefix, record)
    }
}

fn lower_name(value: &str, max: usize) -> bool {
    let b = value.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

pub(super) fn validate_route_audit(record: &OwnerRouteAudit<'_>) -> anyhow::Result<()> {
    anyhow::ensure!(lower_name(record.event, 48), "invalid audit event");
    if let Some(id) = record.request_id {
        anyhow::ensure!(
            (1..=64).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid audit request id"
        );
    }
    if let Some(digest) = record.args_digest {
        anyhow::ensure!(
            digest.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }),
            "invalid audit args digest"
        );
    }
    if let Some(reason) = record.reason {
        anyhow::ensure!(lower_name(reason, 32), "invalid audit reason");
    }
    Ok(())
}
