//! Owner-only canonical approval UI. Only signed paused reads may continue.
use super::hooks::GateFacts;
use super::pairing::{json_response, OwnerGuard};
use super::*;
use crate::operator_hooks::{ApprovalChannel, OperatorHooks};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    request_id: String,
    args_digest: String,
    decision: String,
    #[serde(default)]
    assertion: Option<String>,
    /// Owner signature over `{request_id, args_digest, device_id, expires_at, nonce}`.
    #[serde(default)]
    grant_signature: Option<String>,
    #[serde(default)]
    signer_id: Option<String>,
}

fn owner_grant_fields(
    signature: Option<String>,
    signer_id: Option<String>,
) -> Result<(Option<String>, Option<String>), StatusCode> {
    let signature = signature.filter(|value| !value.is_empty());
    let signer_id = signer_id.filter(|value| !value.is_empty());
    if !fintether_protocol::owner_read::owner_grant_fields_well_formed(
        signature.as_deref(),
        signer_id.as_deref(),
    ) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((signature, signer_id))
}

/// Field allowlist depends on the decision: deny never needs or accepts a
/// `password`; approve accepts one only when the installed gate asks for it.
fn approval_decision_form(
    req: &Request<String>,
    password_confirmation: bool,
) -> Result<HashMap<String, String>, StatusCode> {
    let decision = {
        let mut found: Option<String> = None;
        for (key, value) in url::form_urlencoded::parse(req.body().as_bytes()) {
            if key == "decision" {
                if found.is_some() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                found = Some(value.into_owned());
            }
        }
        found.ok_or(StatusCode::BAD_REQUEST)?
    };
    let with_password = password_confirmation
        && decision == "approve"
        && url::form_urlencoded::parse(req.body().as_bytes()).any(|(key, _)| key == "password");
    if with_password {
        form(
            req,
            &["csrf", "request_id", "args_digest", "decision", "password"],
        )
    } else {
        form(req, &["csrf", "request_id", "args_digest", "decision"])
    }
}

impl OwnerApp {
    pub(super) async fn approval_route(
        &self,
        req: Request<String>,
        id: String,
        peer: SocketAddr,
        hooks: Option<Arc<OperatorHooks>>,
    ) -> Result<Response<String>, StatusCode> {
        let gate = hooks.as_ref().and_then(|h| h.approval_gate.clone());
        let password_confirmation = gate
            .as_ref()
            .is_some_and(|g| g.requires_password_confirmation());
        let path = req.uri().path();
        let (prefix, rest) = if let Some(v) = path.strip_prefix("/v1/approvals/") {
            (true, v)
        } else {
            (
                false,
                path.strip_prefix("/approvals/")
                    .ok_or(StatusCode::NOT_FOUND)?,
            )
        };
        let (request, decide) = if let Some(v) = rest.strip_suffix("/decision") {
            (v, true)
        } else {
            (rest, false)
        };
        if ulid::Ulid::from_string(request).is_err() {
            return Err(StatusCode::NOT_FOUND);
        }
        let request = request.to_owned();
        let guard = |csrf, fresh| {
            Some(OwnerGuard {
                id: id.clone(),
                csrf,
                fresh,
            })
        };
        if req.method() == "GET" && !decide {
            let record = self
                .pairing_work(guard(None, false), move |s, owner, now| {
                    s.approval_detail(&owner, &request, now)
                })
                .await?;
            if prefix {
                return json_response(&record);
            }
            let session = self
                .state
                .lock()
                .sessions
                .get(&id, self.clock.now())
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let a = &record.needs;
            let mut body = format!("<h1>Device approval</h1><p>Unverified client: {}</p><p>Device: {}</p><p>Tool: {} · {:?}</p><pre>{}</pre><pre>{}</pre><p>Digest: {}</p><p>Expires: {} · State: {}</p><p>Argument preview omitted; device-generated summary and target above are not redacted. This single-use decision can continue only the exact paused operation. A write requires the explicitly granted tool, selected device write root and current local policy. No permission for future calls is created.</p><p>{}</p>",escape(&record.client_name),escape(&record.call.device_id),escape(&a.tool),a.intent,escape(&a.summary),escape(&a.target.value),escape(&a.args_digest[7..19]),a.expires_at,escape(&record.state),escape(fintether_protocol::TOOL_ARGUMENTS_ARE_PLAINTEXT));
            if record.state == "pending" {
                let hidden_fields = format!(
                    "{}{}{}",
                    hidden("csrf", &session.csrf),
                    hidden("request_id", &a.request_id),
                    hidden("args_digest", &a.args_digest)
                );
                let action = format!("/v1/approvals/{}/decision", a.request_id);
                body.push_str(&format!(
                    "<div id=\"owner-grant-sign\" data-request-id=\"{}\" data-args-digest=\"{}\" data-device-id=\"{}\" data-expires-at=\"{}\" data-nonce=\"{}\" data-csrf=\"{}\" data-action=\"{}\"><p>Owner signing key: <span id=\"owner-grant-signer-id\"></span></p><p>Public key: <code id=\"owner-grant-public-key\"></code></p><p>Enroll this key on the device with <code>fintetherd enroll-owner-grant-key --signer-id ID --public-key HEX</code> and type enroll there. After that, the device refuses this write if the signature is missing, wrong, or expired. A password does not replace the signature.</p><button type=\"button\" id=\"owner-grant-approve\">Approve this exact call</button> <button type=\"button\" id=\"owner-grant-replace\">Replace signing key</button><p id=\"owner-grant-status\"></p></div><script src=\"{GRANT_SIGNER_SCRIPT}\"></script><form method=\"post\" action=\"{}\">{hidden}<button name=\"decision\" value=\"deny\">Deny</button></form>",
                    escape(&a.request_id),
                    escape(&a.args_digest),
                    escape(&a.device_id),
                    a.expires_at,
                    escape(&a.nonce),
                    escape(&session.csrf),
                    escape(&action),
                    escape(&action),
                    GRANT_SIGNER_SCRIPT = GRANT_SIGNER_SCRIPT,
                    hidden = hidden_fields,
                ));
                return Ok(html_with_script(200, &body));
            }
            return Ok(html(200, &body));
        }
        if req.method() == "POST" && decide && prefix {
            let is_json = one_header(&req, "content-type") == Some("application/json");
            let (body, csrf, password, channel) = if is_json {
                (
                    serde_json::from_str::<Decision>(req.body())
                        .map_err(|_| StatusCode::BAD_REQUEST)?,
                    one_header(&req, "x-csrf-token")
                        .ok_or(StatusCode::FORBIDDEN)?
                        .to_owned(),
                    None,
                    ApprovalChannel::Json,
                )
            } else {
                let mut f = approval_decision_form(&req, password_confirmation)?;
                (
                    Decision {
                        request_id: f["request_id"].clone(),
                        args_digest: f["args_digest"].clone(),
                        decision: f["decision"].clone(),
                        assertion: None,
                        grant_signature: None,
                        signer_id: None,
                    },
                    f["csrf"].clone(),
                    f.remove("password"),
                    ApprovalChannel::Form,
                )
            };
            if body.request_id != request {
                return Err(StatusCode::CONFLICT);
            }
            let (grant_signature, signer_id) =
                owner_grant_fields(body.grant_signature.clone(), body.signer_id.clone())?;
            // Session cookie path: a present assertion is rejected (§5.5).
            if body.assertion.as_deref().is_some_and(|s| !s.is_empty()) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let owner_guard = OwnerGuard {
                id: id.clone(),
                csrf: Some(csrf.clone()),
                fresh: true,
            };
            self.check_owner_guard(&owner_guard)?;
            let record = if let Some(gate) = gate.filter(|_| body.decision == "approve") {
                let mut facts = GateFacts {
                    owner: self
                        .state
                        .lock()
                        .owner
                        .clone()
                        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?,
                    session_ref: Some(session::storage_key(&id)),
                    request_id: request,
                    args_digest: body.args_digest.clone(),
                    channel,
                    password_confirmed: false,
                    grant_signature: grant_signature.clone(),
                    signer_id: signer_id.clone(),
                };
                let permit = self.hook_permit(&facts)?;
                if channel == ApprovalChannel::Form && password_confirmation {
                    let Some(password) = password.filter(|p| !p.is_empty()) else {
                        return Err(self.refuse_approve(
                            &facts,
                            StatusCode::FORBIDDEN,
                            "password_missing",
                        ));
                    };
                    match self
                        .password_work(peer.ip(), PasswordWork::Verify(password))
                        .await
                    {
                        Ok(principal) if principal == facts.owner => {
                            facts.password_confirmed = true;
                        }
                        Ok(_) | Err(StatusCode::UNAUTHORIZED) => {
                            return Err(self.refuse_approve(
                                &facts,
                                StatusCode::FORBIDDEN,
                                "password_rejected",
                            ));
                        }
                        Err(status) => {
                            return Err(self.refuse_approve(
                                &facts,
                                status,
                                "password_unavailable",
                            ));
                        }
                    }
                }
                self.gated_approve(gate, &facts, Some(owner_guard), permit)
                    .await?
            } else {
                let key = self.signer.signing_key_id().to_owned();
                let digest = body.args_digest.clone();
                let decision = body.decision.clone();
                let decision_for_store = decision.clone();
                self.pairing_work(Some(owner_guard), move |s, owner, now| {
                    s.decide_approval_with_grant_signature(
                        &owner,
                        &request,
                        &digest,
                        &decision_for_store,
                        &key,
                        now,
                        grant_signature,
                        signer_id,
                    )
                })
                .await?
            };
            self.owner_audit
                .approval(&record)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let continued = super::signed_read::continue_approval(self, &record).await?;
            return json_response(
                &serde_json::json!({"request_id":record.needs.request_id,"state":record.state,"execution_available":continued}),
            );
        }
        Err(StatusCode::NOT_FOUND)
    }

    /// Integrator bearer path: owner.approve token plus a verified assertion.
    pub(super) async fn approval_decision_integrator(
        &self,
        req: Request<String>,
        hooks: Option<Arc<OperatorHooks>>,
    ) -> Result<Response<String>, StatusCode> {
        if req.headers().contains_key("cookie") {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let path = req.uri().path();
        let rest = path
            .strip_prefix("/v1/approvals/")
            .ok_or(StatusCode::NOT_FOUND)?;
        let request = rest
            .strip_suffix("/decision")
            .ok_or(StatusCode::NOT_FOUND)?;
        if ulid::Ulid::from_string(request).is_err() {
            return Err(StatusCode::NOT_FOUND);
        }
        let request = request.to_owned();
        let access = self.owner_approve_access(&req)?;
        let body: Decision =
            serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        if body.request_id != request {
            return Err(StatusCode::CONFLICT);
        }
        let (grant_signature, signer_id) =
            owner_grant_fields(body.grant_signature.clone(), body.signer_id.clone())?;
        let assertion = body
            .assertion
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let Some(identity) = self.approver.lock().clone() else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let now = self.clock.now();
        let owner = self
            .state
            .lock()
            .owner
            .clone()
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if access.actor.principal != owner {
            return Err(StatusCode::FORBIDDEN);
        }
        let verified = identity
            .verify(
                assertion,
                &access.actor.client,
                &access.actor.principal.subject,
                now,
            )
            .await
            .map_err(hyper::StatusCode::from)?;
        if verified.issuer != owner.issuer || verified.subject != owner.subject {
            return Err(StatusCode::FORBIDDEN);
        }
        self.owner_audit
            .verify_result(
                &verified.issuer,
                &verified.subject,
                verified.auth_time,
                "ok",
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let gate = hooks
            .and_then(|h| h.approval_gate.clone())
            .filter(|_| body.decision == "approve");
        let record = if let Some(gate) = gate {
            let facts = GateFacts {
                owner,
                session_ref: None,
                request_id: request,
                args_digest: body.args_digest.clone(),
                channel: ApprovalChannel::SignedAssertion,
                password_confirmed: false,
                grant_signature: grant_signature.clone(),
                signer_id: signer_id.clone(),
            };
            if gate.requires_password_confirmation() {
                return Err(self.refuse_approve(
                    &facts,
                    StatusCode::FORBIDDEN,
                    "signed_assertion_refused",
                ));
            }
            let permit = self.hook_permit(&facts)?;
            self.gated_approve(gate, &facts, None, permit).await?
        } else {
            let key = self.signer.signing_key_id().to_owned();
            let digest = body.args_digest.clone();
            let decision = body.decision.clone();
            self.pairing_work(None, move |s, owner, now| {
                s.decide_approval_with_grant_signature(
                    &owner,
                    &request,
                    &digest,
                    &decision,
                    &key,
                    now,
                    grant_signature,
                    signer_id,
                )
            })
            .await?
        };
        self.owner_audit
            .approval(&record)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let continued = super::signed_read::continue_approval(self, &record).await?;
        json_response(
            &serde_json::json!({"request_id":record.needs.request_id,"state":record.state,"execution_available":continued}),
        )
    }
}
