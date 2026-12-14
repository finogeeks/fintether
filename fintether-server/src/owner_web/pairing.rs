//! Owner-session and proof-only pairing routes. Never mounts legacy authority.
use super::*;
use crate::pairing_store::PairingError;
use fintether_protocol::pairing::{PairConfirmRequest, PairEnrollRequest, PairPlatform};
use serde::Deserialize;

pub(super) struct OwnerGuard {
    pub(super) id: String,
    pub(super) csrf: Option<String>,
    pub(super) fresh: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MintHints {
    #[serde(default)]
    display_hint: Option<String>,
    #[serde(default)]
    platform_hint: Option<PairPlatform>,
}
impl OwnerApp {
    /// Same session/principal/freshness/CSRF checks as [`pairing_work`] before mutating the store.
    pub(super) fn check_owner_guard(&self, guard: &OwnerGuard) -> Result<(), StatusCode> {
        let now = self.clock.now();
        let mut state = self.state.lock();
        let owner = state.owner.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let session = state
            .sessions
            .get(&guard.id, now)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if session.principal != owner || (guard.fresh && !session.fresh(now)) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if let Some(csrf) = &guard.csrf {
            if !session::secret_eq(&session.csrf, csrf) {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(())
    }

    // Admission is fail-fast and independent from password hashing. The permit
    // lives in the worker even after HTTP cancellation; no unbounded DB queue.
    pub(super) async fn pairing_work<T, F>(
        &self,
        guard: Option<OwnerGuard>,
        work: F,
    ) -> Result<T, StatusCode>
    where
        T: Send + 'static,
        F: FnOnce(&mut PairingStore, Principal, i64) -> Result<T, PairingError> + Send + 'static,
    {
        self.pairing_worker().run(guard, work).await
    }
    pub(super) fn pairing_worker(&self) -> PairingWorker {
        PairingWorker {
            jobs: self.pairing_jobs.clone(),
            store: self.pairing_store.clone(),
            state: self.state.clone(),
            clock: self.clock.clone(),
        }
    }
    pub(super) async fn pairing_owner_mint(
        &self,
        peer: SocketAddr,
        req: Request<String>,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        let json = one_header(&req, "content-type") == Some("application/json");
        let csrf = if json {
            let hints: MintHints =
                serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
            if let Some(hint) = hints.display_hint {
                if hint.is_empty()
                    || hint.len() > 64
                    || !hint.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
            }
            let _platform_hint = hints.platform_hint;
            one_header(&req, "x-csrf-token")
                .ok_or(StatusCode::FORBIDDEN)?
                .to_string()
        } else {
            form(&req, &["csrf"])?["csrf"].clone()
        };
        let limit_hooks = self.hooks.lock().clone();
        if let Some(hooks) = limit_hooks {
            let tenant = self
                .state
                .lock()
                .owner
                .as_ref()
                .map(|o| o.tenant_id.clone())
                .unwrap_or_else(|| "default".into());
            hooks
                .rate_limiter
                .check(&tenant, "pairing_mint", 30)
                .await
                .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        }
        let signer = self.signer.clone();
        let audit = self.owner_audit.clone();
        let code = self
            .pairing_work(
                Some(OwnerGuard {
                    id,
                    csrf: Some(csrf),
                    fresh: true,
                }),
                move |store, owner, now| {
                    require_active_signer(signer.as_ref(), &owner)?;
                    let code = store.mint(&owner, peer.ip(), now)?;
                    record_expired_pairings(&audit, store)?;
                    Ok(code)
                },
            )
            .await?;
        if json {
            return json_response(&code);
        }
        let remaining = code
            .expires_at
            .saturating_sub(self.clock.now().saturating_mul(1000))
            .max(0)
            / 1000;
        Ok(html(200,&format!("<h1>Pair your device</h1><p>Only enter this code into a fintetherd you started yourself. Anyone who redeems it can bind a device key to your account. Never paste it into an agent chat.</p><p><strong>{}</strong></p><p>Time remaining when this page loaded: {} seconds. Single use; cannot be displayed again after leaving this page.</p><p><a href=\"/owner/devices\">Check paired devices and notifications</a></p>",escape(&code.one_time_code),remaining)))
    }
    pub(super) async fn pairing_device_route(
        &self,
        peer: SocketAddr,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        match req.uri().path() {
            "/v1/enroll" => {
                let body: PairEnrollRequest =
                    serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
                admit_version(body.daemon.as_ref())?;
                let signer = self.signer.clone();
                let audit = self.owner_audit.clone();
                let pending = self
                    .pairing_work(None, move |store, owner, now| {
                        require_active_signer(signer.as_ref(), &owner)?;
                        let pending = store.redeem(&body, peer.ip(), now)?;
                        record_expired_pairings(&audit, store)?;
                        audit
                            .pairing(
                                "pairing_pending",
                                &owner,
                                Some(&pending.enrollment_id),
                                None,
                                Some(&body.public_key_hex),
                                "code_redeem",
                                None,
                            )
                            .map_err(|_| PairingError::Storage)?;
                        Ok(pending)
                    })
                    .await?;
                json_response(&pending)
            }
            "/v1/enroll/confirm" => {
                let body: PairConfirmRequest =
                    serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
                admit_version(body.daemon.as_ref())?;
                let signer = self.signer.clone();
                let audit = self.owner_audit.clone();
                let result = self
                    .pairing_work(None, move |store, owner, now| {
                        require_active_signer(signer.as_ref(), &owner)?;
                        match store.confirm(&body, now) {
                            Ok(result) => {
                                audit
                                    .pairing(
                                        "pairing_confirmed",
                                        &owner,
                                        Some(&body.enrollment_id),
                                        Some(&result.device.device_id),
                                        Some(&result.device.public_key_hex),
                                        "confirm",
                                        None,
                                    )
                                    .map_err(|_| PairingError::Storage)?;
                                Ok(result)
                            }
                            Err(PairingError::Expired) => {
                                if let Some(expired) = store.take_confirm_expired() {
                                    audit
                                        .pairing(
                                            "pairing_expired",
                                            &expired.owner,
                                            Some(&expired.enrollment_id),
                                            None,
                                            Some(&expired.public_key_hex),
                                            "confirm",
                                            None,
                                        )
                                        .map_err(|_| PairingError::Storage)?;
                                }
                                Err(PairingError::Expired)
                            }
                            Err(e) => Err(e),
                        }
                    })
                    .await?;
                json_response(
                    &serde_json::json!({"device_id":result.device.device_id,"device_token":result.device_token,"gateway_public_key":self.signer.public_key_hex(),"owner":result.device.owner,"enrolled_at":result.device.enrolled_at}),
                )
            }
            "/v1/enroll/cancel" => {
                let body: PairConfirmRequest =
                    serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
                let audit = self.owner_audit.clone();
                self.pairing_work(None, move |store, _owner, now| {
                    store.cancel(&body, now)?;
                    if let Some(declined) = store.take_declined_pairing() {
                        audit
                            .pairing(
                                "pairing_declined",
                                &declined.owner,
                                Some(&declined.enrollment_id),
                                None,
                                Some(&declined.public_key_hex),
                                "cancel",
                                None,
                            )
                            .map_err(|_| PairingError::Storage)?;
                    }
                    Ok(())
                })
                .await?;
                json_response(&serde_json::json!({"cancelled":true}))
            }
            _ => Err(StatusCode::NOT_FOUND),
        }
    }
    pub(super) async fn owner_device_action(
        &self,
        req: Request<String>,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Action {
            device_id: String,
            confirm: String,
        }
        if req.method() != "POST" {
            return Err(StatusCode::NOT_FOUND);
        }
        let revoke = req.uri().path() == "/v1/devices/revoke";
        let action = if revoke { "revoke" } else { "unpair" };
        let (body, csrf) = if one_header(&req, "content-type") == Some("application/json") {
            (
                serde_json::from_str::<Action>(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?,
                one_header(&req, "x-csrf-token")
                    .ok_or(StatusCode::FORBIDDEN)?
                    .to_owned(),
            )
        } else {
            let fields = form(&req, &["csrf", "device_id", "confirm"])?;
            (
                Action {
                    device_id: fields["device_id"].clone(),
                    confirm: fields["confirm"].clone(),
                },
                fields["csrf"].clone(),
            )
        };
        if body.confirm != action {
            return Err(StatusCode::BAD_REQUEST);
        }
        let device_id = body.device_id;
        let target = device_id.clone();
        let audit = self.owner_audit.clone();
        self.pairing_work(
            Some(OwnerGuard {
                id,
                csrf: Some(csrf),
                fresh: true,
            }),
            move |store, owner, now| {
                if revoke {
                    store.revoke(&owner, &target, now)?;
                } else {
                    store.unpair(&owner, &target, now)?;
                }
                if let Some(removed) = store.take_device_removed() {
                    let kind = if removed.revoke { "revoke" } else { "unpair" };
                    audit
                        .pairing(
                            kind,
                            &removed.owner,
                            None,
                            Some(&removed.device_id),
                            Some(&removed.public_key_hex),
                            kind,
                            Some(removed.revoke),
                        )
                        .map_err(|_| PairingError::Storage)?;
                    for grant in removed.grants {
                        audit
                            .grant_revoke(&grant)
                            .map_err(|_| PairingError::Storage)?;
                    }
                }
                Ok(())
            },
        )
        .await?;
        json_response(
            &serde_json::json!({"device_id":device_id,"state":if revoke {"device_revoked"} else {"device_unpaired"},"enrollment_active":false}),
        )
    }

    /// Unpairs `device_id` for `owner` with no owner browser session.
    /// The store transaction matches [`Self::owner_device_action`] for unpair.
    pub(super) async fn unpair_device_for_operator(
        &self,
        owner: &Principal,
        device_id: &str,
    ) -> Result<(), crate::operator_hooks::EmbedderError> {
        use crate::operator_hooks::EmbedderError;
        if !crate::operator_hooks::device_id_ok(device_id) {
            return Err(EmbedderError::UnknownDevice);
        }
        let device_id = device_id.to_owned();
        let requested = owner.clone();
        let audit = self.owner_audit.clone();
        self.pairing_work(None, move |store, gateway_owner, now| {
            if gateway_owner != requested {
                return Err(PairingError::Denied);
            }
            store.unpair(&gateway_owner, &device_id, now)?;
            if let Some(removed) = store.take_device_removed() {
                audit
                    .pairing(
                        "unpair",
                        &removed.owner,
                        None,
                        Some(&removed.device_id),
                        Some(&removed.public_key_hex),
                        "unpair",
                        Some(false),
                    )
                    .map_err(|_| PairingError::Storage)?;
                for grant in removed.grants {
                    audit
                        .grant_revoke(&grant)
                        .map_err(|_| PairingError::Storage)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(|status| match status {
            StatusCode::FORBIDDEN => EmbedderError::UnknownOwner,
            StatusCode::BAD_REQUEST => EmbedderError::UnknownDevice,
            _ => EmbedderError::Unavailable,
        })
    }

    pub(super) async fn pairing_devices_page(
        &self,
        id: String,
    ) -> Result<Response<String>, StatusCode> {
        let (devices, notifications, alerts) = self
            .pairing_work(
                Some(OwnerGuard {
                    id: id.clone(),
                    csrf: None,
                    fresh: false,
                }),
                |store, owner, _now| {
                    Ok((
                        store.list(&owner)?,
                        store.notifications(&owner)?,
                        store.global_alert_count()?,
                    ))
                },
            )
            .await?;
        let session = self
            .state
            .lock()
            .sessions
            .get(&id, self.clock.now())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let mut body=format!("<h1>Your device keys</h1><p>Paired does not mean connected. Clients need separate live OAuth grants; configured roots and owner approval still restrict tool execution. Unpair removes enrollment but keeps the key reusable. Revoke permanently blocks this key here and requires explicit key rotation.</p><form method=\"post\" action=\"/v1/enroll/mint\">{}<button type=\"submit\">Create pairing code</button></form><p><a href=\"/owner\">Account and password verification</a> · <a href=\"/owner/devices\">Refresh devices</a></p>",hidden("csrf",&session.csrf));
        if !session.fresh(self.clock.now()) {
            body.push_str("<p>Verify your password again from Account before creating a new pairing code.</p>");
        }
        if devices.is_empty() {
            body.push_str("<p>No paired devices.</p>");
        }
        body.push_str("<ul>");
        for device in devices {
            body.push_str(&format!(
                "<li>Paired: {} · {} · enrolled Unix ms {} · {}",
                escape(&device.display_name),
                escape(&device.platform),
                device.enrolled_at,
                escape(&device.device_id)
            ));
            for (action,label,warning) in [("unpair","Unpair device","End enrollment and cancel delegated access; key may pair again with confirmation."),("revoke","Revoke compromised device key","Permanently block this key here; explicit key rotation required. Existing effects are not rolled back.")] {
                body.push_str(&format!("<form method=\"post\" action=\"/v1/devices/{}\">{}{}<label><input type=\"checkbox\" name=\"confirm\" value=\"{}\" required>{}</label><button type=\"submit\">{}</button></form>",action,hidden("csrf",&session.csrf),hidden("device_id",&device.device_id),action,warning,label));
            }
            body.push_str("</li>");
        }
        body.push_str("</ul><h2>In-app security notifications</h2><ul>");
        for event in notifications {
            body.push_str(&format!(
                "<li>{} · {} · Unix ms {}</li>",
                escape(&event.kind),
                escape(&event.device_id),
                event.at
            ));
        }
        body.push_str("</ul>");
        if alerts > 0 {
            body.push_str(&format!("<p>Security alert: global failed pairing-code budget reached. Recorded alerts: {alerts}. Investigate unexpected attempts.</p>"));
        }
        Ok(html(200, &body))
    }
}
pub(super) fn pairing_error(error: PairingError) -> StatusCode {
    match error {
        PairingError::NotFound => StatusCode::NOT_FOUND,
        PairingError::Invalid => StatusCode::BAD_REQUEST,
        PairingError::Denied => StatusCode::FORBIDDEN,
        PairingError::Conflict | PairingError::DefaultDisabled => StatusCode::CONFLICT,
        PairingError::Expired => StatusCode::GONE,
        PairingError::Limited => StatusCode::TOO_MANY_REQUESTS,
        PairingError::Storage => StatusCode::SERVICE_UNAVAILABLE,
    }
}
pub(super) fn json_response(value: &impl serde::Serialize) -> Result<Response<String>, StatusCode> {
    let body = serde_json::to_string(value).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(response(StatusCode::OK, &body, "application/json"))
}

fn admit_version(
    build: Option<&fintether_protocol::daemon_version::DaemonBuild>,
) -> Result<(), StatusCode> {
    let build = build.ok_or(StatusCode::UPGRADE_REQUIRED)?;
    fintether_protocol::daemon_version::DaemonPolicy::standard()
        .admit(build)
        .map_err(|_| StatusCode::UPGRADE_REQUIRED)
}

fn require_active_signer(
    signer: &dyn crate::gateway_signer::GatewaySigner,
    owner: &Principal,
) -> Result<(), PairingError> {
    let keys = signer
        .successor_public_roster(owner)
        .map_err(|_| PairingError::Storage)?;
    if keys.first().is_some_and(|k| k.status == "active") {
        Ok(())
    } else {
        Err(PairingError::Storage)
    }
}

fn record_expired_pairings(
    audit: &super::owner_audit::OwnerAudit,
    store: &mut PairingStore,
) -> Result<(), PairingError> {
    for expired in store.drain_expired_pairings() {
        audit
            .pairing(
                "pairing_expired",
                &expired.owner,
                Some(&expired.enrollment_id),
                None,
                Some(&expired.public_key_hex),
                "cleanup",
                None,
            )
            .map_err(|_| PairingError::Storage)?;
    }
    Ok(())
}

/// Owned handles for pairing store work, usable from spawned hook tasks.
#[derive(Clone)]
pub(super) struct PairingWorker {
    jobs: Arc<Semaphore>,
    store: Arc<Mutex<PairingStore>>,
    state: Arc<Mutex<WebState>>,
    clock: Arc<dyn Clock>,
}
impl PairingWorker {
    pub(super) async fn run<T, F>(
        &self,
        guard: Option<OwnerGuard>,
        work: F,
    ) -> Result<T, StatusCode>
    where
        T: Send + 'static,
        F: FnOnce(&mut PairingStore, Principal, i64) -> Result<T, PairingError> + Send + 'static,
    {
        let permit = self
            .jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let store = self.store.clone();
        let state = self.state.clone();
        let clock = self.clock.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut store = store.lock();
            let now = clock.now();
            let owner = {
                let mut state = state.lock();
                let owner = state.owner.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                if let Some(guard) = guard {
                    let session = state
                        .sessions
                        .get(&guard.id, now)
                        .ok_or(StatusCode::UNAUTHORIZED)?;
                    if session.principal != owner || (guard.fresh && !session.fresh(now)) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    if let Some(csrf) = guard.csrf {
                        if !session::secret_eq(&session.csrf, &csrf) {
                            return Err(StatusCode::FORBIDDEN);
                        }
                    }
                }
                owner
            };
            // Authorization linearizes here after pool/store acquisition, not
            // when queued. Do not hold the async-facing session mutex over IO.
            let now_ms = now
                .checked_mul(1000)
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            work(&mut store, owner, now_ms).map_err(pairing_error)
        })
        .await
        .unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE))
    }
}
