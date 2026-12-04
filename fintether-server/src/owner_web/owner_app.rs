//! Allowlisted owner-app authorization, deliberately separate from MCP grants.
//! All codes/access/nonces are bounded, short-lived and tied to the live local
//! owner sign-in. Restart/rotation/logout loses authority, never recreates it.
mod default_reenable;
use super::*;
use crate::pairing_store::{AuthorizeRequest, TokenRequest};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
const LIMIT: usize = 64;
const CODE_TTL: i64 = 120;
const ACCESS_TTL: i64 = 300;
const NONCE_TTL: i64 = 120;
const SCOPE: &str = "owner.enroll owner.grants";
const APPROVE_SCOPE: &str = "owner.approve";
fn owner_api_scope_ok(scope: &str) -> bool {
    scope == SCOPE || scope == APPROVE_SCOPE
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Allowlist {
    owner_apps: Vec<Registration>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    client_id: String,
    redirect_uris: Vec<String>,
    mcp_client_ids: Vec<String>,
}
#[derive(Clone)]
pub(super) struct Actor {
    session: String,
    pub(super) principal: Principal,
    pub(super) client: String,
}
struct Pending {
    actor: Actor,
    request: AuthorizeRequest,
    issued: i64,
}
struct Code {
    pending: Pending,
    issued: i64,
}
#[derive(Clone)]
pub(super) struct Access {
    pub(super) actor: Actor,
    audience: String,
    issued: i64,
    expires: i64,
    scope: String,
}
struct Nonce {
    actor: Actor,
    issued: i64,
}
#[derive(Default)]
pub(super) struct OwnerApi {
    apps: BTreeMap<String, Registration>,
    pending: HashMap<String, Pending>,
    codes: HashMap<String, Code>,
    access: HashMap<String, Access>,
    nonces: HashMap<String, Nonce>,
    broker: HashMap<(String, String), BrokerReceipt>,
    broker_pending: usize,
    reenable_reviews: HashMap<String, ReenableReview>,
}
struct BrokerSlot<'a>(&'a Mutex<OwnerApi>);
impl Drop for BrokerSlot<'_> {
    fn drop(&mut self) {
        let mut api = self.0.lock();
        api.broker_pending = api.broker_pending.saturating_sub(1);
    }
}
struct BrokerReceipt {
    actor: Actor,
    client: String,
    device: String,
    public_key: String,
    issued: i64,
}
#[derive(Clone)]
struct ReenableReview {
    actor: Actor,
    previous: String,
    proof: BootstrapInput,
    binding: BTreeMap<String, String>,
    window: ReenableWindow,
}
#[derive(Clone, Copy)]
struct ReenableWindow {
    issued: i64,
    expires: i64,
}
struct ReenableContext {
    previous: String,
    csrf: String,
    window: Option<ReenableWindow>,
}
impl ReenableWindow {
    fn live(self, now: i64) -> bool {
        now >= self.issued && now < self.expires
    }
}
impl ReenableReview {
    fn live(&self, now: i64) -> bool {
        self.window.live(now)
    }
}
fn https(s: &str) -> bool {
    s.len() <= 2048
        && url::Url::parse(s).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none()
                && u.query().is_none()
        })
}
fn live(now: i64, issued: i64, ttl: i64) -> bool {
    now >= issued && now < issued.saturating_add(ttl)
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapInput {
    device_public_key_hex: String,
    device_key_proof: String,
    platform: fintether_protocol::pairing::PairPlatform,
    display_name: String,
    mcp_client_id: String,
    scope: Vec<String>,
    grant_mode: String,
}
impl OwnerApi {
    pub(super) fn open(path: &Path) -> anyhow::Result<Self> {
        let mut value = Self::default();
        #[cfg(unix)]
        {
            use std::{
                fs::OpenOptions,
                io::Read,
                os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            };
            let mut f = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(value),
                Err(_) => anyhow::bail!("invalid owner-app allowlist storage"),
            };
            let m = f.metadata()?;
            anyhow::ensure!(
                m.is_file()
                    && m.uid() == unsafe { libc::geteuid() }
                    && m.nlink() == 1
                    && m.permissions().mode() & 0o777 == 0o600,
                "private owner-app allowlist required"
            );
            let mut raw = Vec::new();
            (&mut f).take(65537).read_to_end(&mut raw)?;
            anyhow::ensure!(raw.len() <= 65536, "owner-app allowlist too large");
            let c: Allowlist = serde_json::from_slice(&raw)
                .map_err(|_| anyhow::anyhow!("invalid owner-app allowlist"))?;
            anyhow::ensure!(c.owner_apps.len() <= 16, "owner-app allowlist capacity");
            for a in c.owner_apps {
                anyhow::ensure!(
                    https(&a.client_id)
                        && !a.redirect_uris.is_empty()
                        && a.redirect_uris.len() <= 8
                        && !a.mcp_client_ids.is_empty()
                        && a.mcp_client_ids.len() <= 16
                        && a.redirect_uris.iter().all(|v| https(v))
                        && a.mcp_client_ids.iter().all(|v| https(v)),
                    "invalid owner-app registration"
                );
                let unique = |v: &Vec<String>| {
                    v.iter().collect::<std::collections::BTreeSet<_>>().len() == v.len()
                };
                anyhow::ensure!(
                    unique(&a.redirect_uris) && unique(&a.mcp_client_ids),
                    "ambiguous owner-app registration"
                );
                anyhow::ensure!(
                    value.apps.insert(a.client_id.clone(), a).is_none(),
                    "duplicate owner-app registration"
                );
            }
        }
        #[cfg(not(unix))]
        anyhow::ensure!(
            !path.exists(),
            "owner-app allowlist unsupported on this platform"
        );
        Ok(value)
    }
    fn prune(&mut self, now: i64) {
        self.pending.retain(|_, v| live(now, v.issued, CODE_TTL));
        self.codes.retain(|_, v| live(now, v.issued, CODE_TTL));
        self.access
            .retain(|_, v| now >= v.issued && now < v.expires);
        self.nonces.retain(|_, v| live(now, v.issued, NONCE_TTL));
        self.broker.retain(|_, v| live(now, v.issued, ACCESS_TTL));
        self.reenable_reviews.retain(|_, v| v.live(now));
    }
}
fn error(status: StatusCode, kind: &str) -> Response<String> {
    response(
        status,
        &serde_json::json!({"error":kind}).to_string(),
        "application/json",
    )
}
impl OwnerApp {
    fn owner_api_session(&self, id: &str) -> Result<Session, StatusCode> {
        let mut state = self.state.lock();
        let s = state
            .sessions
            .get(id, self.clock.now())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if !s.fresh(self.clock.now()) || state.owner.as_ref() != Some(&s.principal) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(s)
    }
    pub(super) fn owner_app_authorize(
        &self,
        req: &Request<String>,
        r: AuthorizeRequest,
    ) -> Result<Response<String>, StatusCode> {
        let id = cookie_value(req, OWNER_COOKIE)?.ok_or(StatusCode::UNAUTHORIZED)?;
        let s = self.owner_api_session(&id)?;
        let now = self.clock.now();
        let mut api = self.owner_api.lock();
        api.prune(now);
        let app = api.apps.get(&r.client_id).ok_or(StatusCode::UNAUTHORIZED)?;
        let challenge = URL_SAFE_NO_PAD
            .decode(&r.code_challenge)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if r.resource != format!("{}/v1", self.origin)
            || !owner_api_scope_ok(&r.scope)
            || r.response_type != "code"
            || r.code_challenge_method != "S256"
            || challenge.len() != 32
            || URL_SAFE_NO_PAD.encode(&challenge) != r.code_challenge
            || !app.redirect_uris.contains(&r.redirect_uri)
            || r.state.len() < 16
            || r.state.len() > 256
            || !r.state.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        if api.pending.len() >= LIMIT {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let key = session::random_token();
        let copy = if r.scope == APPROVE_SCOPE {
            "Owner API only: owner.approve. This short-lived token is approval authority for this owner, not enrollment, grant, or MCP access. Only authorize an app you operate and trust."
        } else {
            "Owner API only: owner.enroll owner.grants. This is privileged owner enrollment/grant authority, not MCP access or approval authority. Only authorize an app you operate and trust. Defaults require an already enrolled live admitted device and fresh key proof; disabled defaults cannot be re-enabled by this consent."
        };
        let body=format!("<h1>Authorize trusted owner app?</h1><p>{}</p><p>{}</p><form method=\"post\" action=\"/oauth/owner-consent\">{}{}<button name=\"decision\" value=\"deny\">Deny</button><button name=\"decision\" value=\"approve\">Authorize owner app</button></form>",escape(&r.client_id),copy,hidden("csrf",&s.csrf),hidden("request_id",&key));
        let redirect_uri = r.redirect_uri.clone();
        api.pending.insert(
            key,
            Pending {
                actor: Actor {
                    session: id,
                    principal: s.principal,
                    client: r.client_id.clone(),
                },
                request: r,
                issued: now,
            },
        );
        Ok(html_allowing_redirect(200, &body, Some(&redirect_uri)))
    }
    pub(super) fn owner_app_consent(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        let id = cookie_value(&req, OWNER_COOKIE)?.ok_or(StatusCode::UNAUTHORIZED)?;
        let s = self.owner_api_session(&id)?;
        let f = form(&req, &["csrf", "request_id", "decision"])?;
        if !session::secret_eq(&s.csrf, &f["csrf"]) {
            return Err(StatusCode::FORBIDDEN);
        }
        let now = self.clock.now();
        let mut api = self.owner_api.lock();
        api.prune(now);
        let p = api
            .pending
            .get(&f["request_id"])
            .ok_or(StatusCode::BAD_REQUEST)?;
        if p.actor.session != id || p.actor.principal != s.principal {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !matches!(f["decision"].as_str(), "approve" | "deny") {
            return Err(StatusCode::BAD_REQUEST);
        }
        if f["decision"] == "approve" && api.codes.len() >= LIMIT {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let p = api
            .pending
            .remove(&f["request_id"])
            .ok_or(StatusCode::BAD_REQUEST)?;
        let redirect_uri = p.request.redirect_uri.clone();
        self.owner_audit
            .owner_app(
                "owner_app_consent",
                &p.actor.principal,
                &p.actor.client,
                &f["decision"],
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let mut redirect = url::Url::parse(&p.request.redirect_uri)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        redirect
            .query_pairs_mut()
            .append_pair("state", &p.request.state)
            .append_pair("iss", &self.origin);
        if f["decision"] == "approve" {
            let code = session::random_token();
            redirect.query_pairs_mut().append_pair("code", &code);
            api.codes.insert(
                code,
                Code {
                    pending: p,
                    issued: now,
                },
            );
        } else {
            redirect
                .query_pairs_mut()
                .append_pair("error", "access_denied");
        }
        see_other_client(redirect.as_str(), &redirect_uri)
    }
    pub(super) fn owner_app_token(&self, r: TokenRequest) -> Result<Response<String>, StatusCode> {
        let TokenRequest::Code {
            client_id,
            resource,
            code,
            verifier,
            redirect_uri,
        } = r
        else {
            return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
        };
        let now = self.clock.now();
        // Consuming before verification prevents guessing/replay; any failure is
        // terminal for this code. No refresh or MCP/device credentials issued.
        let c = {
            let mut api = self.owner_api.lock();
            api.prune(now);
            api.codes.remove(&code)
        };
        let Some(c) = c else {
            return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
        };
        let s = match self.owner_api_session(&c.pending.actor.session) {
            Ok(s) => s,
            Err(_) => return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant")),
        };
        let mut api = self.owner_api.lock();
        if s.principal != c.pending.actor.principal
            || !api.apps.contains_key(&client_id)
            || client_id != c.pending.actor.client
            || resource != format!("{}/v1", self.origin)
            || redirect_uri != c.pending.request.redirect_uri
            || !(43..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            || !session::secret_eq(
                &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                &c.pending.request.code_challenge,
            )
        {
            return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
        }
        if api.access.len() >= LIMIT {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let expires = now
            .saturating_add(ACCESS_TTL)
            .min(s.expires)
            .min(s.auth_time.saturating_add(900));
        if expires <= now {
            return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
        }
        self.owner_audit
            .owner_app("owner_app_token", &s.principal, &client_id, "issued")
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let access = session::random_token();
        api.access.insert(
            access.clone(),
            Access {
                actor: c.pending.actor,
                audience: resource.clone(),
                issued: now,
                expires,
                scope: c.pending.request.scope.clone(),
            },
        );
        super::pairing::json_response(
            &serde_json::json!({"access_token":access,"token_type":"Bearer","scope":c.pending.request.scope,"resource":resource,"expires_in":expires-now}),
        )
    }
    fn owner_api_actor(&self, req: &Request<String>) -> Result<Actor, StatusCode> {
        if req.headers().contains_key("cookie") {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let b = one_header(req, "authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now = self.clock.now();
        let actor = {
            let mut api = self.owner_api.lock();
            api.prune(now);
            let a = api.access.get(b).ok_or(StatusCode::UNAUTHORIZED)?;
            if a.audience != format!("{}/v1", self.origin)
                || !api.apps.contains_key(&a.actor.client)
            {
                return Err(StatusCode::UNAUTHORIZED);
            }
            a.actor.clone()
        };
        let s = self.owner_api_session(&actor.session)?;
        if s.principal != actor.principal {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(actor)
    }
    pub(super) fn owner_api_access(&self, req: &Request<String>) -> Result<Access, StatusCode> {
        if req.headers().contains_key("cookie") {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let b = one_header(req, "authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now = self.clock.now();
        let access = {
            let mut api = self.owner_api.lock();
            api.prune(now);
            let a = api.access.get(b).ok_or(StatusCode::UNAUTHORIZED)?;
            if a.audience != format!("{}/v1", self.origin)
                || !api.apps.contains_key(&a.actor.client)
            {
                return Err(StatusCode::UNAUTHORIZED);
            }
            a.clone()
        };
        // Session must still exist and match. Approval freshness is the
        // assertion's auth_time, not session.fresh().
        let s = self
            .state
            .lock()
            .sessions
            .get(&access.actor.session, now)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if s.principal != access.actor.principal {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(access)
    }
    pub(super) fn owner_approve_access(&self, req: &Request<String>) -> Result<Access, StatusCode> {
        let access = self.owner_api_access(req)?;
        if access.scope != APPROVE_SCOPE {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(access)
    }
    pub(super) async fn default_broker_authorize(
        &self,
        id: String,
        grant_id: String,
        request: AuthorizeRequest,
    ) -> Result<Response<String>, StatusCode> {
        let _fresh = self.owner_api_session(&id)?;
        let receipt = {
            let mut api = self.owner_api.lock();
            api.prune(self.clock.now());
            let r = api
                .broker
                .get(&(id.clone(), grant_id.clone()))
                .ok_or(StatusCode::FORBIDDEN)?;
            if r.client != request.client_id
                || !api
                    .apps
                    .get(&r.actor.client)
                    .is_some_and(|a| a.mcp_client_ids.contains(&request.client_id))
            {
                return Err(StatusCode::FORBIDDEN);
            }
            api.broker
                .remove(&(id.clone(), grant_id.clone()))
                .ok_or(StatusCode::FORBIDDEN)?
        };
        let devices = self.default_devices.clone();
        let policy = self.daemon_policy.clone();
        let key = self.signer.signing_key_id().to_string();
        let audit = self.owner_audit.clone();
        let location = self
            .pairing_work(
                Some(super::pairing::OwnerGuard {
                    id,
                    csrf: None,
                    fresh: true,
                }),
                move |store, owner, now| {
                    if owner != receipt.actor.principal {
                        return Err(crate::pairing_store::PairingError::Denied);
                    }
                    let devices = devices.lock();
                    let a = devices
                        .get(&receipt.device)
                        .ok_or(crate::pairing_store::PairingError::Denied)?;
                    if a.owner != owner
                        || a.public_key_hex != receipt.public_key
                        || a.gateway_signing_key_id != key
                        || policy.lock().admit(&a.build).is_err()
                    {
                        return Err(crate::pairing_store::PairingError::Denied);
                    }
                    audit
                        .owner_app(
                            "default_broker_attempt",
                            &owner,
                            &receipt.actor.client,
                            "code_issue",
                        )
                        .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                    store.broker_default_code(&owner, request, &grant_id, a, now)
                },
            )
            .await?;
        let mut reply = response(StatusCode::SEE_OTHER, "", "text/plain");
        reply.headers_mut().insert(
            "location",
            location
                .parse()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        Ok(reply)
    }
    pub(super) fn owner_api_challenge(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let actor = self.owner_api_actor(&req)?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Empty {}
        let _: Empty = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let now = self.clock.now();
        let mut api = self.owner_api.lock();
        api.prune(now);
        if api.nonces.len() >= LIMIT {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        self.owner_audit
            .owner_app(
                "owner_app_challenge",
                &actor.principal,
                &actor.client,
                "issued",
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let nonce = session::random_token();
        api.nonces
            .insert(nonce.clone(), Nonce { actor, issued: now });
        super::pairing::json_response(
            &serde_json::json!({"nonce":nonce,"expires_at":now.saturating_add(NONCE_TTL).saturating_mul(1000),"expires_in":NONCE_TTL}),
        )
    }
    pub(super) async fn owner_api_direct(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Direct {
            proof: BootstrapInput,
            daemon: fintether_protocol::daemon_version::DaemonBuild,
        }
        let actor = self.owner_api_actor(&req)?;
        let r: Direct = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        self.daemon_policy
            .lock()
            .admit(&r.daemon)
            .map_err(|_| StatusCode::UPGRADE_REQUIRED)?;
        self.consume_bootstrap_proof(&actor, &r.proof)?;
        let expected = actor.principal;
        let policy = self.daemon_policy.clone();
        let audit = self.owner_audit.clone();
        let result = self
            .pairing_work(
                Some(super::pairing::OwnerGuard {
                    id: actor.session,
                    csrf: None,
                    fresh: true,
                }),
                move |store, owner, now| {
                    if owner != expected {
                        return Err(crate::pairing_store::PairingError::Denied);
                    }
                    policy
                        .lock()
                        .admit(&r.daemon)
                        .map_err(|_| crate::pairing_store::PairingError::Denied)?;
                    audit
                        .owner_app(
                            "owner_direct_enroll_attempt",
                            &owner,
                            &actor.client,
                            "direct",
                        )
                        .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                    store.direct_enroll(
                        &owner,
                        &r.proof.device_public_key_hex,
                        r.proof.platform,
                        &r.proof.display_name,
                        now,
                    )
                },
            )
            .await?;
        super::pairing::json_response(
            &serde_json::json!({"device_id":result.device.device_id,"device_token":result.device_token,"gateway_public_key":self.signer.public_key_hex(),"owner":result.device.owner,"enrolled_at":result.device.enrolled_at}),
        )
    }
    pub(super) async fn owner_api_bootstrap(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let actor = self.owner_api_actor(&req)?;
        let r: BootstrapInput =
            serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        self.consume_bootstrap_proof(&actor, &r)?;
        self.apply_default(actor, r, None).await
    }
    pub(super) async fn owner_default_reenable(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        if req.method() != "POST" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let id = cookie_value(&req, OWNER_COOKIE)?.ok_or(StatusCode::UNAUTHORIZED)?;
        let session = self.owner_api_session(&id)?;
        let csrf = one_header(&req, "x-csrf-token").ok_or(StatusCode::FORBIDDEN)?;
        if !session::secret_eq(csrf, &session.csrf) {
            return Err(StatusCode::FORBIDDEN);
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            grant_id: String,
            confirm: String,
            proof: BootstrapInput,
        }
        let r: Input = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        if r.confirm != "reenable_default" || ulid::Ulid::from_string(&r.grant_id).is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let raw = r
            .proof
            .device_key_proof
            .split_once('.')
            .and_then(|(v, _)| URL_SAFE_NO_PAD.decode(v).ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let untrusted: fintether_protocol::pairing::KeyProofPayload =
            serde_json::from_slice(&raw).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let nonce = untrusted
            .binding
            .get("nonce")
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let actor = self
            .owner_api
            .lock()
            .nonces
            .get(nonce)
            .ok_or(StatusCode::UNAUTHORIZED)?
            .actor
            .clone();
        if actor.session != id || actor.principal != session.principal {
            return Err(StatusCode::UNAUTHORIZED);
        }
        self.consume_bootstrap_proof(&actor, &r.proof)?;
        self.apply_default(
            actor,
            r.proof,
            Some(ReenableContext {
                previous: r.grant_id,
                csrf: csrf.into(),
                window: None,
            }),
        )
        .await
    }
    async fn apply_default(
        &self,
        actor: Actor,
        r: BootstrapInput,
        reenable: Option<ReenableContext>,
    ) -> Result<Response<String>, StatusCode> {
        let receipt_actor = actor.clone();
        let receipt_client = r.mcp_client_id.clone();
        let receipt_key = r.device_public_key_hex.clone();
        {
            let mut api = self.owner_api.lock();
            api.prune(self.clock.now());
            if api.broker.len() + api.broker_pending >= LIMIT {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            api.broker_pending += 1;
        }
        let _broker_slot = BrokerSlot(&self.owner_api);
        let devices = self.default_devices.clone();
        let policy = self.daemon_policy.clone();
        let signer = self.signer.clone();
        let owner_expected = actor.principal.clone();
        let audit = self.owner_audit.clone();
        let app_client = actor.client.clone();
        let csrf = reenable.as_ref().map(|r| r.csrf.clone());
        let clock = self.clock.clone();
        let grant = self
            .pairing_work(
                Some(super::pairing::OwnerGuard {
                    id: actor.session,
                    csrf,
                    fresh: true,
                }),
                move |store, owner, now| {
                    if owner != owner_expected {
                        return Err(crate::pairing_store::PairingError::Denied);
                    }
                    if reenable
                        .as_ref()
                        .and_then(|r| r.window)
                        .is_some_and(|w| !w.live(clock.now()))
                    {
                        return Err(crate::pairing_store::PairingError::Expired);
                    }
                    let devices = devices.lock();
                    let a = devices
                        .values()
                        .find(|a| a.public_key_hex == r.device_public_key_hex && a.owner == owner)
                        .ok_or(crate::pairing_store::PairingError::Denied)?;
                    if a.gateway_signing_key_id != signer.signing_key_id()
                        || policy.lock().admit(&a.build).is_err()
                    {
                        return Err(crate::pairing_store::PairingError::Denied);
                    }
                    // Fail-closed audit admission precedes the atomic DB transaction;
                    // durable default_grant_events is its committed-effect oracle.
                    audit
                        .owner_app(
                            "default_grant_attempt",
                            &owner,
                            &app_client,
                            if reenable.is_some() {
                                "explicit_reenable"
                            } else {
                                "bootstrap"
                            },
                        )
                        .map_err(|_| crate::pairing_store::PairingError::Storage)?;
                    match reenable {
                        Some(context) => store.reenable_default(
                            &owner,
                            &r.mcp_client_id,
                            a,
                            r.scope,
                            &context.previous,
                            now,
                        ),
                        None => store.bootstrap_default(&owner, &r.mcp_client_id, a, r.scope, now),
                    }
                },
            )
            .await;
        match grant {
            Ok(g) => {
                self.owner_api.lock().broker.insert(
                    (receipt_actor.session.clone(), g.grant_id.clone()),
                    BrokerReceipt {
                        actor: receipt_actor,
                        client: receipt_client,
                        device: g.device_ids[0].clone(),
                        public_key: receipt_key,
                        issued: self.clock.now(),
                    },
                );
                super::pairing::json_response(
                    &serde_json::json!({"device_id":g.device_ids[0],"grant_id":g.grant_id,"scope":g.scope,"mcp_client_id":g.client_id,"grant_state":"active","grant_kind":g.grant_kind}),
                )
            }
            Err(StatusCode::CONFLICT) => Ok(error(StatusCode::CONFLICT, "default_grant_disabled")),
            Err(e) => Err(e),
        }
    }
    fn consume_bootstrap_proof(&self, actor: &Actor, r: &BootstrapInput) -> Result<(), StatusCode> {
        use fintether_protocol::pairing::{verify_key_proof, KeyProofPayload, KeyProofPurpose};

        let _platform = r.platform;
        let mut scope = r.scope.clone();
        scope.sort();
        if r.grant_mode != "current_device_default"
            || r.display_name.is_empty()
            || r.display_name.len() > 64
            || !r
                .display_name
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
            || scope.is_empty()
            || scope.len() > 32
            || scope.windows(2).any(|w| w[0] == w[1])
            || scope.iter().any(|v| {
                v.is_empty()
                    || v.len() > 64
                    || !v.as_bytes()[0].is_ascii_alphabetic()
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            })
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        if r.device_key_proof.len() > 4096 {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let raw = r
            .device_key_proof
            .split_once('.')
            .and_then(|(v, _)| URL_SAFE_NO_PAD.decode(v).ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let untrusted: KeyProofPayload =
            serde_json::from_slice(&raw).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let nonce = untrusted
            .binding
            .get("nonce")
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now = self.clock.now();
        let mut api = self.owner_api.lock();
        api.prune(now);
        let app = api
            .apps
            .get(&actor.client)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if !app.mcp_client_ids.contains(&r.mcp_client_id) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let n = api.nonces.get(nonce).ok_or(StatusCode::UNAUTHORIZED)?;
        if n.actor.session != actor.session
            || n.actor.client != actor.client
            || n.actor.principal != actor.principal
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        // This nonce is an attempt fence, not authorization or a grant. Same
        // actor's malformed signature burns it; another context cannot burn it.
        api.nonces.remove(nonce).ok_or(StatusCode::UNAUTHORIZED)?;
        let binding = BTreeMap::from([
            ("nonce".into(), nonce.clone()),
            ("tenant_id".into(), actor.principal.tenant_id.clone()),
            ("issuer".into(), actor.principal.issuer.clone()),
            ("subject".into(), actor.principal.subject.clone()),
            ("mcp_client_id".into(), r.mcp_client_id.clone()),
            ("grant_mode".into(), r.grant_mode.clone()),
        ]);
        verify_key_proof(
            &r.device_key_proof,
            KeyProofPurpose::Bootstrap,
            &self.origin,
            &r.device_public_key_hex,
            &binding,
            now.checked_mul(1000)
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
        self.owner_audit
            .owner_app(
                "owner_bootstrap_proof",
                &actor.principal,
                &actor.client,
                "verified",
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(())
    }
}

#[cfg(test)]
impl OwnerApp {
    /// Test-only: insert an owner-API bearer bound to a chosen Principal.
    pub(crate) fn test_put_owner_access(
        &self,
        token: &str,
        session: String,
        principal: Principal,
        client: String,
        now: i64,
    ) {
        self.owner_api.lock().access.insert(
            token.to_string(),
            Access {
                actor: Actor {
                    session,
                    principal,
                    client,
                },
                audience: format!("{}/v1", self.origin),
                issued: now,
                expires: now.saturating_add(3_600),
                scope: SCOPE.to_string(),
            },
        );
    }
    pub(crate) fn test_register_owner_app(&self, client_id: &str, redirect: &str, mcp: &str) {
        self.owner_api.lock().apps.insert(
            client_id.to_string(),
            Registration {
                client_id: client_id.into(),
                redirect_uris: vec![redirect.into()],
                mcp_client_ids: vec![mcp.into()],
            },
        );
    }
    pub(crate) fn test_put_owner_approve_access(
        &self,
        token: &str,
        session: String,
        principal: Principal,
        client: String,
        now: i64,
    ) {
        self.owner_api.lock().access.insert(
            token.to_string(),
            Access {
                actor: Actor {
                    session,
                    principal,
                    client,
                },
                audience: format!("{}/v1", self.origin),
                issued: now,
                expires: now.saturating_add(3_600),
                scope: APPROVE_SCOPE.to_string(),
            },
        );
    }
    pub(super) fn test_set_approver(
        &self,
        identity: std::sync::Arc<super::approver_identity::ApproverIdentity>,
    ) {
        *self.approver.lock() = Some(identity);
    }
}
