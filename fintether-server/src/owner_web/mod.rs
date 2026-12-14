//! Protected personal owner service. Legacy admin and MCP bearer authentication
//! is deliberately not mounted here. No password or request body is logged.
#[cfg(test)]
mod a17_wire_fault;
mod approvals;
mod approver_identity;
mod device_ws;
mod diagnostics;
mod environments;
mod gateway_keys;
mod grants;
mod hooks;
mod live_sockets;
mod mcp_adapter;
mod mcp_workspace_roots;
mod oauth;
mod operator_plane;
mod owner_app;
mod owner_audit;
mod pairing;
pub(crate) mod routes;
mod session;
mod signed_read;
mod standard_access;
mod target_provenance;
mod throttle;
mod transport;
mod workspace;
pub use transport::{ensure_owner_setup_bind, run, run_with_operator};

use crate::gateway_signer::{FileGatewaySigner, GatewaySigner};
use crate::local_owner::{LocalOwnerError, LocalOwnerStore};
use crate::pairing_store::PairingStore;
use fintether_protocol::Principal;
use hyper::{Request, Response, StatusCode};
use parking_lot::Mutex;
use session::{ChallengeKind, Session, Sessions, SESSION_TTL};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

const OWNER_COOKIE: &str = "__Host-ft_owner";
const LOGIN_COOKIE: &str = "__Host-ft_login";
const BODY_LIMIT: usize = 4096;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Context {
    Setup,
    PublicTls,
}

/// Production Docker entrypoint sets `FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND=1` when
/// published host loopback cannot preserve a loopback TCP peer (Docker Desktop DNAT).
fn container_setup_confirms_non_loopback_peer() -> bool {
    std::env::var("FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND")
        .ok()
        .is_some_and(|v| v == "1")
}

fn setup_denies_non_loopback_peer(peer: SocketAddr) -> bool {
    !peer.ip().is_loopback() && !container_setup_confirms_non_loopback_peer()
}

#[cfg(test)]
fn setup_denies_non_loopback_peer_with_confirm(peer: SocketAddr, confirm: Option<&str>) -> bool {
    !peer.ip().is_loopback() && !matches!(confirm, Some("1"))
}

trait Clock: Send + Sync {
    fn now(&self) -> i64;
    fn now_ms(&self) -> i64 {
        self.now().saturating_mul(1000)
    }
}
struct SystemClock;
impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
    fn now(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}
#[derive(Default)]
struct WebState {
    owner: Option<Principal>,
    sessions: Sessions,
    /// Owner password sign-in and password-gated operator hooks.
    limits: throttle::Limits,
    /// Gateway `POST /v1/diagnostics/device` only; isolated from sign-in throttling.
    diagnostics_limits: throttle::Limits,
}

/// Server-side state with a fixed-size password worker admission pool. This is
/// OAuth public-client issuer is separate from owner sessions. Recreating this
/// app invalidates browser sessions, not durable OAuth state.
pub struct OwnerApp {
    store: Arc<Mutex<LocalOwnerStore>>,
    state: Arc<Mutex<WebState>>,
    jobs: Arc<Semaphore>,
    pairing_store: Arc<Mutex<PairingStore>>,
    pairing_jobs: Arc<Semaphore>,
    diagnostics_jobs: Arc<Semaphore>,
    live_devices: Arc<Mutex<std::collections::HashSet<String>>>,
    live_device_context: target_provenance::LiveDeviceContexts,
    read_channels: signed_read::Channels,
    read_jobs: Arc<Semaphore>,
    environment_channels: environments::Channels,
    environment_jobs: Arc<Semaphore>,
    daemon_policy: Arc<Mutex<fintether_protocol::daemon_version::DaemonPolicy>>,
    signer: Arc<dyn GatewaySigner>,
    origin: String,
    host: String,
    setup_origin: String,
    setup_host: String,
    clock: Arc<dyn Clock>,
    cimd: Arc<crate::oauth_cimd::CimdResolver>,
    owner_audit: Arc<owner_audit::OwnerAudit>,
    owner_api: Mutex<owner_app::OwnerApi>,
    approver: Mutex<Option<Arc<approver_identity::ApproverIdentity>>>,
    default_devices: Arc<Mutex<HashMap<String, crate::pairing_store::DefaultAdmission>>>,
    hooks: Mutex<Option<Arc<crate::operator_hooks::OperatorHooks>>>,
    hook_jobs: Arc<Semaphore>,
    hook_timeout_ms: std::sync::atomic::AtomicU64,
    standard_live: Arc<Mutex<standard_access::StandardLive>>,
    live_sockets: Arc<Mutex<live_sockets::LiveSockets>>,
}
enum PasswordWork {
    Provision(String, String),
    Verify(String),
}

impl OwnerApp {
    fn open(path: impl AsRef<Path>, origin: &str, setup_origin: &str) -> anyhow::Result<Self> {
        Self::open_with_clock(path, origin, setup_origin, Arc::new(SystemClock))
    }
    /// Entry point with a custom signer that replaces the Standard file signer.
    pub fn open_with_signer(
        path: impl AsRef<Path>,
        origin: &str,
        setup_origin: &str,
        signer: Arc<dyn crate::gateway_signer::GatewaySigner>,
    ) -> anyhow::Result<Self> {
        Self::open_inner(
            path,
            origin,
            setup_origin,
            Arc::new(SystemClock),
            Some(signer),
        )
    }
    pub fn install_operator_hooks(&self, hooks: Arc<crate::operator_hooks::OperatorHooks>) {
        *self.hooks.lock() = Some(hooks);
    }
    fn open_with_clock(
        path: impl AsRef<Path>,
        origin: &str,
        setup_origin: &str,
        clock: Arc<dyn Clock>,
    ) -> anyhow::Result<Self> {
        Self::open_inner(path, origin, setup_origin, clock, None)
    }
    fn open_inner(
        path: impl AsRef<Path>,
        origin: &str,
        setup_origin: &str,
        clock: Arc<dyn Clock>,
        signer_override: Option<Arc<dyn crate::gateway_signer::GatewaySigner>>,
    ) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let store = LocalOwnerStore::open(path, origin)?;
        let url = url::Url::parse(origin)?;
        let origin = url.origin().ascii_serialization();
        let host = url[url::Position::BeforeHost..url::Position::AfterPort].to_string();
        let setup_url = url::Url::parse(setup_origin)?;
        anyhow::ensure!(
            setup_url.scheme() == "http"
                && setup_url.path() == "/"
                && setup_url.query().is_none()
                && setup_url.fragment().is_none()
                && setup_url.username().is_empty()
                && setup_url.password().is_none()
                && match setup_url.host() {
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    _ => false,
                },
            "setup origin must be a loopback HTTP origin"
        );
        let owner = store.principal()?;
        let pairing_store = PairingStore::open(path, &origin)?;
        let signer = if let Some(signer) = signer_override {
            signer
        } else {
            let file = FileGatewaySigner::open(path.with_file_name("gateway-signing.key"))?;
            if let Some(owner) = owner.as_ref() {
                file.successor_public_roster(owner)?;
            }
            Arc::new(file)
        };
        Ok(Self {
            owner_api: Mutex::new(owner_app::OwnerApi::open(
                &path.with_file_name("owner-apps.json"),
            )?),
            store: Arc::new(Mutex::new(store)),
            state: Arc::new(Mutex::new(WebState {
                owner,
                ..WebState::default()
            })),
            jobs: Arc::new(Semaphore::new(2)),
            pairing_store: Arc::new(Mutex::new(pairing_store)),
            pairing_jobs: Arc::new(Semaphore::new(2)),
            diagnostics_jobs: Arc::new(Semaphore::new(2)),
            default_devices: Arc::new(Mutex::new(HashMap::new())),
            live_devices: Arc::new(Mutex::new(std::collections::HashSet::new())),
            live_device_context: Arc::new(Mutex::new(std::collections::HashMap::new())),
            read_channels: Arc::new(Mutex::new(std::collections::HashMap::new())),
            read_jobs: Arc::new(Semaphore::new(16)),
            environment_channels: Arc::new(Mutex::new(HashMap::new())),
            environment_jobs: Arc::new(Semaphore::new(16)),
            daemon_policy: Arc::new(Mutex::new(
                fintether_protocol::daemon_version::DaemonPolicy::new(
                    "0.1.0",
                    vec!["0.1.0".into()],
                    vec![
                        "owner_bound_wss_v1".into(),
                        "signed_session_control_v1".into(),
                    ],
                )?,
            )),
            signer,
            origin,
            host,
            setup_origin: setup_url.origin().ascii_serialization(),
            setup_host: setup_url[url::Position::BeforeHost..url::Position::AfterPort].to_string(),
            clock,
            cimd: Arc::new(crate::oauth_cimd::CimdResolver::new()),
            owner_audit: Arc::new(owner_audit::OwnerAudit::open(
                &path.with_file_name("owner-audit.jsonl"),
            )?),
            approver: Mutex::new(approver_identity::load(
                &path.with_file_name("integrator-oidc.json"),
            )?),
            hooks: Mutex::new(None),
            hook_jobs: Arc::new(Semaphore::new(crate::operator_hooks::HOOK_TASK_LIMIT)),
            hook_timeout_ms: std::sync::atomic::AtomicU64::new(
                crate::operator_hooks::HOOK_TIMEOUT.as_millis() as u64,
            ),
            standard_live: Arc::new(Mutex::new(standard_access::StandardLive::default())),
            live_sockets: Arc::new(Mutex::new(live_sockets::LiveSockets::default())),
        })
    }

    /// Ends a live device websocket in this process. Enrollment is unchanged.
    /// Returns whether an owner-path or Standard-path socket was signaled.
    pub fn close_live_device_socket(
        &self,
        device_id: &str,
        reason: crate::operator_hooks::LiveSocketClose,
    ) -> bool {
        if !crate::operator_hooks::device_id_ok(device_id) {
            return false;
        }
        let owner = self.live_sockets.lock().close(device_id, reason);
        let standard = self.standard_live.lock().close_live(device_id, reason);
        owner || standard
    }
    async fn route(
        &self,
        context: Context,
        peer: SocketAddr,
        req: Request<String>,
    ) -> Response<String> {
        self.route_diagnosed(context, peer, req).await.0
    }
    /// Routes one request and returns the stable refusal reason code, if any.
    /// Every refusal is logged once, secret-safe, under `REFUSAL_LOG_TARGET`.
    async fn route_diagnosed(
        &self,
        context: Context,
        peer: SocketAddr,
        req: Request<String>,
    ) -> (Response<String>, Option<&'static str>) {
        let (origin, host) = if context == Context::Setup {
            (&self.setup_origin, &self.setup_host)
        } else {
            (&self.origin, &self.host)
        };
        let facts = RequestFacts::capture(&req, context, origin, host);
        let diag = Diag::default();
        match self.route_inner(context, peer, req, &diag).await {
            Ok(response) => {
                if facts.method == "POST" && facts.path == "/owner/login" {
                    tracing::info!(
                        target: REFUSAL_LOG_TARGET,
                        "owner_login_accepted status={}",
                        response.status().as_u16()
                    );
                }
                (response, None)
            }
            Err(status) => {
                let reason = diag.reason();
                tracing::warn!(target: REFUSAL_LOG_TARGET, "{}", facts.line(reason, status, &diag));
                let body = if status == StatusCode::UPGRADE_REQUIRED {
                    response(
                        StatusCode::UPGRADE_REQUIRED,
                        "{\"error\":\"upgrade_required\"}",
                        "application/json",
                    )
                } else {
                    response(
                        status,
                        "Request refused. Reload the page and try again.",
                        "text/plain; charset=utf-8",
                    )
                };
                (body, Some(reason))
            }
        }
    }
    async fn route_inner(
        &self,
        context: Context,
        peer: SocketAddr,
        req: Request<String>,
        diag: &Diag,
    ) -> Result<Response<String>, StatusCode> {
        let now = self.clock.now();
        // One snapshot per request; installs after this point do not affect it.
        let hooks = self.hooks.lock().clone();
        let mount = hooks
            .as_ref()
            .and_then(|h| h.owner_routes.as_ref())
            .filter(|m| context == Context::PublicTls && req.uri().path().starts_with(m.prefix()))
            .cloned();
        let device_pairing = context == Context::PublicTls
            && req.method() == "POST"
            && matches!(
                req.uri().path(),
                "/v1/enroll" | "/v1/enroll/confirm" | "/v1/enroll/cancel"
            );
        let standard_json = context == Context::PublicTls
            && req.method() == "POST"
            && standard_access::is_post_path(req.uri().path());
        let standard_bearer = standard_json
            && matches!(
                req.uri().path(),
                "/v1/device-binding-codes" | "/v1/device-binds/revoke"
            );
        let approval_decision_json = req.uri().path().starts_with("/v1/approvals/")
            && req.uri().path().ends_with("/decision");
        let mint_json = context == Context::PublicTls
            && req.method() == "POST"
            && (matches!(
                req.uri().path(),
                "/v1/enroll/mint"
                    | "/v1/grants"
                    | "/v1/grants/revoke"
                    | "/v1/grants/default/reenable"
                    | "/v1/oauth/clients"
                    | "/v1/devices/unpair"
                    | "/v1/devices/revoke"
                    | "/v1/gateway-keys/prepare"
                    | "/v1/gateway-keys/activate"
            ) || approval_decision_json)
            && one_header(&req, "content-type") == Some("application/json");
        let (origin, host) = if context == Context::Setup {
            (&self.setup_origin, &self.setup_host)
        } else {
            (&self.origin, &self.host)
        };
        if context == Context::Setup && setup_denies_non_loopback_peer(peer) {
            return Err(diag.deny(StatusCode::FORBIDDEN, "setup_non_loopback_peer"));
        }
        let owner_api_machine = context == Context::PublicTls
            && req.method() == "POST"
            && matches!(
                req.uri().path(),
                "/v1/devices/challenge"
                    | "/v1/integrations/bootstrap"
                    | "/v1/enroll/direct"
                    | "/v1/grants/default/reenable/request"
            );
        let oauth_machine = context == Context::PublicTls
            && matches!(
                req.uri().path(),
                "/oauth/token" | "/mcp" | "/v1/diagnostics/connection"
            );
        let device_diagnostics = context == Context::PublicTls
            && req.method() == "POST"
            && req.uri().path() == "/v1/diagnostics/device";
        let oauth_authorize = context == Context::PublicTls
            && req.method() == "GET"
            && req.uri().path() == "/oauth/authorize";
        let approval_integrator = context == Context::PublicTls
            && req.method() == "POST"
            && approval_decision_json
            && mint_json
            && req.headers().contains_key("authorization");
        if req.headers().contains_key("authorization")
            && !((oauth_machine
                && matches!(req.uri().path(), "/mcp" | "/v1/diagnostics/connection"))
                || device_diagnostics
                || owner_api_machine
                || approval_integrator
                || standard_bearer)
        {
            return Err(diag.deny(StatusCode::UNAUTHORIZED, "authorization_header_forbidden"));
        }
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ] {
            if req.headers().contains_key(name) {
                return Err(diag.deny(StatusCode::FORBIDDEN, "forwarded_header_forbidden"));
            }
        }
        if one_header(&req, "host") != Some(host.as_str()) {
            return Err(diag.deny(StatusCode::FORBIDDEN, "host_mismatch"));
        }
        if matches!(one_header(&req, "sec-fetch-dest"), Some("iframe" | "frame")) {
            return Err(diag.deny(StatusCode::FORBIDDEN, "framed_request_forbidden"));
        }
        // Only this read-only public-TLS GET has a query contract. Its owner
        // session and exact bounded build input are checked below; every other
        // route/method/listener retains the original blanket query rejection.
        let upgrade_get = context == Context::PublicTls
            && req.method() == "GET"
            && req.uri().path() == "/owner/upgrade";
        if req.uri().query().is_some() && !upgrade_get && !oauth_authorize {
            return Err(diag.deny(StatusCode::BAD_REQUEST, "query_forbidden"));
        }
        if req.body().len() > BODY_LIMIT {
            return Err(diag.deny(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
        }
        if req.method() != "GET" && req.method() != "POST" {
            return Err(diag.deny(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"));
        }
        if req.method() == "POST"
            && !device_pairing
            && !oauth_machine
            && !owner_api_machine
            && !approval_integrator
            && !standard_json
            && one_header(&req, "origin") != Some(origin.as_str())
        {
            return Err(diag.deny(StatusCode::FORBIDDEN, "post_origin_missing_or_mismatch"));
        }
        if !approval_integrator
            && req.headers().contains_key("origin")
            && one_header(&req, "origin") != Some(origin.as_str())
        {
            return Err(diag.deny(StatusCode::FORBIDDEN, "origin_mismatch"));
        }
        // Mounts are public-TLS only and matched case-sensitively; a case
        // variant, or the prefix on the setup listener, is never routed.
        if mount.is_none()
            && hooks
                .as_ref()
                .and_then(|h| h.owner_routes.as_ref())
                .is_some_and(|m| {
                    let path = req.uri().path().as_bytes();
                    path.len() >= m.prefix().len()
                        && path[..m.prefix().len()].eq_ignore_ascii_case(m.prefix().as_bytes())
                })
        {
            return Err(diag.deny(StatusCode::NOT_FOUND, "owner_route_path_unsafe"));
        }
        if req.method() == "POST"
            && if oauth_machine {
                one_header(&req, "content-type")
                    != Some(if req.uri().path() == "/mcp" {
                        "application/json"
                    } else {
                        "application/x-www-form-urlencoded"
                    })
            } else if device_pairing
                || owner_api_machine
                || device_diagnostics
                || mount.is_some()
                || standard_json
            {
                one_header(&req, "content-type") != Some("application/json")
            } else {
                !mint_json
                    && one_header(&req, "content-type") != Some("application/x-www-form-urlencoded")
            }
        {
            return Err(diag.deny(StatusCode::UNSUPPORTED_MEDIA_TYPE, "content_type_mismatch"));
        }
        if req.uri().scheme().is_some() || req.uri().authority().is_some() {
            return Err(diag.deny(StatusCode::BAD_REQUEST, "absolute_form_uri_forbidden"));
        }
        let path = req.uri().path();
        if context == Context::Setup {
            if path != "/setup" {
                return Err(StatusCode::NOT_FOUND);
            }
            if self.state.lock().owner.is_some() {
                return Err(StatusCode::GONE);
            }
            if req.method() == "GET" {
                let (id, csrf) = self
                    .state
                    .lock()
                    .sessions
                    .challenge(ChallengeKind::Setup, peer.ip(), now)
                    .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
                return Ok(html(200, &format!("<h1>Create your gateway owner</h1><p>Only continue on a gateway you operate.</p><form method=\"post\" action=\"/setup\">{}{}<label>Password <input type=\"password\" name=\"password\" minlength=\"15\" maxlength=\"1024\" autocomplete=\"new-password\" required></label><label>Confirm password <input type=\"password\" name=\"confirm\" autocomplete=\"new-password\" required></label><button type=\"submit\">Create owner</button></form>", hidden("challenge",&id),hidden("csrf",&csrf))));
            }
            let fields = form(&req, &["challenge", "csrf", "password", "confirm"])?;
            if !self.state.lock().sessions.consume(
                &fields["challenge"],
                &fields["csrf"],
                ChallengeKind::Setup,
                peer.ip(),
                now,
            ) {
                return Err(StatusCode::FORBIDDEN);
            }
            let _owner = self
                .password_work(
                    peer.ip(),
                    PasswordWork::Provision(fields["password"].clone(), fields["confirm"].clone()),
                )
                .await?;
            return Ok(html(201,"<h1>Gateway ready</h1><p>Setup is complete and this form is now closed.</p><p>Bind devices and agents on each machine with <code>fintetherd install</code>. See the getting-started guide in the project docs.</p>"));
        }
        if path == "/setup" {
            return Err(StatusCode::NOT_FOUND);
        }
        if self.state.lock().owner.is_none() && !device_diagnostics {
            return Err(diag.deny(StatusCode::SERVICE_UNAVAILABLE, "owner_not_provisioned"));
        }
        if standard_json {
            return self.standard_route(req).await;
        }
        if path == "/.well-known/fintether-gateway-keys" {
            if req.method() != "GET" {
                return Err(StatusCode::METHOD_NOT_ALLOWED);
            }
            return self.current_gateway_key_roster();
        }
        if path == "/v1/enroll/direct" {
            return self.owner_api_direct(req).await;
        }
        if path == "/v1/integrations/bootstrap" {
            return self.owner_api_bootstrap(req).await;
        }
        if path == "/v1/grants/default/reenable/request" {
            return self.owner_default_reenable_request(req).await;
        }
        if path == "/v1/grants/default/reenable" {
            return self.owner_default_reenable(req).await;
        }
        if path == "/v1/devices/challenge" {
            return self.owner_api_challenge(req);
        }
        if path == "/v1/diagnostics/device" {
            return diagnostics::device_route(self, peer, req).await;
        }
        if path == "/v1/diagnostics/connection" {
            return diagnostics::mcp_route(self, req).await;
        }
        if path == "/oauth/owner-consent" {
            if req.method() != "POST" {
                return Err(StatusCode::METHOD_NOT_ALLOWED);
            }
            return self.owner_app_consent(req);
        }
        if oauth::is_path(path) {
            return self.oauth_route(req, diag).await;
        }
        if device_pairing {
            if req.headers().contains_key("cookie") {
                return Err(StatusCode::UNAUTHORIZED);
            }
            return self.pairing_device_route(peer, req).await;
        }
        let auth = cookie_value(&req, OWNER_COOKIE)
            .map_err(|s| diag.deny(s, "cookie_header_malformed"))?;
        let session = auth
            .as_deref()
            .and_then(|id| self.state.lock().sessions.get(id, now));
        if let Some(mount) = &mount {
            return self.owner_route(mount, peer, req, auth, diag).await;
        }
        if path == GRANT_SIGNER_SCRIPT {
            if req.method() != "GET" {
                return Err(StatusCode::METHOD_NOT_ALLOWED);
            }
            let _session = session.ok_or(StatusCode::UNAUTHORIZED)?;
            return Ok(response(
                StatusCode::OK,
                GRANT_SIGNER_JS,
                "application/javascript; charset=utf-8",
            ));
        }
        if path.starts_with("/v1/approvals/") || path.starts_with("/approvals/") {
            if approval_integrator {
                return self.approval_decision_integrator(req, hooks).await;
            }
            if req.headers().contains_key("authorization") {
                return Err(StatusCode::UNAUTHORIZED);
            }
            return self
                .approval_route(req, auth.ok_or(StatusCode::UNAUTHORIZED)?, peer, hooks)
                .await;
        }
        if path.starts_with("/owner/grants/default/reenable/") {
            return self
                .owner_default_reenable_page(req, auth.ok_or(StatusCode::UNAUTHORIZED)?)
                .await;
        }
        if matches!(path, "/owner/grants" | "/v1/grants" | "/v1/grants/revoke") {
            return self
                .grant_route(req, auth.ok_or(StatusCode::UNAUTHORIZED)?)
                .await;
        }
        if path == "/v1/gateway-keys/activate" {
            return self
                .activate_gateway_successor(req, auth.ok_or(StatusCode::UNAUTHORIZED)?)
                .await;
        }
        if path == "/v1/gateway-keys/prepare" {
            return self
                .prepare_gateway_successor(req, auth.ok_or(StatusCode::UNAUTHORIZED)?)
                .await;
        }
        if matches!(path, "/v1/devices/unpair" | "/v1/devices/revoke") {
            return self
                .owner_device_action(req, auth.ok_or(StatusCode::UNAUTHORIZED)?)
                .await;
        }
        if path == "/owner/diagnostics" && req.method() == "GET" {
            return diagnostics::owner_page(self, auth.ok_or(StatusCode::UNAUTHORIZED)?).await;
        }
        if path == "/owner/devices" && req.method() == "GET" {
            return self
                .pairing_devices_page(auth.ok_or(StatusCode::UNAUTHORIZED)?)
                .await;
        }
        if path == "/v1/enroll/mint" && req.method() == "POST" {
            return self
                .pairing_owner_mint(peer, req, auth.ok_or(StatusCode::UNAUTHORIZED)?)
                .await;
        }
        if req.method() == "GET" {
            return match path {
                "/owner/upgrade" => {
                    let _session = session.ok_or(StatusCode::UNAUTHORIZED)?;
                    let query = req.uri().query().unwrap_or("");
                    // Reject malformed percent escapes rather than accepting
                    // the form parser's lossy/forgiving fallback. The wire
                    // bound is at most128 fully percent-encoded ASCII bytes.
                    let raw = query.as_bytes();
                    if !query.starts_with("build=")
                        || raw.len() > 6 + 128 * 3
                        || query.contains('&')
                        || raw.iter().enumerate().any(|(i, b)| {
                            *b == b'%'
                                && (i + 2 >= raw.len()
                                    || !raw[i + 1].is_ascii_hexdigit()
                                    || !raw[i + 2].is_ascii_hexdigit())
                        })
                    {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let values: Vec<_> = url::form_urlencoded::parse(raw).collect();
                    if values.len() != 1
                        || values[0].0 != "build"
                        || values[0].1.is_empty()
                        || values[0].1.len() > 128
                        || !values[0].1.bytes().all(|b| b.is_ascii_graphic())
                    {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    Ok(html(200,&format!("<h1>Daemon upgrade required</h1><p>Build: {}</p><p>The gateway refused this session. Pairing identity is unchanged. Obtain a supported FinTether build from your operator's approved release channel, then restart the local daemon. This page does not download software or reset trust.</p>",escape(&values[0].1))))
                }
                "/owner/session" => {
                    // csrf_token must never be served with CORS headers: this JSON endpoint
                    // is same-origin only (no Access-Control-Allow-* on owner routes).
                    let s = session.ok_or(StatusCode::UNAUTHORIZED)?;
                    Ok(response(
                        StatusCode::OK,
                        &serde_json::json!({
                            "principal": s.principal,
                            "auth_time": s.auth_time,
                            "expires_at": s.expires,
                            "fresh": s.fresh(now),
                            "csrf_token": s.csrf,
                        })
                        .to_string(),
                        "application/json",
                    ))
                }
                "/v1/device-posture" => {
                    let _session = session.ok_or(StatusCode::UNAUTHORIZED)?;
                    let body = serde_json::to_string(&fintether_protocol::DevicePosture::gateway(
                        self.clock.now(),
                    ))
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                    Ok(response(StatusCode::OK, &body, "application/json"))
                }
                "/v1/hardware-device-key" => {
                    let _session = session.ok_or(StatusCode::UNAUTHORIZED)?;
                    let body = serde_json::to_string(
                        &fintether_protocol::HardwareDeviceKey::unavailable(),
                    )
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                    Ok(response(StatusCode::OK, &body, "application/json"))
                }
                "/owner" if session.is_some() => Ok(account_page(session.as_ref().unwrap())),
                "/owner" | "/owner/login" => self.login_page(&req, peer, now, diag),
                _ => Err(StatusCode::NOT_FOUND),
            };
        }
        match path {
            "/owner/login" => {
                let fields = form(&req, &["csrf", "password"])
                    .map_err(|s| diag.deny(s, "login_form_invalid"))?;
                let pre = cookie_value(&req, LOGIN_COOKIE)
                    .map_err(|s| diag.deny(s, "cookie_header_malformed"))?
                    .ok_or_else(|| diag.deny(StatusCode::FORBIDDEN, "login_cookie_missing"))?;
                if !self.state.lock().sessions.consume(
                    &pre,
                    &fields["csrf"],
                    ChallengeKind::Login,
                    peer.ip(),
                    now,
                ) {
                    // Booleans only; consume() keeps a non-matching challenge.
                    let check = self.state.lock().sessions.diagnose(
                        &pre,
                        &fields["csrf"],
                        ChallengeKind::Login,
                        peer.ip(),
                        now,
                    );
                    let _ = diag.challenge.set(check);
                    return Err(diag.deny(StatusCode::FORBIDDEN, check.reason()));
                }
                let owner = self
                    .password_work(peer.ip(), PasswordWork::Verify(fields["password"].clone()))
                    .await
                    .map_err(|s| {
                        diag.deny(
                            s,
                            match s {
                                StatusCode::UNAUTHORIZED => "login_password_rejected",
                                StatusCode::TOO_MANY_REQUESTS => "login_rate_limited",
                                _ => "login_password_worker_unavailable",
                            },
                        )
                    })?;
                let now = self.clock.now();
                let mut state = self.state.lock();
                // A fresh password login rotates any session already held by this browser.
                if let (Some(old), Some(s)) = (auth.as_deref(), session) {
                    state.sessions.logout(old, &s.csrf, now);
                }
                let (id, _) = state.sessions.issue(owner, now).ok_or_else(|| {
                    diag.deny(StatusCode::SERVICE_UNAVAILABLE, "session_capacity")
                })?;
                let mut result = redirect();
                set_cookie(&mut result, OWNER_COOKIE, &id, SESSION_TTL);
                set_cookie(&mut result, LOGIN_COOKIE, "", 0);
                Ok(result)
            }
            "/owner/reauth" => {
                let fields = form(&req, &["csrf", "password"])?;
                let s = session.ok_or(StatusCode::UNAUTHORIZED)?;
                if !session::secret_eq(&s.csrf, &fields["csrf"]) {
                    return Err(StatusCode::FORBIDDEN);
                }
                let owner = self
                    .password_work(peer.ip(), PasswordWork::Verify(fields["password"].clone()))
                    .await?;
                let (id, _) = self
                    .state
                    .lock()
                    .sessions
                    .rotate(auth.as_deref().unwrap(), &s.csrf, owner, self.clock.now())
                    .ok_or(StatusCode::UNAUTHORIZED)?;
                let mut result = redirect();
                set_cookie(&mut result, OWNER_COOKIE, &id, SESSION_TTL);
                Ok(result)
            }
            "/owner/logout" => {
                let fields = form(&req, &["csrf"])?;
                let id = auth.ok_or(StatusCode::UNAUTHORIZED)?;
                if !self.state.lock().sessions.logout(&id, &fields["csrf"], now) {
                    return Err(StatusCode::FORBIDDEN);
                }
                let mut result = redirect();
                set_cookie(&mut result, OWNER_COOKIE, "", 0);
                Ok(result)
            }
            _ => Err(StatusCode::NOT_FOUND),
        }
    }
    fn login_page(
        &self,
        req: &Request<String>,
        peer: SocketAddr,
        now: i64,
        diag: &Diag,
    ) -> Result<Response<String>, StatusCode> {
        let mut state = self.state.lock();
        let old =
            cookie_value(req, LOGIN_COOKIE).map_err(|s| diag.deny(s, "cookie_header_malformed"))?;
        let (id, csrf) = match old.and_then(|id| {
            state
                .sessions
                .challenge_csrf(&id, peer.ip(), now)
                .map(|csrf| (id, csrf))
        }) {
            Some(pair) => pair,
            None => state
                .sessions
                .challenge(ChallengeKind::Login, peer.ip(), now)
                .ok_or_else(|| {
                    diag.deny(StatusCode::TOO_MANY_REQUESTS, "login_challenge_capacity")
                })?,
        };
        let mut result=html(200,&format!("<h1>Sign in to your gateway</h1><form method=\"post\" action=\"/owner/login\">{}<label>Password <input type=\"password\" name=\"password\" autocomplete=\"current-password\" required></label><button type=\"submit\">Sign in</button></form>",hidden("csrf",&csrf)));
        set_cookie(&mut result, LOGIN_COOKIE, &id, 300);
        Ok(result)
    }
    async fn password_work(
        &self,
        source: std::net::IpAddr,
        work: PasswordWork,
    ) -> Result<Principal, StatusCode> {
        self.password_worker().run(source, work).await
    }
    fn password_worker(&self) -> PasswordWorker {
        PasswordWorker {
            jobs: self.jobs.clone(),
            store: self.store.clone(),
            state: self.state.clone(),
            clock: self.clock.clone(),
        }
    }
}
/// Owned handles for password hashing work, usable from spawned hook tasks.
/// Every call shares the sign-in attempt limits for its source address.
#[derive(Clone)]
struct PasswordWorker {
    jobs: Arc<Semaphore>,
    store: Arc<Mutex<LocalOwnerStore>>,
    state: Arc<Mutex<WebState>>,
    clock: Arc<dyn Clock>,
}
impl PasswordWorker {
    async fn run(
        &self,
        source: std::net::IpAddr,
        work: PasswordWork,
    ) -> Result<Principal, StatusCode> {
        let permit = self
            .jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let attempt = self
            .state
            .lock()
            .limits
            .reserve(source, self.clock.now())
            .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
        let store = self.store.clone();
        let state = self.state.clone();
        let clock = self.clock.clone();
        // Keep the permit inside the blocking closure even if its async caller disconnects.
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut store = store.lock();
            let provisioning = matches!(&work, PasswordWork::Provision(..));
            let result = match work {
                PasswordWork::Provision(password, confirmation) => store
                    .provision(&password, &confirmation)
                    .map_err(|e| match e {
                        LocalOwnerError::AlreadyProvisioned => StatusCode::CONFLICT,
                        LocalOwnerError::InvalidPassword
                        | LocalOwnerError::ConfirmationMismatch => StatusCode::BAD_REQUEST,
                        _ => StatusCode::SERVICE_UNAVAILABLE,
                    }),
                PasswordWork::Verify(password) => store
                    .verify_password(&password)
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                    .ok_or(StatusCode::UNAUTHORIZED),
            };
            drop(store);
            let mut state = state.lock();
            state.limits.finish(attempt, result.is_ok(), clock.now());
            if provisioning {
                if let Ok(owner) = &result {
                    state.owner = Some(owner.clone());
                }
            }
            result
        })
        .await
        .unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE));
        result
    }
}
/// Log target for secret-safe owner-web refusal diagnostics.
const REFUSAL_LOG_TARGET: &str = "fintether_owner_web_refusal";
/// Per-request refusal reason. The first guard that names itself wins; a
/// refusal from an unannotated path reports `unclassified`.
#[derive(Default)]
struct Diag {
    reason: std::sync::OnceLock<&'static str>,
    challenge: std::sync::OnceLock<session::ChallengeCheck>,
}
impl Diag {
    fn deny(&self, status: StatusCode, reason: &'static str) -> StatusCode {
        let _ = self.reason.set(reason);
        status
    }
    fn reason(&self) -> &'static str {
        self.reason.get().copied().unwrap_or("unclassified")
    }
}
/// Non-secret request facts compared by the guards. Never holds cookie,
/// CSRF, password, token, query, or body values; only presence booleans.
struct RequestFacts {
    context: &'static str,
    scheme: String,
    method: String,
    path: String,
    host: String,
    expected_host: String,
    origin: String,
    expected_origin: String,
    referer_origin: String,
    sec_fetch_site: String,
    sec_fetch_mode: String,
    sec_fetch_dest: String,
    content_type: String,
    login_cookie_present: bool,
    owner_cookie_present: bool,
    csrf_field_present: bool,
    password_field_present: bool,
}
fn fact_header(req: &Request<String>, name: &str) -> String {
    let mut values = req.headers().get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => "absent".into(),
        (Some(_), Some(_)) => "duplicate".into(),
        (Some(v), None) => match v.to_str() {
            Ok(v) if v.len() <= 128 && v.bytes().all(|b| (0x20..0x7f).contains(&b)) => v.into(),
            _ => "invalid".into(),
        },
    }
}
fn cookie_present(req: &Request<String>, name: &str) -> bool {
    req.headers().get_all("cookie").iter().any(|h| {
        h.to_str().is_ok_and(|t| {
            t.split(';')
                .any(|p| p.trim().split_once('=').is_some_and(|(k, _)| k == name))
        })
    })
}
impl RequestFacts {
    fn capture(req: &Request<String>, context: Context, origin: &str, host: &str) -> Self {
        let referer_origin = referer_origin(req);
        let keys: Vec<String> = url::form_urlencoded::parse(req.body().as_bytes())
            .map(|(k, _)| k.into_owned())
            .collect();
        RequestFacts {
            context: if context == Context::Setup {
                "setup"
            } else {
                "public_tls"
            },
            scheme: url::Url::parse(origin)
                .map(|u| u.scheme().to_string())
                .unwrap_or_default(),
            method: req.method().as_str().chars().take(16).collect(),
            path: req
                .uri()
                .path()
                .chars()
                .take(128)
                .filter(|c| c.is_ascii_graphic())
                .collect(),
            host: fact_header(req, "host"),
            expected_host: host.to_string(),
            origin: fact_header(req, "origin"),
            expected_origin: origin.to_string(),
            referer_origin,
            sec_fetch_site: fact_header(req, "sec-fetch-site"),
            sec_fetch_mode: fact_header(req, "sec-fetch-mode"),
            sec_fetch_dest: fact_header(req, "sec-fetch-dest"),
            content_type: fact_header(req, "content-type"),
            login_cookie_present: cookie_present(req, LOGIN_COOKIE),
            owner_cookie_present: cookie_present(req, OWNER_COOKIE),
            csrf_field_present: keys.iter().any(|k| k == "csrf"),
            password_field_present: keys.iter().any(|k| k == "password"),
        }
    }
    fn line(&self, reason: &str, status: StatusCode, diag: &Diag) -> String {
        let c = diag.challenge.get();
        let b = |v: Option<bool>| v.map_or("n/a", |v| if v { "true" } else { "false" });
        format!(
            "owner_web_refusal reason={reason} status={} context={} scheme={} method={} path={:?} host={:?} expected_host={:?} host_match={} origin={:?} expected_origin={:?} origin_match={} referer_origin={:?} sec_fetch_site={:?} sec_fetch_mode={:?} sec_fetch_dest={:?} content_type={:?} login_cookie_present={} owner_cookie_present={} csrf_field_present={} password_field_present={} challenge_known={} challenge_kind_match={} challenge_source_match={} csrf_match={}",
            status.as_u16(),
            self.context,
            self.scheme,
            self.method,
            self.path,
            self.host,
            self.expected_host,
            self.host == self.expected_host,
            self.origin,
            self.expected_origin,
            self.origin == self.expected_origin,
            self.referer_origin,
            self.sec_fetch_site,
            self.sec_fetch_mode,
            self.sec_fetch_dest,
            self.content_type,
            self.login_cookie_present,
            self.owner_cookie_present,
            self.csrf_field_present,
            self.password_field_present,
            b(c.map(|c| c.known)),
            b(c.map(|c| c.kind_match)),
            b(c.map(|c| c.source_match)),
            b(c.map(|c| c.csrf_match)),
        )
    }
}
/// Origin of `Referer` only. An OAuth authorize URL is longer than the 128-byte
/// fact cap and used to be logged as `invalid`; the query is never logged.
fn referer_origin(req: &Request<String>) -> String {
    let mut values = req.headers().get_all("referer").iter();
    match (values.next(), values.next()) {
        (None, _) => "absent".into(),
        (_, Some(_)) => "duplicate".into(),
        (Some(value), None) => match value.to_str() {
            Ok(value)
                if value.len() <= 16 * 1024 && value.bytes().all(|b| (0x20..0x7f).contains(&b)) =>
            {
                match url::Url::parse(value) {
                    Ok(url) => {
                        let origin = url.origin().ascii_serialization();
                        if origin == "null" {
                            "unparseable".into()
                        } else {
                            origin
                        }
                    }
                    Err(_) => "unparseable".into(),
                }
            }
            _ => "invalid".into(),
        },
    }
}
fn one_header<'a>(req: &'a Request<String>, name: &str) -> Option<&'a str> {
    let mut values = req.headers().get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}
fn cookie_value(req: &Request<String>, name: &str) -> Result<Option<String>, StatusCode> {
    let mut found = None;
    let mut bytes = 0;
    for header in req.headers().get_all("cookie") {
        let text = header.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        bytes += text.len();
        if bytes > 4096 {
            return Err(StatusCode::BAD_REQUEST);
        }
        for part in text.split(';') {
            if let Some((key, value)) = part.trim().split_once('=') {
                if key == name {
                    if found.is_some() {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    found = Some(value.to_string());
                }
            }
        }
    }
    Ok(found)
}
fn form(req: &Request<String>, allowed: &[&str]) -> Result<HashMap<String, String>, StatusCode> {
    // Reject invalid percent sequences / UTF-8 instead of silently replacing
    // password bytes during form decoding. Browser forms are valid UTF-8.
    let bytes = req.body().as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(StatusCode::BAD_REQUEST);
            }
            let high = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let low = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or(StatusCode::BAD_REQUEST)?;
            decoded.push((high * 16 + low) as u8);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    std::str::from_utf8(&decoded).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut fields = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(req.body().as_bytes()) {
        if !allowed.contains(&key.as_ref())
            || fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    if allowed.contains(&"csrf") && !fields.contains_key("csrf") {
        return Err(StatusCode::FORBIDDEN);
    }
    if fields.len() != allowed.len() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(fields)
}
fn csp_policy(form_action: &str) -> String {
    format!(
        "default-src 'none'; base-uri 'none'; form-action {form_action}; frame-ancestors 'none'"
    )
}
/// One CSP host-source for a redirect URI this request already validated.
/// Rebuilt from parsed components so a path cannot add another directive, and
/// the query (where the authorization code travels) is omitted.
pub(super) fn csp_form_action_source(redirect: &str) -> Option<String> {
    let url = url::Url::parse(redirect).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = match url.host()? {
        url::Host::Domain(domain) => {
            if domain.is_empty()
                || domain.starts_with('.')
                || domain.starts_with('-')
                || domain.ends_with('.')
                || domain.ends_with('-')
                || domain.contains("..")
                || !domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return None;
            }
            domain.to_string()
        }
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{ip}]"),
    };
    let mut source = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port() {
        source.push(':');
        source.push_str(&port.to_string());
    }
    let path = url.path();
    let path_safe = path != "/"
        && path.starts_with('/')
        && !path.contains("//")
        && path.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~' | b'%')
        });
    if path_safe {
        source.push_str(path);
    }
    if source
        .bytes()
        .any(|b| matches!(b, b';' | b',' | b' ' | b'\'' | b'"' | b'\\'))
    {
        return None;
    }
    Some(source)
}
fn form_action_value(redirect: Option<&str>) -> String {
    match redirect.and_then(csp_form_action_source) {
        Some(source) => format!("'self' {source}"),
        None => "'self'".to_string(),
    }
}
fn response(status: StatusCode, body: &str, content_type: &str) -> Response<String> {
    response_with_form_action(status, body, content_type, "'self'")
}
fn response_with_form_action(
    status: StatusCode,
    body: &str,
    content_type: &str,
    form_action: &str,
) -> Response<String> {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("cache-control", "no-store")
        .header("content-security-policy", csp_policy(form_action))
        .header("x-frame-options", "DENY")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .body(body.to_string())
        .expect("static response headers")
}
const GRANT_SIGNER_SCRIPT: &str = "/owner/grant-signer.js";
const GRANT_SIGNER_JS: &str = include_str!("grant_signer.js");

fn html(status: u16, body: &str) -> Response<String> {
    html_allowing_redirect(status, body, None)
}
fn html_with_script(status: u16, body: &str) -> Response<String> {
    let mut result = html(status, body);
    result.headers_mut().insert(
        "content-security-policy",
        "default-src 'none'; base-uri 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
            .parse()
            .expect("static script policy"),
    );
    result
}
fn html_allowing_redirect(status: u16, body: &str, redirect: Option<&str>) -> Response<String> {
    let mut result = response_with_form_action(StatusCode::from_u16(status).unwrap(),&format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>FinTether owner</title><body>{body}</body></html>"),"text/html; charset=utf-8",&form_action_value(redirect));
    // Fetch navigation-mode forms under no-referrer send Origin: null.
    // Preserve their exact same-origin Origin (still required by the guard),
    // while sending no referrer to cross-origin destinations. Non-HTML
    // responses retain no-referrer; never accept null/missing/foreign Origin.
    result
        .headers_mut()
        .insert("referrer-policy", "same-origin".parse().unwrap());
    result
}
fn see_other_client(location: &str, redirect_uri: &str) -> Result<Response<String>, StatusCode> {
    let mut result = response_with_form_action(
        StatusCode::SEE_OTHER,
        "",
        "text/plain",
        &form_action_value(Some(redirect_uri)),
    );
    result.headers_mut().insert(
        "location",
        location
            .parse()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
    );
    Ok(result)
}
fn redirect() -> Response<String> {
    let mut result = response(StatusCode::SEE_OTHER, "", "text/plain");
    result
        .headers_mut()
        .insert("location", "/owner".parse().unwrap());
    result
}
fn set_cookie(result: &mut Response<String>, name: &str, id: &str, ttl: i64) {
    result.headers_mut().append(
        "set-cookie",
        format!("{name}={id}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={ttl}")
            .parse()
            .expect("fixed cookie characters"),
    );
}
fn hidden(name: &str, value: &str) -> String {
    format!("<input type=\"hidden\" name=\"{name}\" value=\"{value}\">")
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn account_page(s: &Session) -> Response<String> {
    html(200,&format!("<h1>Your gateway</h1><p>Signed in. Pair device keys in the device area. Cloud-agent authorization and device transport are not yet available in this implementation stage.</p><p><a href=\"/owner/grants\">Agent grants</a> · <a href=\"/owner/devices\">Devices and pairing</a> · <a href=\"/owner/diagnostics\">Connection diagnostics</a></p><p>Owner: {}</p><form method=\"post\" action=\"/owner/reauth\">{}<label>Password <input type=\"password\" name=\"password\" autocomplete=\"current-password\" required></label><button type=\"submit\">Verify password again</button></form><form method=\"post\" action=\"/owner/logout\">{}<button type=\"submit\">Sign out</button></form>",escape(&s.principal.subject),hidden("csrf",&s.csrf),hidden("csrf",&s.csrf)))
}

#[async_trait::async_trait]
impl crate::operator_hooks::AttachedGateway for OwnerApp {
    fn close_live_device_socket(
        &self,
        device_id: &str,
        reason: crate::operator_hooks::LiveSocketClose,
    ) -> bool {
        OwnerApp::close_live_device_socket(self, device_id, reason)
    }

    async fn unpair_device(
        &self,
        owner: &Principal,
        device_id: &str,
    ) -> Result<(), crate::operator_hooks::EmbedderError> {
        self.unpair_device_for_operator(owner, device_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};
    const ORIGIN: &str = "https://owner.example:8844";
    const SETUP: &str = "http://127.0.0.1:8790";
    const PASSWORD: &str = "test only correct owner password";
    struct FakeClock(Arc<AtomicI64>);
    impl Clock for FakeClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    fn peer() -> std::net::SocketAddr {
        "127.0.0.1:43210".parse().unwrap()
    }
    fn make() -> (
        tempfile::TempDir,
        std::sync::Arc<OwnerApp>,
        std::sync::Arc<FakeClock>,
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let clock = std::sync::Arc::new(FakeClock(Arc::new(AtomicI64::new(1000))));
        let app = OwnerApp::open_with_clock(
            dir.path().join("auth/owner.sqlite3"),
            ORIGIN,
            SETUP,
            clock.clone(),
        )
        .unwrap();
        (dir, std::sync::Arc::new(app), clock)
    }
    fn req(
        method: &str,
        path: &str,
        origin: &str,
        cookie: &str,
        fields: &[(&str, &str)],
    ) -> hyper::Request<String> {
        let url = url::Url::parse(origin).unwrap();
        let mut builder = hyper::Request::builder().method(method).uri(path).header(
            "host",
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        );
        if method == "POST" {
            builder = builder
                .header("origin", origin)
                .header("content-type", "application/x-www-form-urlencoded");
        }
        if !cookie.is_empty() {
            builder = builder.header("cookie", cookie);
        }
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in fields {
            form.append_pair(k, v);
        }
        builder.body(form.finish()).unwrap()
    }
    fn hidden(body: &str, name: &str) -> String {
        body.split(&format!("name=\"{name}\" value=\""))
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string()
    }
    fn cookie(response: &hyper::Response<String>, name: &str) -> String {
        response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(name))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }
    async fn provision(app: &OwnerApp) {
        let page = app
            .route(Context::Setup, peer(), req("GET", "/setup", SETUP, "", &[]))
            .await;
        let challenge = hidden(page.body(), "challenge");
        let csrf = hidden(page.body(), "csrf");
        let result = app
            .route(
                Context::Setup,
                peer(),
                req(
                    "POST",
                    "/setup",
                    SETUP,
                    "",
                    &[
                        ("challenge", &challenge),
                        ("csrf", &csrf),
                        ("password", PASSWORD),
                        ("confirm", PASSWORD),
                    ],
                ),
            )
            .await;
        assert_eq!(result.status(), 201);
        assert!(result.headers().get("set-cookie").is_none());
        let body = result.body();
        assert!(body.contains("Gateway ready"));
        assert!(!body.contains("/owner"));
        assert!(!body.to_ascii_lowercase().contains("sign in"));
    }
    async fn login(app: &OwnerApp) -> (String, String) {
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/login", ORIGIN, "", &[]),
            )
            .await;
        let pre = cookie(&page, LOGIN_COOKIE);
        let csrf = hidden(page.body(), "csrf");
        let result = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/login",
                    ORIGIN,
                    &pre,
                    &[("csrf", &csrf), ("password", PASSWORD)],
                ),
            )
            .await;
        assert_eq!(result.status(), 303);
        let auth = cookie(&result, OWNER_COOKIE);
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner", ORIGIN, &auth, &[]),
            )
            .await;
        (auth, hidden(page.body(), "csrf"))
    }
    fn json_post(
        path: &str,
        cookie: &str,
        csrf: Option<&str>,
        body: &str,
        origin: Option<&str>,
    ) -> hyper::Request<String> {
        let host =
            &url::Url::parse(ORIGIN).unwrap()[url::Position::BeforeHost..url::Position::AfterPort];
        let mut builder = hyper::Request::builder()
            .method("POST")
            .uri(path)
            .header("host", host)
            .header("content-type", "application/json")
            .header("cookie", cookie);
        if let Some(o) = origin {
            builder = builder.header("origin", o);
        }
        if let Some(token) = csrf {
            builder = builder.header("x-csrf-token", token);
        }
        builder.body(body.into()).unwrap()
    }
    #[tokio::test]
    async fn owner_json_post_rejects_bad_csrf_header() {
        let (_dir, app, _) = make();
        provision(&app).await;
        let (auth, good_csrf) = login(&app).await;
        let revoke = json_post(
            "/v1/grants/revoke",
            &auth,
            Some("not-the-session-csrf"),
            r#"{"grant_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}"#,
            Some(ORIGIN),
        );
        assert_eq!(
            app.route(Context::PublicTls, peer(), revoke).await.status(),
            StatusCode::FORBIDDEN
        );
        let _ = good_csrf;
    }

    #[tokio::test]
    async fn login_refusals_report_stable_secret_safe_reason_codes() {
        let (_dir, app, clock) = make();
        provision(&app).await;
        async fn page(app: &OwnerApp) -> (String, String) {
            let page = app
                .route(
                    Context::PublicTls,
                    peer(),
                    req("GET", "/owner/login", ORIGIN, "", &[]),
                )
                .await;
            (cookie(&page, LOGIN_COOKIE), hidden(page.body(), "csrf"))
        }
        let post = |pre: &str, csrf: &str, password: &str| {
            let mut r = req(
                "POST",
                "/owner/login",
                ORIGIN,
                pre,
                &[("csrf", csrf), ("password", password)],
            );
            r.headers_mut()
                .insert("referer", format!("{ORIGIN}/owner/login").parse().unwrap());
            r.headers_mut()
                .insert("sec-fetch-site", "same-origin".parse().unwrap());
            r.headers_mut()
                .insert("sec-fetch-mode", "navigate".parse().unwrap());
            r
        };
        let (pre, csrf) = page(&app).await;
        let mut null = post(&pre, &csrf, PASSWORD);
        null.headers_mut().insert("origin", "null".parse().unwrap());
        let mut host = post(&pre, &csrf, PASSWORD);
        host.headers_mut()
            .insert("host", "127.0.0.1:8844".parse().unwrap());
        let wrong_csrf = post(&pre, "Z".repeat(csrf.len()).as_str(), PASSWORD);
        let no_cookie = post("", &csrf, PASSWORD);
        for (r, want) in [
            (null, "post_origin_missing_or_mismatch"),
            (host, "host_mismatch"),
            (wrong_csrf, "login_csrf_mismatch"),
            (no_cookie, "login_cookie_missing"),
        ] {
            let facts = RequestFacts::capture(&r, Context::PublicTls, ORIGIN, "owner.example:8844");
            let (resp, reason) = app.route_diagnosed(Context::PublicTls, peer(), r).await;
            assert_ne!(resp.status(), StatusCode::SEE_OTHER);
            assert_eq!(reason, Some(want));
            let line = facts.line(want, resp.status(), &Diag::default());
            for secret in [PASSWORD, csrf.as_str(), pre.split('=').nth(1).unwrap()] {
                assert!(!line.contains(secret), "diagnostic leaked a secret");
            }
            assert!(line.contains("referer_origin=\"https://owner.example:8844\""));
            assert!(
                !line.contains("owner.example:8844/owner"),
                "referer path must be stripped"
            );
        }
        // Refused attempts above did not consume the challenge; wrong password does not leak.
        let (resp, reason) = app
            .route_diagnosed(
                Context::PublicTls,
                peer(),
                post(&pre, &csrf, "wrong password value"),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(reason, Some("login_password_rejected"));
        assert_eq!(
            resp.body(),
            "Request refused. Reload the page and try again."
        );
        // A challenge older than its 300s TTL is reported as expired, not as CSRF.
        let (pre, csrf) = page(&app).await;
        clock.0.fetch_add(301, Ordering::SeqCst);
        let (_, reason) = app
            .route_diagnosed(Context::PublicTls, peer(), post(&pre, &csrf, PASSWORD))
            .await;
        assert_eq!(reason, Some("login_challenge_unknown_or_expired"));
        // A fresh, same-origin browser-shaped form still succeeds with no reason.
        let (pre, csrf) = page(&app).await;
        let (resp, reason) = app
            .route_diagnosed(Context::PublicTls, peer(), post(&pre, &csrf, PASSWORD))
            .await;
        assert_eq!((resp.status(), reason), (StatusCode::SEE_OTHER, None));
    }
    #[tokio::test]
    async fn browser_navigation_form_origin_policy_and_guards() {
        let (_dir, app, _) = make();
        provision(&app).await;
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/login", ORIGIN, "", &[]),
            )
            .await;
        let pre = cookie(&page, LOGIN_COOKIE);
        let csrf = hidden(page.body(), "csrf");
        // Fetch Standard append-a-request-Origin-header: navigate-mode POST
        // under no-referrer serializes Origin as null, unlike our native helper.
        // This models that documented rule, NOT an actual browser execution.
        let navigation_origin = match page.headers()["referrer-policy"].to_str().unwrap() {
            "no-referrer" => "null",
            "same-origin" => ORIGIN,
            _ => panic!("unreviewed HTML referrer policy"),
        };
        let mut post = req(
            "POST",
            "/owner/login",
            ORIGIN,
            &pre,
            &[("csrf", &csrf), ("password", PASSWORD)],
        );
        post.headers_mut()
            .insert("origin", navigation_origin.parse().unwrap());
        post.headers_mut()
            .insert("sec-fetch-mode", "navigate".parse().unwrap());
        post.headers_mut()
            .insert("sec-fetch-dest", "document".parse().unwrap());
        let result = app.route(Context::PublicTls, peer(), post).await;
        assert_eq!(
            result.status(),
            StatusCode::SEE_OTHER,
            "ordinary same-origin form must retain its Origin without accepting null"
        );
        assert_eq!(page.headers()["referrer-policy"], "same-origin");
        assert_eq!(page.headers()["cache-control"], "no-store");
        assert_eq!(page.headers()["x-frame-options"], "DENY");
        assert_eq!(page.headers()["x-content-type-options"], "nosniff");
        assert!(page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("form-action 'self'"));
        assert_eq!(
            page.headers()["content-security-policy"].to_str().unwrap(),
            "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        );
        assert_eq!(
            response(StatusCode::OK, "{}", "application/json").headers()["referrer-policy"],
            "no-referrer"
        );
        for case in 0..4 {
            let page = app
                .route(
                    Context::PublicTls,
                    peer(),
                    req("GET", "/owner/login", ORIGIN, "", &[]),
                )
                .await;
            let pre = cookie(&page, LOGIN_COOKIE);
            let csrf = hidden(page.body(), "csrf");
            let mut bad = req(
                "POST",
                "/owner/login",
                ORIGIN,
                &pre,
                &[("csrf", &csrf), ("password", PASSWORD)],
            );
            match case {
                0 => {
                    bad.headers_mut().remove("origin");
                }
                1 => {
                    bad.headers_mut().insert("origin", "null".parse().unwrap());
                }
                2 => {
                    bad.headers_mut()
                        .insert("origin", "https://evil.example".parse().unwrap());
                }
                _ => {
                    bad.headers_mut().append("origin", ORIGIN.parse().unwrap());
                }
            }
            assert_eq!(
                app.route(Context::PublicTls, peer(), bad).await.status(),
                StatusCode::FORBIDDEN
            );
        }
    }
    #[tokio::test]
    async fn protected_setup_login_reauth_logout_journey() {
        let (_dir, app, clock) = make();
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner", ORIGIN, "", &[])
            )
            .await
            .status(),
            503
        );
        provision(&app).await;
        assert_eq!(
            app.route(Context::Setup, peer(), req("GET", "/setup", SETUP, "", &[]))
                .await
                .status(),
            410
        );
        let (auth, csrf) = login(&app).await;
        let status = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &auth, &[]),
            )
            .await;
        let value: serde_json::Value = serde_json::from_str(status.body()).unwrap();
        assert_eq!(value["fresh"], true);
        assert_eq!(value["auth_time"], 1000);
        clock.0.store(1901, Ordering::SeqCst);
        let status = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &auth, &[]),
            )
            .await;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(status.body()).unwrap()["fresh"],
            false
        );
        let renewed = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/reauth",
                    ORIGIN,
                    &auth,
                    &[("csrf", &csrf), ("password", PASSWORD)],
                ),
            )
            .await;
        assert_eq!(renewed.status(), 303);
        let new = cookie(&renewed, OWNER_COOKIE);
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &auth, &[])
            )
            .await
            .status(),
            401
        );
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner", ORIGIN, &new, &[]),
            )
            .await;
        let csrf = hidden(page.body(), "csrf");
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("POST", "/owner/logout", ORIGIN, &new, &[("csrf", &csrf)])
            )
            .await
            .status(),
            303
        );
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &new, &[])
            )
            .await
            .status(),
            401
        );
    }
    static SETUP_PEER_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn setup_non_loopback_peer_policy() {
        let bridge: SocketAddr = "172.17.0.1:12345".parse().unwrap();
        assert!(setup_denies_non_loopback_peer_with_confirm(bridge, None));
        assert!(!setup_denies_non_loopback_peer_with_confirm(
            bridge,
            Some("1")
        ));
        assert!(!setup_denies_non_loopback_peer_with_confirm(peer(), None));
    }

    #[tokio::test]
    async fn container_setup_allows_non_loopback_peer_when_confirmed() {
        let _guard = SETUP_PEER_ENV_LOCK.lock().unwrap();
        let bridge: SocketAddr = "172.17.0.1:40000".parse().unwrap();
        let (_dir, app, _clock) = make();
        let get = req("GET", "/setup", SETUP, "", &[]);
        let (resp, reason) = app.route_diagnosed(Context::Setup, bridge, get).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(reason, Some("setup_non_loopback_peer"));

        std::env::set_var("FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND", "1");
        let (resp, reason) = app
            .route_diagnosed(Context::Setup, bridge, req("GET", "/setup", SETUP, "", &[]))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(reason, None);

        let mut lan_host = req("GET", "/setup", SETUP, "", &[]);
        lan_host
            .headers_mut()
            .insert("host", "192.168.1.5:8790".parse().unwrap());
        let (resp, reason) = app.route_diagnosed(Context::Setup, bridge, lan_host).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(reason, Some("host_mismatch"));

        let page = app
            .route(Context::Setup, bridge, req("GET", "/setup", SETUP, "", &[]))
            .await;
        let challenge = hidden(page.body(), "challenge");
        let csrf = hidden(page.body(), "csrf");
        let mut bad_post = req(
            "POST",
            "/setup",
            SETUP,
            "",
            &[
                ("challenge", &challenge),
                ("csrf", &csrf),
                ("password", PASSWORD),
                ("confirm", PASSWORD),
            ],
        );
        bad_post
            .headers_mut()
            .insert("origin", "http://evil.example:8790".parse().unwrap());
        let (resp, reason) = app.route_diagnosed(Context::Setup, bridge, bad_post).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(reason, Some("post_origin_missing_or_mismatch"));

        std::env::remove_var("FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND");
    }

    #[tokio::test]
    async fn public_setup_and_forwarded_loopback_cannot_provision() {
        let (_dir, app, _clock) = make();
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/setup", ORIGIN, "", &[])
            )
            .await
            .status(),
            404
        );
        assert_eq!(
            app.route(
                Context::Setup,
                "192.0.2.1:10".parse().unwrap(),
                req("GET", "/setup", SETUP, "", &[])
            )
            .await
            .status(),
            403
        );
        let mut forwarded = req("GET", "/setup", SETUP, "", &[]);
        forwarded
            .headers_mut()
            .insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        assert_eq!(
            app.route(Context::Setup, peer(), forwarded).await.status(),
            403
        );
        let mut host = req("GET", "/setup", SETUP, "", &[]);
        host.headers_mut()
            .insert("host", "evil.example".parse().unwrap());
        assert_eq!(app.route(Context::Setup, peer(), host).await.status(), 403);
    }
    #[tokio::test]
    async fn csrf_origin_cookies_and_agent_bearers_are_not_interchangeable() {
        let (_dir, app, _clock) = make();
        provision(&app).await;
        let (auth, csrf) = login(&app).await;
        let mut cross = req("POST", "/owner/logout", ORIGIN, &auth, &[("csrf", &csrf)]);
        cross
            .headers_mut()
            .insert("origin", "https://evil.example".parse().unwrap());
        assert_eq!(
            app.route(Context::PublicTls, peer(), cross).await.status(),
            403
        );
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/logout",
                    ORIGIN,
                    &auth,
                    &[("csrf", "known-request-id")]
                )
            )
            .await
            .status(),
            403
        );
        let mut bearer = req("GET", "/owner/session", ORIGIN, "", &[]);
        bearer
            .headers_mut()
            .insert("authorization", "Bearer agent-fixture".parse().unwrap());
        assert_eq!(
            app.route(Context::PublicTls, peer(), bearer).await.status(),
            401
        );
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req(
                    "GET",
                    "/owner/session",
                    ORIGIN,
                    "__Host-ft_owner=tampered",
                    &[]
                )
            )
            .await
            .status(),
            401
        );
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/v1/enroll/mint", ORIGIN, &auth, &[])
            )
            .await
            .status(),
            404
        );
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner", ORIGIN, &auth, &[]),
            )
            .await;
        assert_eq!(page.headers()["x-frame-options"], "DENY");
        assert!(page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert_eq!(page.headers()["cache-control"], "no-store");
    }
    #[tokio::test]
    async fn login_challenge_replay_password_pool_and_client_time_fail_closed() {
        let (_dir, app, _clock) = make();
        provision(&app).await;
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/login", ORIGIN, "", &[]),
            )
            .await;
        let pre = cookie(&page, LOGIN_COOKIE);
        let csrf = hidden(page.body(), "csrf");
        let held = app.jobs.clone().acquire_many_owned(2).await.unwrap();
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/login",
                    ORIGIN,
                    &pre,
                    &[("csrf", &csrf), ("password", PASSWORD)]
                )
            )
            .await
            .status(),
            503
        );
        drop(held);
        let result = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/login",
                    ORIGIN,
                    &pre,
                    &[
                        ("csrf", &csrf),
                        ("password", PASSWORD),
                        ("auth_time", "999999999"),
                    ],
                ),
            )
            .await;
        assert_eq!(result.status(), 400);
        let result = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/login",
                    ORIGIN,
                    &pre,
                    &[("csrf", &csrf), ("password", PASSWORD)],
                ),
            )
            .await;
        assert_eq!(result.status(), 403); // consumed before a busy response; must reload form.
    }
    #[tokio::test]
    async fn request_target_and_malformed_encoding_fail_closed() {
        let (_dir, app, _clock) = make();
        let absolute = req("GET", "http://evil.example/setup", SETUP, "", &[]);
        assert_eq!(
            app.route(Context::Setup, peer(), absolute).await.status(),
            400
        );
        let page = app
            .route(Context::Setup, peer(), req("GET", "/setup", SETUP, "", &[]))
            .await;
        let challenge = hidden(page.body(), "challenge");
        let csrf = hidden(page.body(), "csrf");
        let mut malformed = req(
            "POST",
            "/setup",
            SETUP,
            "",
            &[
                ("challenge", &challenge),
                ("csrf", &csrf),
                ("password", PASSWORD),
                ("confirm", PASSWORD),
            ],
        );
        *malformed.body_mut()=format!("challenge={challenge}&csrf={csrf}&password=long-password-fixture%FF&confirm=long-password-fixture%FF");
        assert_eq!(
            app.route(Context::Setup, peer(), malformed).await.status(),
            400
        );
    }
    #[tokio::test]
    async fn one_owner_race_and_session_restart_absolute_expiry() {
        let (dir, app, clock) = make();
        let mut requests = Vec::new();
        for _ in 0..2 {
            let page = app
                .route(Context::Setup, peer(), req("GET", "/setup", SETUP, "", &[]))
                .await;
            requests.push(req(
                "POST",
                "/setup",
                SETUP,
                "",
                &[
                    ("challenge", &hidden(page.body(), "challenge")),
                    ("csrf", &hidden(page.body(), "csrf")),
                    ("password", PASSWORD),
                    ("confirm", PASSWORD),
                ],
            ));
        }
        let b = requests.pop().unwrap();
        let a = requests.pop().unwrap();
        let (a, b) = tokio::join!(
            app.route(Context::Setup, peer(), a),
            app.route(Context::Setup, peer(), b)
        );
        let mut statuses = [a.status().as_u16(), b.status().as_u16()];
        statuses.sort();
        assert_eq!(statuses, [201, 409]);
        clock.0.store(1002, Ordering::SeqCst);
        let (auth, _) = login(&app).await;
        let restarted = OwnerApp::open_with_clock(
            dir.path().join("auth/owner.sqlite3"),
            ORIGIN,
            SETUP,
            clock.clone(),
        )
        .unwrap();
        assert_eq!(
            restarted
                .route(Context::Setup, peer(), req("GET", "/setup", SETUP, "", &[]))
                .await
                .status(),
            410
        );
        assert_eq!(
            restarted
                .route(
                    Context::PublicTls,
                    peer(),
                    req("GET", "/owner/session", ORIGIN, &auth, &[])
                )
                .await
                .status(),
            401
        );
        clock.0.store(1002 + SESSION_TTL, Ordering::SeqCst);
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &auth, &[])
            )
            .await
            .status(),
            401
        );
    }
    #[tokio::test]
    async fn cookies_headers_fixation_cross_context_and_login_rate_limits() {
        let (_dir, app, clock) = make();
        provision(&app).await;
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/login", ORIGIN, "", &[]),
            )
            .await;
        let set = page.headers()["set-cookie"].to_str().unwrap();
        for flag in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
            assert!(set.contains(flag));
        }
        assert!(!set.contains("Domain="));
        let pre = cookie(&page, LOGIN_COOKIE);
        let csrf = hidden(page.body(), "csrf");
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &pre, &[])
            )
            .await
            .status(),
            401
        );
        let (auth, session_csrf) = login(&app).await;
        let duplicate = format!("{auth}; {auth}");
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &duplicate, &[])
            )
            .await
            .status(),
            400
        );
        let mut no_origin = req(
            "POST",
            "/owner/logout",
            ORIGIN,
            &auth,
            &[("csrf", &session_csrf)],
        );
        no_origin.headers_mut().remove("origin");
        assert_eq!(
            app.route(Context::PublicTls, peer(), no_origin)
                .await
                .status(),
            403
        );
        let mut frame = req("GET", "/owner", ORIGIN, &auth, &[]);
        frame
            .headers_mut()
            .insert("sec-fetch-dest", "iframe".parse().unwrap());
        assert_eq!(
            app.route(Context::PublicTls, peer(), frame).await.status(),
            403
        );
        let fields = [("csrf", csrf.as_str()), ("password", PASSWORD)];
        let login = app
            .route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/login",
                    ORIGIN,
                    &format!("{pre}; {auth}"),
                    &fields,
                ),
            )
            .await;
        assert_eq!(login.status(), 303);
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/session", ORIGIN, &auth, &[])
            )
            .await
            .status(),
            401
        );
        let mut large = req("POST", "/owner/login", ORIGIN, "", &[]);
        *large.body_mut() = "x".repeat(BODY_LIMIT + 1);
        assert_eq!(
            app.route(Context::PublicTls, peer(), large).await.status(),
            413
        );
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/login", ORIGIN, "", &[]),
            )
            .await;
        let pre = cookie(&page, LOGIN_COOKIE);
        let csrf = hidden(page.body(), "csrf");
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/login",
                    ORIGIN,
                    &pre,
                    &[("csrf", &csrf), ("password", "incorrect-password")]
                )
            )
            .await
            .status(),
            401
        );
        let page = app
            .route(
                Context::PublicTls,
                peer(),
                req("GET", "/owner/login", ORIGIN, "", &[]),
            )
            .await;
        let pre = cookie(&page, LOGIN_COOKIE);
        let csrf = hidden(page.body(), "csrf");
        assert_eq!(
            app.route(
                Context::PublicTls,
                peer(),
                req(
                    "POST",
                    "/owner/login",
                    ORIGIN,
                    &pre,
                    &[("csrf", &csrf), ("password", PASSWORD)]
                )
            )
            .await
            .status(),
            429
        );
        clock.0.store(1901, Ordering::SeqCst);
        let _ = super::tests::login(&app).await;
    }

    #[tokio::test]
    async fn disconnected_provision_keeps_worker_bounded_and_publishes_durable_owner() {
        let (_dir, app, _clock) = make();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let store = app.store.clone();
        let blocker = std::thread::spawn(move || {
            let _guard = store.lock();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        let worker = app.clone();
        let caller = tokio::spawn(async move {
            worker
                .password_work(
                    peer().ip(),
                    PasswordWork::Provision(PASSWORD.into(), PASSWORD.into()),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while app.jobs.available_permits() == 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        caller.abort();
        let _ = caller.await;
        assert_eq!(app.jobs.available_permits(), 1);
        release_tx.send(()).unwrap();
        blocker.join().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while app.jobs.available_permits() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            app.state.lock().owner.is_some(),
            "committed owner must become visible even after caller cancellation"
        );
    }
    #[test]
    fn csp_form_action_source_names_the_redirect_path_and_drops_the_code() {
        assert_eq!(
            csp_form_action_source("http://localhost:8787/callback").as_deref(),
            Some("http://localhost:8787/callback")
        );
        let with_code = csp_form_action_source(
            "http://localhost:8787/callback?code=secretvalue&state=s&iss=https://localhost:18788",
        )
        .unwrap();
        assert_eq!(with_code, "http://localhost:8787/callback");
        assert!(!with_code.contains("secretvalue"));
        let injected = csp_form_action_source("http://127.0.0.1:9/cb;default-src%20*").unwrap();
        assert_eq!(injected, "http://127.0.0.1:9");
        assert!(!injected.contains(';') && !injected.contains('*'));
        assert!(csp_form_action_source("javascript:alert(1)").is_none());
    }
    #[test]
    fn long_authorize_referer_is_logged_as_origin_only() {
        let state = "s".repeat(180);
        let referer = format!(
            "{ORIGIN}/oauth/authorize?client_id=https%3A%2F%2Fcursor.local%2Fclient.json&redirect_uri=http%3A%2F%2Flocalhost%3A8787%2Fcallback&state={state}"
        );
        assert!(referer.len() > 128);
        let req = Request::builder()
            .method("POST")
            .uri("/oauth/consent")
            .header("referer", &referer)
            .header("origin", ORIGIN)
            .body("csrf=present".into())
            .unwrap();
        let facts = RequestFacts::capture(&req, Context::PublicTls, ORIGIN, "owner.example:8844");
        assert_eq!(facts.referer_origin, ORIGIN);
        let line = facts.line(
            "consent_pending_rejected",
            StatusCode::FORBIDDEN,
            &Diag::default(),
        );
        assert!(line.contains("referer_origin=\"https://owner.example:8844\""));
        assert!(!line.contains(&state));
        assert!(!line.contains("cursor.local"));
        assert!(!line.contains("localhost:8787"));
    }
    #[test]
    fn ipv6_loopback_setup_origin_is_allowed_but_dns_loopback_alias_is_not() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(OwnerApp::open(
            dir.path().join("ipv6/owner.sqlite3"),
            ORIGIN,
            "http://[::1]:8790"
        )
        .is_ok());
        assert!(OwnerApp::open(
            dir.path().join("dns/owner.sqlite3"),
            ORIGIN,
            "http://localhost:8790"
        )
        .is_err());
    }

    #[cfg(unix)]
    mod a17_l1;
    mod approvals;
    mod cimd;
    mod diagnostics_followups;
    mod i06_target_provenance;
    mod mcp;
    mod operator_hooks;
    mod owner_app;
    mod pairing;
    mod standard_access;
    mod standard_cimd_authorize;
    mod standard_medium;
    mod standard_medium_acceptance;
    mod standard_s2_events;
    mod standard_s3;
    mod standard_small;
    mod web_security_gates;
}

#[cfg(test)]
#[path = "tests/workspace_target.rs"]
mod workspace_target;

#[cfg(test)]
#[path = "tests/wss.rs"]
mod wss_tests;

/// Offline operator shares the existing chained owner audit, never agent authority.
#[cfg(unix)]
pub(crate) fn audit_gateway_revocation(
    dir: &std::path::Path,
    owner: &Principal,
    result: &str,
) -> anyhow::Result<()> {
    owner_audit::OwnerAudit::open(&dir.join("owner-audit.jsonl"))?.owner_app(
        "gateway_emergency_revocation",
        owner,
        "gateway-signing",
        result,
    )
}

#[cfg(unix)]
pub(crate) fn audit_gateway_recovery(
    dir: &std::path::Path,
    owner: &Principal,
    result: &str,
) -> anyhow::Result<()> {
    owner_audit::OwnerAudit::open(&dir.join("owner-audit.jsonl"))?.owner_app(
        "gateway_emergency_new_authority",
        owner,
        "gateway-signing",
        result,
    )
}
