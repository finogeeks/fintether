//! Optional gateway extension hooks (trait contracts only).
//!
//! The Standard gateway installs none of these. A process embedding the
//! owner gateway may install its own implementations through
//! `OwnerApp::install_operator_hooks`. This module is unstable before 1.0.
//!
//! Embedders also call back into a running gateway: [`OperatorHooks::close_live_device_socket`]
//! ends a live device websocket without removing enrollment, and
//! [`OperatorHooks::unpair_device`] runs the unpair transaction with no owner
//! browser session. [`OperatorPlane`] is an HTTP listener that does not read
//! an owner cookie, session, or CSRF token.

use async_trait::async_trait;
use fintether_protocol::Principal;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// Upper bound on one `ApprovalGate::check_approve` or
/// `OwnerRouteHandler::handle` call. A slower call is refused with 503; the
/// call itself still runs to completion in the background.
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of approval gate and owner route calls running at once,
/// including calls that outlived their request. Further calls are refused
/// with 503 without invoking the hook.
pub const HOOK_TASK_LIMIT: usize = 8;

/// Maximum size in bytes of an `OwnerRouteReply` body.
pub const OWNER_ROUTE_REPLY_LIMIT: usize = 8 * 1024;

/// Hooks consulted by the owner gateway when an embedding process installs them.
///
/// Build with [`OperatorHooks::new`] and the `with_*` methods. Hooks are read
/// once at the start of each request; install them before the gateway starts
/// listening.
#[non_exhaustive]
pub struct OperatorHooks {
    pub gateway_instance_id: String,
    pub connection_router: Arc<dyn ConnectionRouter>,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub notifications: Arc<dyn OwnerNotificationAdapter>,
    /// Optional check before an owner approve decision is recorded.
    pub approval_gate: Option<Arc<dyn ApprovalGate>>,
    /// Optional owner-only JSON endpoints under an embedder-chosen prefix.
    pub owner_routes: Option<OwnerRouteMount>,
    /// Optional HTTP listener that never reads an owner session.
    pub operator_plane: Option<OperatorPlane>,
    attachment: Mutex<Option<Weak<dyn AttachedGateway>>>,
}

impl OperatorHooks {
    /// Hooks with no approval gate and no mounted owner routes.
    pub fn new(
        gateway_instance_id: impl Into<String>,
        connection_router: Arc<dyn ConnectionRouter>,
        rate_limiter: Arc<dyn RateLimiter>,
        notifications: Arc<dyn OwnerNotificationAdapter>,
    ) -> Self {
        Self {
            gateway_instance_id: gateway_instance_id.into(),
            connection_router,
            rate_limiter,
            notifications,
            approval_gate: None,
            owner_routes: None,
            operator_plane: None,
            attachment: Mutex::new(None),
        }
    }

    pub fn with_approval_gate(mut self, gate: Arc<dyn ApprovalGate>) -> Self {
        self.approval_gate = Some(gate);
        self
    }

    pub fn with_owner_routes(mut self, mount: OwnerRouteMount) -> Self {
        self.owner_routes = Some(mount);
        self
    }

    pub fn with_operator_plane(mut self, plane: OperatorPlane) -> Self {
        self.operator_plane = Some(plane);
        self
    }

    /// Called when the owner gateway starts serving. The embedder's
    /// [`OperatorHooks`] value is the same `Arc`, so later
    /// [`Self::close_live_device_socket`] and [`Self::unpair_device`] reach
    /// this process.
    pub(crate) fn attach_gateway(&self, gateway: &Arc<dyn AttachedGateway>) {
        *self.attachment.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(gateway));
    }

    fn attached(&self) -> Result<Arc<dyn AttachedGateway>, EmbedderError> {
        self.attachment
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or(EmbedderError::NotAttached)
    }

    /// Ends the live device websocket this process is serving for `device_id`.
    /// Enrollment is unchanged. Returns whether a socket was signaled.
    /// `Err(NotAttached)` before the gateway has started serving.
    pub fn close_live_device_socket(
        &self,
        device_id: &str,
        reason: LiveSocketClose,
    ) -> Result<bool, EmbedderError> {
        Ok(self.attached()?.close_live_device_socket(device_id, reason))
    }

    /// Unpairs `device_id` for `owner` with no owner browser session.
    /// Same pairing-store transaction as `POST /v1/devices/unpair`: grants for
    /// the device are revoked and the key is not denylisted. The live socket,
    /// if any, receives the authenticated unpair control from the session loop.
    pub async fn unpair_device(
        &self,
        owner: &Principal,
        device_id: &str,
    ) -> Result<(), EmbedderError> {
        self.attached()?.unpair_device(owner, device_id).await
    }
}

/// Why an embedder is ending a live device websocket without removing enrollment.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSocketClose {
    /// The tenant was suspended.
    Suspend,
    /// Break-glass execution. Call [`OperatorHooks::unpair_device`] as well
    /// when the enrollment itself must end.
    BreakGlass,
    /// Lease renewal failed.
    LeaseRenewalFailed,
}

impl LiveSocketClose {
    /// Fixed close reason. No device id or other request data.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::BreakGlass => "break_glass",
            Self::LeaseRenewalFailed => "lease_renewal_failed",
        }
    }
}

/// Failure of an embedder call into the running gateway.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbedderError {
    /// [`OperatorHooks::attach_gateway`] has not run, or the gateway is gone.
    NotAttached,
    /// `owner` is not the principal provisioned on this gateway.
    UnknownOwner,
    /// No enrollment of `device_id` for that owner.
    UnknownDevice,
    /// The pairing store or its worker could not take the call.
    Unavailable,
}

/// Gateway services an embedder reaches through [`OperatorHooks`].
#[async_trait]
pub trait AttachedGateway: Send + Sync {
    fn close_live_device_socket(&self, device_id: &str, reason: LiveSocketClose) -> bool;
    async fn unpair_device(&self, owner: &Principal, device_id: &str) -> Result<(), EmbedderError>;
}

/// HTTP routes that do not use an owner cookie, session, or CSRF token.
/// The handler authenticates the operator. Bind one concrete address;
/// `0.0.0.0` and `::` are rejected so the listener cannot open on every
/// interface by accident.
pub struct OperatorPlane {
    bind: SocketAddr,
    handler: Arc<dyn OperatorPlaneHandler>,
}

impl OperatorPlane {
    pub fn new(bind: SocketAddr, handler: Arc<dyn OperatorPlaneHandler>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !bind.ip().is_unspecified() && !bind.ip().is_multicast(),
            "operator listener must bind one address"
        );
        Ok(Self { bind, handler })
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.bind
    }

    pub(crate) fn handler(&self) -> Arc<dyn OperatorPlaneHandler> {
        self.handler.clone()
    }
}

impl Clone for OperatorPlane {
    fn clone(&self) -> Self {
        Self {
            bind: self.bind,
            handler: self.handler.clone(),
        }
    }
}

/// One request on the operator listener. The gateway has not authenticated it.
#[non_exhaustive]
#[derive(Debug)]
pub struct OperatorPlaneRequest<'a> {
    pub method: &'a str,
    /// Raw path, with no query string.
    pub path: &'a str,
    /// JSON body for POST, empty for GET. At most 4096 bytes. May contain
    /// secrets; the gateway never logs it.
    pub body: &'a str,
    /// The `Authorization` header value, when the request sent exactly one.
    /// The gateway does not inspect it.
    pub authorization: Option<&'a str>,
    pub peer: SocketAddr,
}

/// Operator routes. `Err` becomes a generic 500. `Ok(None)` becomes 404.
/// Never put request bodies or credentials in a panic message.
#[async_trait]
pub trait OperatorPlaneHandler: Send + Sync {
    async fn handle(
        &self,
        req: OperatorPlaneRequest<'_>,
    ) -> anyhow::Result<Option<OwnerRouteReply>>;
}

pub(crate) fn device_id_ok(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// Device session admission hook, called when a device connects and disconnects.
#[async_trait]
pub trait ConnectionRouter: Send + Sync {
    /// Returns `true` when this gateway process should accept the device session.
    async fn claim_device_session(
        &self,
        tenant_id: &str,
        device_id: &str,
        gateway_instance_id: &str,
    ) -> anyhow::Result<bool>;

    async fn release_device_session(&self, device_id: &str) -> anyhow::Result<()>;
}

/// Additional rate-limit check for selected owner actions.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    async fn check(&self, tenant_id: &str, bucket: &str, limit: u32) -> anyhow::Result<()>;
}

/// Called when a new owner approval is pending.
#[async_trait]
pub trait OwnerNotificationAdapter: Send + Sync {
    async fn enqueue_approval_notification(
        &self,
        tenant_id: &str,
        owner: &Principal,
        request_id: &str,
        approval_url: &str,
        expires_at_ms: i64,
    ) -> anyhow::Result<()>;
}

// ---------- approval gate ----------

/// How the owner submitted the decision.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalChannel {
    /// The HTML approval form, with an owner session.
    Form,
    /// The JSON decision API, with an owner session and CSRF header.
    Json,
    /// The integrator API: an approve-scoped bearer and a verified assertion.
    SignedAssertion,
}

/// Facts about a pending approve decision. Contains no secrets.
#[non_exhaustive]
#[derive(Debug)]
pub struct ApprovalGateInput<'a> {
    pub owner: &'a Principal,
    /// Opaque, stable per signed-in session; never the session cookie value.
    /// `None` on [`ApprovalChannel::SignedAssertion`].
    pub session_ref: Option<&'a str>,
    pub request_id: &'a str,
    pub args_digest: &'a str,
    pub channel: ApprovalChannel,
    /// True only when the owner re-entered their password in this request
    /// and the gateway verified it. A password does not replace
    /// `grant_signature`. Once a key is enrolled, the device refuses the
    /// write when the signature is missing, wrong, or expired.
    pub password_confirmed: bool,
    /// Owner signature over `{request_id, args_digest, device_id, expires_at, nonce}`.
    /// `None` when this approve did not carry one. The device, not this gate,
    /// verifies it.
    pub grant_signature: Option<&'a str>,
    /// Signer id that goes with `grant_signature`.
    pub signer_id: Option<&'a str>,
}

/// Optional check run before an owner approve decision is recorded.
///
/// Fail-closed: an error refuses the decision. A panic or a call longer than
/// [`HOOK_TIMEOUT`] also refuses it, and nothing is recorded. Once started,
/// the check runs to completion even if the client disconnects, but a check
/// that finishes after its request has ended never records a decision. Deny
/// decisions are never gated. When `requires_password_confirmation` is true,
/// approvals submitted with a signed assertion are refused by the gateway
/// without calling this check.
///
/// Never put request data, passwords or other secrets in a panic message:
/// the gateway does not log panic payloads, but the process's panic hook may
/// print them.
#[async_trait]
pub trait ApprovalGate: Send + Sync {
    /// When true, the approval form asks for the owner password, and an
    /// approve submitted by form without a correct password is refused
    /// before `check_approve` runs.
    fn requires_password_confirmation(&self) -> bool {
        false
    }

    /// Return an error to refuse this approve decision.
    async fn check_approve(&self, input: &ApprovalGateInput<'_>) -> anyhow::Result<()>;
}

// ---------- owner routes ----------

/// Owner-only JSON endpoints under a prefix chosen by the embedding process,
/// such as `/v1/example/`.
#[derive(Clone)]
pub struct OwnerRouteMount {
    prefix: String,
    handler: Arc<dyn OwnerRouteHandler>,
}

impl OwnerRouteMount {
    /// Fails unless `prefix` matches `^/v1/[a-z][a-z0-9-]{1,31}/$` and its
    /// segment is not used by any built-in gateway route.
    pub fn new(prefix: &str, handler: Arc<dyn OwnerRouteHandler>) -> anyhow::Result<Self> {
        crate::owner_web::routes::validate_mount_prefix(prefix)?;
        Ok(Self {
            prefix: prefix.to_owned(),
            handler,
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub(crate) fn handler(&self) -> Arc<dyn OwnerRouteHandler> {
        self.handler.clone()
    }
}

/// One request to a mounted handler.
#[non_exhaustive]
#[derive(Debug)]
pub struct OwnerRouteRequest<'a> {
    /// Full raw request path, already known to start with the mount prefix.
    pub path: &'a str,
    /// JSON request text, at most 4096 bytes. May contain secrets; the
    /// gateway never logs it.
    pub body: &'a str,
}

/// Status codes a mounted handler may return. The gateway builds the HTTP
/// response itself; handlers cannot set headers.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerRouteStatus {
    Ok,
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    TooManyRequests,
    InternalError,
    Unavailable,
}

impl OwnerRouteStatus {
    pub fn as_u16(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::TooManyRequests => 429,
            Self::InternalError => 500,
            Self::Unavailable => 503,
        }
    }
}

/// JSON reply from a mounted handler. The body must be valid JSON and at most
/// [`OWNER_ROUTE_REPLY_LIMIT`] bytes, otherwise the gateway sends 500.
#[derive(Debug, Clone)]
pub struct OwnerRouteReply {
    pub status: OwnerRouteStatus,
    pub body: String,
}

/// Outcome recorded by [`OwnerRouteContext::record_audit`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Ok,
    Denied,
    Error,
}

/// Fixed-schema audit record for mounted handlers. Every field is validated;
/// an invalid value makes `record_audit` return an error and writes nothing.
#[derive(Debug, Clone, Copy)]
pub struct OwnerRouteAudit<'a> {
    /// `^[a-z][a-z0-9_]{0,47}$`
    pub event: &'a str,
    pub outcome: AuditOutcome,
    /// Same format as built-in approval request ids: `^[A-Za-z0-9_-]{1,64}$`.
    pub request_id: Option<&'a str>,
    /// `sha256:` followed by 64 lowercase hex digits, as built-in args digests.
    pub args_digest: Option<&'a str>,
    /// `^[a-z][a-z0-9_]{0,31}$`, for example `expired`.
    pub reason: Option<&'a str>,
}

/// Gateway services available to a mounted handler for one request.
#[async_trait]
pub trait OwnerRouteContext: Send + Sync {
    fn owner(&self) -> &Principal;
    /// Same value the approval gate receives as `session_ref`.
    fn session_ref(&self) -> &str;
    /// Verifies the owner password. Shares the sign-in attempt limits, so
    /// failures here count toward sign-in lockout for the requesting address.
    /// Never logs the value.
    async fn verify_owner_password(&self, password: &str) -> anyhow::Result<bool>;
    /// Appends an owner audit record. No free text, no secrets.
    fn record_audit(&self, record: &OwnerRouteAudit<'_>) -> anyhow::Result<()>;
}

/// Owner-only JSON endpoints. Called only after the gateway has checked the
/// public TLS listener, POST, an exact `application/json` content type, the
/// Origin header, a signed-in owner session and the CSRF header.
///
/// Never put request bodies, passwords or other secrets in a panic message:
/// the gateway does not log panic payloads, but the process's panic hook may
/// print them.
#[async_trait]
pub trait OwnerRouteHandler: Send + Sync {
    /// `Ok(None)` means 404. `Err` means a generic 500 with no detail.
    async fn handle(
        &self,
        ctx: &dyn OwnerRouteContext,
        req: OwnerRouteRequest<'_>,
    ) -> anyhow::Result<Option<OwnerRouteReply>>;
}
