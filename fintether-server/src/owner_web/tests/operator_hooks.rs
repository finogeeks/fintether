//! Optional gateway extension hooks: approval gate and mounted owner routes.
//! Stubs are `TestGate` and `TestRoutes`; mounted paths use `/v1/example/`.
use super::pairing::{consent_code, exchange_request, grant_device, register_reference};
use super::standard_small::{
    bind_approver, decision_body, json_bearer_request, pause_for, pause_for_key, session_id,
};
use super::*;
use crate::operator_hooks::{
    ApprovalChannel, ApprovalGate, ApprovalGateInput, AuditOutcome, ConnectionRouter,
    EmbedderError, LiveSocketClose, OperatorHooks, OperatorPlane, OperatorPlaneHandler,
    OperatorPlaneRequest, OwnerNotificationAdapter, OwnerRouteAudit, OwnerRouteContext,
    OwnerRouteHandler, OwnerRouteMount, OwnerRouteReply, OwnerRouteRequest, OwnerRouteStatus,
    RateLimiter, HOOK_TASK_LIMIT, HOOK_TIMEOUT,
};
use crate::pairing_store::ApprovalRecord;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::sync::Notify;

const CLIENT: &str = "https://reference.example/client.json";
/// SHA-256 of the approval page rendered by the baseline gateway (no hooks),
/// with the session CSRF token and request id replaced by placeholders.
const APPROVAL_PAGE_NO_HOOKS_SHA256: &str =
    "0e7a7088c580d0f3f4a6eb071dfb226be36a1e387dd8c6c908ff6ac2e8357514";

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

#[derive(Clone)]
struct Owner {
    owner: Principal,
    token: String,
    device: String,
    cookie: String,
    csrf: String,
}

async fn signed_in_owner(app: &OwnerApp, key_byte: u8) -> Owner {
    provision(app).await;
    let device = grant_device(app, key_byte);
    let owner = app.state.lock().owner.clone().unwrap();
    let token = {
        let mut s = app.pairing_store.lock();
        register_reference(&mut s, &owner);
        let code = consent_code(&mut s, &owner, &device.device.device_id, 1_000_000);
        s.token_oauth(&owner, exchange_request(&code), 1_000_000)
            .unwrap()
            .access_token
    };
    let (cookie, csrf) = login(app).await;
    Owner {
        owner,
        token,
        device: device.device.device_id,
        cookie,
        csrf,
    }
}

fn pending(app: &OwnerApp, o: &Owner) -> ApprovalRecord {
    pause_for(app, &o.owner, &o.token, &o.device, CLIENT, 1_000_000)
}

fn state(app: &OwnerApp, o: &Owner, r: &ApprovalRecord) -> String {
    app.pairing_store
        .lock()
        .approval_detail(&o.owner, &r.needs.request_id, 1_000_001)
        .unwrap()
        .state
}

fn decision_path(r: &ApprovalRecord) -> String {
    format!("/v1/approvals/{}/decision", r.needs.request_id)
}

fn form_decision(
    o: &Owner,
    r: &ApprovalRecord,
    decision: &str,
    extra: &[(&str, &str)],
) -> Request<String> {
    let mut fields = vec![
        ("csrf", o.csrf.as_str()),
        ("request_id", r.needs.request_id.as_str()),
        ("args_digest", r.needs.args_digest.as_str()),
        ("decision", decision),
    ];
    fields.extend_from_slice(extra);
    req("POST", &decision_path(r), ORIGIN, &o.cookie, &fields)
}

fn json_decision(o: &Owner, r: &ApprovalRecord, decision: &str) -> Request<String> {
    json_post(
        &decision_path(r),
        &o.cookie,
        Some(&o.csrf),
        &serde_json::json!({
            "request_id": r.needs.request_id,
            "args_digest": r.needs.args_digest,
            "decision": decision,
        })
        .to_string(),
        Some(ORIGIN),
    )
}

async fn approval_page(app: &OwnerApp, o: &Owner, r: &ApprovalRecord) -> String {
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/approvals/{}", r.needs.request_id),
                ORIGIN,
                &o.cookie,
                &[],
            ),
        )
        .await;
    assert_eq!(page.status(), 200);
    page.body()
        .replace(&o.csrf, "{CSRF}")
        .replace(&r.needs.request_id, "{REQUEST_ID}")
}

fn signed_approve(app: &OwnerApp, o: &Owner, r: &ApprovalRecord) -> Request<String> {
    use super::super::approver_identity::{sign, test_ed25519, TestClaims};
    let key = test_ed25519("kid-hooks");
    bind_approver(
        app,
        &o.owner,
        &o.cookie,
        1_000,
        std::slice::from_ref(&key.jwk),
    );
    let claims = TestClaims {
        iss: &o.owner.issuer,
        sub: &o.owner.subject,
        aud: super::standard_small::OWNER_APP,
        azp: super::standard_small::OWNER_APP,
        exp: 1_000 + 3_600,
        auth_time: Some(1_000),
    };
    json_bearer_request(
        &decision_path(r),
        decision_body(r, Some(sign(&key, &claims))),
        "owner-approve-token",
    )
}

/// The Standard approval flow with whatever hooks `app` holds. Used to pin
/// that installing no gate and no mount leaves every observable unchanged.
async fn standard_flow(app: &OwnerApp, o: &Owner) {
    let r = pending(app, o);
    let page = approval_page(app, o, &r).await;
    assert_eq!(sha256_hex(&page), APPROVAL_PAGE_NO_HOOKS_SHA256, "{page}");

    let deny = app
        .route(
            Context::PublicTls,
            peer(),
            form_decision(o, &r, "deny", &[]),
        )
        .await;
    assert_eq!(deny.status(), 200, "{}", deny.body());
    assert_eq!(state(app, o, &r), "denied");

    let r = pending(app, o);
    let approve = app
        .route(
            Context::PublicTls,
            peer(),
            form_decision(o, &r, "approve", &[]),
        )
        .await;
    assert_eq!(approve.status(), 200, "{}", approve.body());
    assert_eq!(state(app, o, &r), "approved");

    let r = pending(app, o);
    let approve = app
        .route(Context::PublicTls, peer(), json_decision(o, &r, "approve"))
        .await;
    assert_eq!(approve.status(), 200, "{}", approve.body());
    assert_eq!(state(app, o, &r), "approved");

    let r = pending(app, o);
    let password = app
        .route(
            Context::PublicTls,
            peer(),
            form_decision(o, &r, "approve", &[("password", PASSWORD)]),
        )
        .await;
    assert_eq!(
        password.status(),
        400,
        "no gate: password field not accepted"
    );
    assert_eq!(state(app, o, &r), "pending");

    let signed = app
        .route(Context::PublicTls, peer(), signed_approve(app, o, &r))
        .await;
    assert_eq!(signed.status(), 200, "{}", signed.body());
    assert_eq!(state(app, o, &r), "approved");

    for (method, path, expected) in [
        ("GET", "/v1/example/", 404),
        ("GET", "/v1/example/x", 404),
        ("GET", "/v1/unknown-area/thing", 404),
    ] {
        let response = app
            .route(
                Context::PublicTls,
                peer(),
                req(method, path, ORIGIN, &o.cookie, &[]),
            )
            .await;
        assert_eq!(response.status(), expected, "{method} {path}");
    }
    let form_post = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/v1/example/x",
                ORIGIN,
                &o.cookie,
                &[("csrf", &o.csrf)],
            ),
        )
        .await;
    assert_eq!(form_post.status(), 404);
    let json = app
        .route(
            Context::PublicTls,
            peer(),
            json_post(
                "/v1/example/x",
                &o.cookie,
                Some(&o.csrf),
                "{}",
                Some(ORIGIN),
            ),
        )
        .await;
    assert_eq!(
        json.status(),
        415,
        "unknown JSON POST keeps the existing refusal"
    );
}

#[tokio::test]
async fn no_hooks_behaviour_unchanged() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 140).await;
    standard_flow(&app, &o).await;
}

// ---------- stubs ----------

struct TestConnections;
#[async_trait::async_trait]
impl ConnectionRouter for TestConnections {
    async fn claim_device_session(&self, _: &str, _: &str, _: &str) -> anyhow::Result<bool> {
        Ok(true)
    }
    async fn release_device_session(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
}
struct TestLimiter;
#[async_trait::async_trait]
impl RateLimiter for TestLimiter {
    async fn check(&self, _: &str, _: &str, _: u32) -> anyhow::Result<()> {
        Ok(())
    }
}
struct TestNotifications;
#[async_trait::async_trait]
impl OwnerNotificationAdapter for TestNotifications {
    async fn enqueue_approval_notification(
        &self,
        _: &str,
        _: &Principal,
        _: &str,
        _: &str,
        _: i64,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

fn base_hooks() -> OperatorHooks {
    OperatorHooks::new(
        "test-gateway",
        Arc::new(TestConnections),
        Arc::new(TestLimiter),
        Arc::new(TestNotifications),
    )
}

#[derive(Clone, Copy)]
enum GateMode {
    Allow,
    Refuse,
    Panic,
    Sleep(Duration),
    Wait,
}

#[derive(Clone, Debug)]
struct Seen {
    session_ref: Option<String>,
    request_id: String,
    args_digest: String,
    channel: ApprovalChannel,
    password_confirmed: bool,
    grant_signature: Option<String>,
    signer_id: Option<String>,
}

type Probe = Box<dyn Fn(&str) + Send + Sync>;

struct TestGate {
    password: bool,
    mode: parking_lot::Mutex<GateMode>,
    calls: AtomicUsize,
    done: AtomicUsize,
    seen: parking_lot::Mutex<Vec<Seen>>,
    during: parking_lot::Mutex<Option<Probe>>,
    entered: Notify,
    resume: Notify,
}

impl TestGate {
    fn new(password: bool, mode: GateMode) -> Arc<Self> {
        Arc::new(Self {
            password,
            mode: parking_lot::Mutex::new(mode),
            calls: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
            seen: parking_lot::Mutex::new(Vec::new()),
            during: parking_lot::Mutex::new(None),
            entered: Notify::new(),
            resume: Notify::new(),
        })
    }
    fn set(&self, mode: GateMode) {
        *self.mode.lock() = mode;
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn done(&self) -> usize {
        self.done.load(Ordering::SeqCst)
    }
    fn last(&self) -> Seen {
        self.seen.lock().last().cloned().expect("gate was called")
    }
}

#[async_trait::async_trait]
impl ApprovalGate for TestGate {
    fn requires_password_confirmation(&self) -> bool {
        self.password
    }
    async fn check_approve(&self, input: &ApprovalGateInput<'_>) -> anyhow::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().push(Seen {
            session_ref: input.session_ref.map(str::to_owned),
            request_id: input.request_id.to_owned(),
            args_digest: input.args_digest.to_owned(),
            channel: input.channel,
            password_confirmed: input.password_confirmed,
            grant_signature: input.grant_signature.map(str::to_owned),
            signer_id: input.signer_id.map(str::to_owned),
        });
        if let Some(probe) = self.during.lock().as_ref() {
            probe(input.request_id);
        }
        let mode = *self.mode.lock();
        let result = match mode {
            GateMode::Allow => Ok(()),
            GateMode::Refuse => Err(anyhow::anyhow!("gate detail that must not leak")),
            GateMode::Panic => panic!("gate panic detail that must not leak"),
            GateMode::Sleep(d) => {
                tokio::time::sleep(d).await;
                Ok(())
            }
            GateMode::Wait => {
                self.entered.notify_one();
                self.resume.notified().await;
                Ok(())
            }
        };
        self.done.fetch_add(1, Ordering::SeqCst);
        result
    }
}

#[derive(Clone)]
enum RouteMode {
    Reply(OwnerRouteStatus, String),
    Missing,
    Fail,
    Panic,
    Wait,
    Audit,
    Password,
    SessionRef,
}

struct TestRoutes {
    mode: parking_lot::Mutex<RouteMode>,
    calls: AtomicUsize,
    seen: parking_lot::Mutex<Vec<(String, String)>>,
    entered: Notify,
    resume: Notify,
}

impl TestRoutes {
    fn new(mode: RouteMode) -> Arc<Self> {
        Arc::new(Self {
            mode: parking_lot::Mutex::new(mode),
            calls: AtomicUsize::new(0),
            seen: parking_lot::Mutex::new(Vec::new()),
            entered: Notify::new(),
            resume: Notify::new(),
        })
    }
    fn set(&self, mode: RouteMode) {
        *self.mode.lock() = mode;
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn audit_records() -> Vec<OwnerRouteAudit<'static>> {
    let valid = OwnerRouteAudit {
        event: "example_check",
        outcome: AuditOutcome::Ok,
        request_id: None,
        args_digest: None,
        reason: None,
    };
    vec![
        valid,
        OwnerRouteAudit {
            event: "Bad-Event",
            ..valid
        },
        OwnerRouteAudit {
            event: "e23456789012345678901234567890123456789012345678x",
            ..valid
        },
        OwnerRouteAudit {
            reason: Some("has space"),
            ..valid
        },
        OwnerRouteAudit {
            reason: Some("Upper"),
            ..valid
        },
        OwnerRouteAudit {
            request_id: Some("has space"),
            ..valid
        },
        OwnerRouteAudit {
            request_id: Some("r234567890123456789012345678901234567890123456789012345678901234x"),
            ..valid
        },
        OwnerRouteAudit {
            args_digest: Some("md5:0123"),
            ..valid
        },
        OwnerRouteAudit {
            args_digest: Some(
                "sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ..valid
        },
        OwnerRouteAudit {
            event: "example_decision",
            outcome: AuditOutcome::Denied,
            request_id: Some("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
            args_digest: Some(DIGEST),
            reason: Some("expired"),
        },
    ]
}

fn reply(status: OwnerRouteStatus, body: serde_json::Value) -> Option<OwnerRouteReply> {
    Some(OwnerRouteReply {
        status,
        body: body.to_string(),
    })
}

#[async_trait::async_trait]
impl OwnerRouteHandler for TestRoutes {
    async fn handle(
        &self,
        ctx: &dyn OwnerRouteContext,
        req: OwnerRouteRequest<'_>,
    ) -> anyhow::Result<Option<OwnerRouteReply>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen
            .lock()
            .push((req.path.to_owned(), req.body.to_owned()));
        let mode = self.mode.lock().clone();
        Ok(match mode {
            RouteMode::Reply(status, body) => Some(OwnerRouteReply { status, body }),
            RouteMode::Missing => None,
            RouteMode::Fail => anyhow::bail!("handler detail that must not leak"),
            RouteMode::Panic => panic!("handler panic detail that must not leak"),
            RouteMode::Wait => {
                self.entered.notify_one();
                self.resume.notified().await;
                reply(OwnerRouteStatus::Ok, serde_json::json!({"waited": true}))
            }
            RouteMode::Audit => {
                let results: Vec<bool> = audit_records()
                    .iter()
                    .map(|r| ctx.record_audit(r).is_ok())
                    .collect();
                reply(
                    OwnerRouteStatus::Ok,
                    serde_json::json!({ "results": results }),
                )
            }
            RouteMode::Password => {
                let body: serde_json::Value = serde_json::from_str(req.body)?;
                let ok = ctx
                    .verify_owner_password(body["password"].as_str().unwrap_or_default())
                    .await?;
                reply(OwnerRouteStatus::Ok, serde_json::json!({ "ok": ok }))
            }
            RouteMode::SessionRef => reply(
                OwnerRouteStatus::Ok,
                serde_json::json!({
                    "session_ref": ctx.session_ref(),
                    "subject": ctx.owner().subject,
                }),
            ),
        })
    }
}

fn install(app: &OwnerApp, gate: Option<&Arc<TestGate>>, routes: Option<&Arc<TestRoutes>>) {
    let mut hooks = base_hooks();
    if let Some(gate) = gate {
        hooks = hooks.with_approval_gate(gate.clone());
    }
    if let Some(routes) = routes {
        hooks =
            hooks.with_owner_routes(OwnerRouteMount::new("/v1/example/", routes.clone()).unwrap());
    }
    app.install_operator_hooks(Arc::new(hooks));
}

// ---------- helpers ----------

async fn call(app: &OwnerApp, request: Request<String>) -> Response<String> {
    app.route(Context::PublicTls, peer(), request).await
}

async fn call_from(app: &OwnerApp, source: &str, request: Request<String>) -> Response<String> {
    app.route(Context::PublicTls, source.parse().unwrap(), request)
        .await
}

fn route_post(o: &Owner, path: &str, body: &str) -> Request<String> {
    json_post(path, &o.cookie, Some(&o.csrf), body, Some(ORIGIN))
}

fn audit_events(dir: &tempfile::TempDir) -> Vec<serde_json::Value> {
    let path = dir.path().join("auth/owner-audit.jsonl");
    assert!(fintether_audit::verify_chain(&path).unwrap().ok);
    std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn payload(event: &serde_json::Value) -> &serde_json::Value {
    event.get("payload").unwrap_or(event)
}

fn events_of(dir: &tempfile::TempDir, kind: &str, request: &str) -> Vec<serde_json::Value> {
    audit_events(dir)
        .into_iter()
        .filter(|e| {
            e["kind"] == kind && (request.is_empty() || payload(e)["request_id"] == request)
        })
        .map(|e| payload(&e).clone())
        .collect()
}

fn keys(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

async fn wait_until(what: &str, check: impl Fn() -> bool) {
    for _ in 0..1000 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

const REFUSED: &str = "Request refused. Reload the page and try again.";

fn assert_generic(response: &Response<String>, status: u16) {
    assert_eq!(response.status(), status, "{}", response.body());
    assert_eq!(response.body(), REFUSED);
    assert!(!response.body().contains("detail"));
}

// ---------- 6.1 item 2: defaults ----------

#[tokio::test]
async fn operator_hooks_new_has_no_gate_or_mount() {
    let hooks = base_hooks();
    assert!(hooks.approval_gate.is_none());
    assert!(hooks.owner_routes.is_none());
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 140).await;
    app.install_operator_hooks(Arc::new(hooks));
    standard_flow(&app, &o).await;
}

// ---------- 6.1 item 3: gate fail-closed ----------

#[tokio::test]
async fn approval_gate_error_refuses_decision() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 142).await;
    let gate = TestGate::new(false, GateMode::Refuse);
    install(&app, Some(&gate), None);
    for request in [
        |o: &Owner, r: &ApprovalRecord| form_decision(o, r, "approve", &[]),
        |o: &Owner, r: &ApprovalRecord| json_decision(o, r, "approve"),
    ] {
        let r = pending(&app, &o);
        let response = call(&app, request(&o, &r)).await;
        assert_generic(&response, 403);
        assert_eq!(state(&app, &o, &r), "pending");
        let denied = events_of(&dir, "approval_gate", &r.needs.request_id);
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0]["outcome"], "denied");
        assert_eq!(denied[0]["reason"], "gate_refused");
        assert!(events_of(&dir, "approval", &r.needs.request_id).is_empty());
    }
    assert_eq!(gate.calls(), 2);
    assert!(
        !std::fs::read_to_string(dir.path().join("auth/owner-audit.jsonl"))
            .unwrap()
            .contains("must not leak")
    );
}

#[tokio::test]
async fn approval_gate_panic_refuses_and_server_keeps_serving() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 143).await;
    let gate = TestGate::new(false, GateMode::Panic);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let response = call(&app, form_decision(&o, &r, "approve", &[])).await;
    assert_generic(&response, 503);
    assert_eq!(state(&app, &o, &r), "pending");
    assert_eq!(
        events_of(&dir, "approval_gate", &r.needs.request_id)[0]["reason"],
        "gate_failed"
    );
    assert!(events_of(&dir, "approval", &r.needs.request_id).is_empty());

    let page = call(
        &app,
        req(
            "GET",
            &format!("/approvals/{}", r.needs.request_id),
            ORIGIN,
            &o.cookie,
            &[],
        ),
    )
    .await;
    assert_eq!(page.status(), 200);
    gate.set(GateMode::Allow);
    let response = call(&app, form_decision(&o, &r, "approve", &[])).await;
    assert_eq!(response.status(), 200, "{}", response.body());
    assert_eq!(state(&app, &o, &r), "approved");
}

#[tokio::test]
async fn approval_gate_timeout_refuses_and_audits_late_ok() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 144).await;
    let gate = TestGate::new(
        false,
        GateMode::Sleep(HOOK_TIMEOUT + Duration::from_millis(500)),
    );
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let started = std::time::Instant::now();
    let response = call(&app, json_decision(&o, &r, "approve")).await;
    let elapsed = started.elapsed();
    assert_generic(&response, 503);
    assert!(
        elapsed >= HOOK_TIMEOUT && elapsed < HOOK_TIMEOUT + Duration::from_millis(450),
        "{elapsed:?}"
    );
    assert_eq!(state(&app, &o, &r), "pending");
    assert_eq!(
        events_of(&dir, "approval_gate", &r.needs.request_id)[0]["reason"],
        "gate_timeout"
    );
    wait_until("late gate result", || gate.done() == 1).await;
    wait_until("orphan audit", || {
        !events_of(&dir, "approval_gate_orphaned", &r.needs.request_id).is_empty()
    })
    .await;
    let orphaned = events_of(&dir, "approval_gate_orphaned", &r.needs.request_id);
    assert_eq!(orphaned.len(), 1);
    assert_eq!(orphaned[0]["reason"], "timeout");
    assert_eq!(state(&app, &o, &r), "pending");
    assert!(events_of(&dir, "approval", &r.needs.request_id).is_empty());
}

#[tokio::test]
async fn approval_gate_late_ok_never_records_decision() {
    let (dir, app, _) = make();
    app.set_hook_timeout_for_test(Duration::from_millis(50));
    let o = signed_in_owner(&app, 145).await;
    let gate = TestGate::new(false, GateMode::Wait);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let response = call(&app, form_decision(&o, &r, "approve", &[])).await;
    assert_generic(&response, 503);
    gate.entered.notified().await;
    gate.resume.notify_one();
    wait_until("late gate result", || gate.done() == 1).await;
    wait_until("orphan audit", || {
        !events_of(&dir, "approval_gate_orphaned", &r.needs.request_id).is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(state(&app, &o, &r), "pending");
    assert!(events_of(&dir, "approval", &r.needs.request_id).is_empty());
    assert_eq!(
        events_of(&dir, "approval_gate_orphaned", &r.needs.request_id)[0]["reason"],
        "timeout"
    );

    gate.set(GateMode::Allow);
    let response = call(&app, form_decision(&o, &r, "approve", &[])).await;
    assert_eq!(response.status(), 200, "{}", response.body());
    assert_eq!(state(&app, &o, &r), "approved");
    assert_eq!(gate.calls(), 2);
}

#[tokio::test]
async fn approval_gate_completes_once_after_client_disconnect() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 146).await;
    let gate = TestGate::new(false, GateMode::Wait);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let request = json_decision(&o, &r, "approve");
    let client = {
        let app = app.clone();
        tokio::spawn(async move { app.route(Context::PublicTls, peer(), request).await })
    };
    gate.entered.notified().await;
    client.abort();
    assert!(client.await.unwrap_err().is_cancelled());
    gate.resume.notify_one();
    wait_until("gate completion", || gate.done() == 1).await;
    wait_until("orphan audit", || {
        !events_of(&dir, "approval_gate_orphaned", &r.needs.request_id).is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(gate.calls(), 1);
    assert_eq!(gate.done(), 1);
    assert_eq!(state(&app, &o, &r), "pending");
    assert!(events_of(&dir, "approval", &r.needs.request_id).is_empty());
    assert_eq!(
        events_of(&dir, "approval_gate_orphaned", &r.needs.request_id)[0]["reason"],
        "disconnected"
    );
}

/// Denies `r` directly in the store, then holds the store lock on another
/// thread until the returned closure runs, so a gated decision blocks.
fn deny_then_hold_store(app: &Arc<OwnerApp>, o: &Owner, r: &ApprovalRecord) -> impl FnOnce() {
    let key = app.signer.signing_key_id().to_owned();
    app.pairing_store
        .lock()
        .decide_approval(
            &o.owner,
            &r.needs.request_id,
            &r.needs.args_digest,
            "deny",
            &key,
            1_000_001,
        )
        .unwrap();
    let store = app.pairing_store.clone();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (unlock_tx, unlock_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _store = store.lock();
        locked_tx.send(()).unwrap();
        let _ = unlock_rx.recv();
    });
    locked_rx.recv().unwrap();
    move || {
        drop(unlock_tx);
        holder.join().unwrap();
    }
}

fn gate_allowed(dir: &tempfile::TempDir, r: &ApprovalRecord) -> bool {
    events_of(dir, "approval_gate", &r.needs.request_id)
        .iter()
        .any(|e| e["outcome"] == "ok")
}

#[tokio::test]
async fn approval_gate_orphan_written_when_client_drops_after_allow() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 171).await;
    let gate = TestGate::new(false, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let unlock = deny_then_hold_store(&app, &o, &r);
    let request = json_decision(&o, &r, "approve");
    let client = {
        let app = app.clone();
        tokio::spawn(async move { app.route(Context::PublicTls, peer(), request).await })
    };
    wait_until("gate allow", || gate_allowed(&dir, &r)).await;
    client.abort();
    assert!(client.await.unwrap_err().is_cancelled());
    assert!(events_of(&dir, "approval_gate_orphaned", &r.needs.request_id).is_empty());
    unlock();
    wait_until("orphan audit", || {
        !events_of(&dir, "approval_gate_orphaned", &r.needs.request_id).is_empty()
    })
    .await;
    assert_eq!(gate.calls(), 1);
    assert_eq!(state(&app, &o, &r), "denied");
    assert_one_orphan(&dir, &r, "conflict");
}

fn raw_http(request: Request<String>) -> Vec<u8> {
    let mut raw = format!("{} {} HTTP/1.1\r\n", request.method(), request.uri());
    for (name, value) in request.headers() {
        raw.push_str(&format!("{name}: {}\r\n", value.to_str().unwrap()));
    }
    raw.push_str(&format!("content-length: {}\r\n\r\n", request.body().len()));
    raw.push_str(request.body());
    raw.into_bytes()
}

#[tokio::test]
async fn approval_gate_orphan_written_when_connection_deadline_passes() {
    use super::super::transport::{serve_io, CONNECTION_DEADLINE};
    use tokio::io::AsyncWriteExt;
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 172).await;
    let gate = TestGate::new(false, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let unlock = deny_then_hold_store(&app, &o, &r);
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    client
        .write_all(&raw_http(json_decision(&o, &r, "approve")))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    serve_io(server, app.clone(), Context::PublicTls, peer()).await;
    let elapsed = started.elapsed();
    assert!(elapsed >= CONNECTION_DEADLINE, "{elapsed:?}");
    assert!(gate_allowed(&dir, &r));
    assert!(events_of(&dir, "approval_gate_orphaned", &r.needs.request_id).is_empty());
    unlock();
    wait_until("orphan audit", || {
        !events_of(&dir, "approval_gate_orphaned", &r.needs.request_id).is_empty()
    })
    .await;
    assert_eq!(gate.calls(), 1);
    assert_eq!(state(&app, &o, &r), "denied");
    assert_one_orphan(&dir, &r, "conflict");
    drop(client);
}

#[tokio::test]
async fn approval_gate_not_called_for_deny() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 147).await;
    for password in [false, true] {
        let gate = TestGate::new(password, GateMode::Refuse);
        install(&app, Some(&gate), None);
        let r = pending(&app, &o);
        let deny = call(&app, form_decision(&o, &r, "deny", &[])).await;
        assert_eq!(deny.status(), 200, "{}", deny.body());
        assert_eq!(state(&app, &o, &r), "denied");
        let r = pending(&app, &o);
        let deny = call(&app, json_decision(&o, &r, "deny")).await;
        assert_eq!(deny.status(), 200, "{}", deny.body());
        assert_eq!(state(&app, &o, &r), "denied");
        assert_eq!(gate.calls(), 0);
    }
}

#[tokio::test]
async fn approval_gate_called_once_per_approve() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 148).await;
    let gate = TestGate::new(false, GateMode::Allow);
    install(&app, Some(&gate), None);
    let session_ref = session::storage_key(&session_id(&o.cookie));

    let r = pending(&app, &o);
    assert_eq!(
        call(&app, form_decision(&o, &r, "approve", &[]))
            .await
            .status(),
        200
    );
    assert_eq!(gate.calls(), 1);
    let seen = gate.last();
    assert_eq!(seen.channel, ApprovalChannel::Form);
    assert_eq!(seen.session_ref.as_deref(), Some(session_ref.as_str()));
    assert_ne!(
        seen.session_ref.as_deref(),
        Some(session_id(&o.cookie).as_str())
    );
    assert_eq!(seen.request_id, r.needs.request_id);
    assert_eq!(seen.args_digest, r.needs.args_digest);
    assert!(!seen.password_confirmed);
    assert_eq!(state(&app, &o, &r), "approved");

    let r = pending(&app, &o);
    assert_eq!(
        call(&app, json_decision(&o, &r, "approve")).await.status(),
        200
    );
    assert_eq!(gate.calls(), 2);
    assert_eq!(gate.last().channel, ApprovalChannel::Json);
    assert_eq!(
        gate.last().session_ref.as_deref(),
        Some(session_ref.as_str())
    );

    let r = pending(&app, &o);
    let signed = call(&app, signed_approve(&app, &o, &r)).await;
    assert_eq!(signed.status(), 200, "{}", signed.body());
    assert_eq!(gate.calls(), 3);
    assert_eq!(gate.last().channel, ApprovalChannel::SignedAssertion);
    assert_eq!(gate.last().session_ref, None);
    assert_eq!(state(&app, &o, &r), "approved");

    let ok: Vec<_> = events_of(&dir, "approval_gate", "")
        .into_iter()
        .filter(|e| e["outcome"] == "ok")
        .collect();
    assert_eq!(ok.len(), 3);
    for event in &ok {
        assert_eq!(
            keys(event),
            [
                "args_digest",
                "channel",
                "outcome",
                "owner",
                "reason",
                "request_id"
            ]
        );
    }
}

// ---------- 6.1 item 4: ordering ----------

#[tokio::test]
async fn approval_gate_never_runs_without_owner_guard() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 149).await;
    let gate = TestGate::new(false, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let bad_csrf = Owner {
        csrf: "not-the-session-csrf".into(),
        ..o.clone()
    };
    let stale = Owner {
        cookie: format!("{OWNER_COOKIE}=not-a-session"),
        ..o.clone()
    };
    let other = pending(&app, &o);
    let mut mismatched = form_decision(&o, &r, "approve", &[]);
    *mismatched.uri_mut() = decision_path(&other).parse().unwrap();
    for (request, status) in [
        (form_decision(&bad_csrf, &r, "approve", &[]), 403),
        (json_decision(&bad_csrf, &r, "approve"), 403),
        (
            json_post(
                &decision_path(&r),
                &o.cookie,
                None,
                &decision_body(&r, None).to_string(),
                Some(ORIGIN),
            ),
            403,
        ),
        (form_decision(&stale, &r, "approve", &[]), 401),
        (json_decision(&stale, &r, "approve"), 401),
        (mismatched, 409),
    ] {
        let response = call(&app, request).await;
        assert_eq!(response.status(), status, "{}", response.body());
    }
    assert_eq!(gate.calls(), 0);
    assert_eq!(state(&app, &o, &r), "pending");
    assert_eq!(state(&app, &o, &other), "pending");
}

#[tokio::test]
async fn approval_gate_runs_after_password_and_before_decision() {
    let (_dir, app, clock) = make();
    let o = signed_in_owner(&app, 150).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let wrong = call(
        &app,
        form_decision(&o, &r, "approve", &[("password", "wrong password value")]),
    )
    .await;
    assert_generic(&wrong, 403);
    assert_eq!(gate.calls(), 0);
    clock.0.store(1002, Ordering::SeqCst);

    let states = Arc::new(parking_lot::Mutex::new(Vec::new()));
    {
        let (app2, owner, states) = (app.clone(), o.owner.clone(), states.clone());
        *gate.during.lock() = Some(Box::new(move |id: &str| {
            let state = app2
                .pairing_store
                .lock()
                .approval_detail(&owner, id, 1_000_001)
                .unwrap()
                .state;
            states.lock().push(state);
        }));
    }
    let right = call(
        &app,
        form_decision(&o, &r, "approve", &[("password", PASSWORD)]),
    )
    .await;
    assert_eq!(right.status(), 200, "{}", right.body());
    assert_eq!(*states.lock(), ["pending"]);
    assert_eq!(state(&app, &o, &r), "approved");
}

// ---------- 6.1 item 5: password confirmation ----------

fn forms_of(page: &str) -> Vec<String> {
    page.split("<form").skip(1).map(str::to_owned).collect()
}

#[tokio::test]
async fn approval_page_asks_for_password_only_on_approve() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 151).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let page = approval_page(&app, &o, &r).await;
    let forms = forms_of(&page);
    assert_eq!(forms.len(), 2, "{page}");
    let approve = forms
        .iter()
        .find(|f| f.contains("value=\"approve\""))
        .unwrap();
    let deny = forms.iter().find(|f| f.contains("value=\"deny\"")).unwrap();
    assert!(!approve.contains("value=\"deny\""));
    assert!(approve.contains("type=\"password\" name=\"password\""));
    assert!(!deny.contains("name=\"password\""));

    install(&app, Some(&TestGate::new(false, GateMode::Allow)), None);
    let page = approval_page(&app, &o, &r).await;
    assert_eq!(forms_of(&page).len(), 2);
    assert!(!page.contains("name=\"password\""));
    assert_eq!(gate.calls(), 0);
}

#[tokio::test]
async fn deny_needs_no_password_and_refuses_one() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 152).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let with_password = call(
        &app,
        form_decision(&o, &r, "deny", &[("password", PASSWORD)]),
    )
    .await;
    assert_eq!(with_password.status(), 400);
    assert_eq!(state(&app, &o, &r), "pending");
    let deny = call(&app, form_decision(&o, &r, "deny", &[])).await;
    assert_eq!(deny.status(), 200, "{}", deny.body());
    assert_eq!(state(&app, &o, &r), "denied");
    assert_eq!(gate.calls(), 0);
}

#[tokio::test]
async fn approve_without_password_is_refused_before_gate() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 153).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    for extra in [&[][..], &[("password", "")][..]] {
        let response = call(&app, form_decision(&o, &r, "approve", extra)).await;
        assert_generic(&response, 403);
    }
    assert_eq!(gate.calls(), 0);
    assert_eq!(state(&app, &o, &r), "pending");
    let denied = events_of(&dir, "approval_gate", &r.needs.request_id);
    assert_eq!(denied.len(), 2);
    assert!(denied
        .iter()
        .all(|e| e["outcome"] == "denied" && e["reason"] == "password_missing"));
}

async fn login_status(app: &OwnerApp, source: &str) -> StatusCode {
    let page = call_from(app, source, req("GET", "/owner/login", ORIGIN, "", &[])).await;
    let pre = cookie(&page, LOGIN_COOKIE);
    let csrf = hidden(page.body(), "csrf");
    call_from(
        app,
        source,
        req(
            "POST",
            "/owner/login",
            ORIGIN,
            &pre,
            &[("csrf", &csrf), ("password", PASSWORD)],
        ),
    )
    .await
    .status()
}

#[tokio::test]
async fn approval_password_failures_count_toward_sign_in_lockout_for_that_address() {
    let (dir, app, clock) = make();
    let o = signed_in_owner(&app, 154).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let a: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let b: std::net::IpAddr = "192.0.2.20".parse().unwrap();
    for at in [1000, 1001, 1003, 1007, 1015] {
        clock.0.store(at, Ordering::SeqCst);
        let response = call_from(
            &app,
            "192.0.2.10:5000",
            form_decision(&o, &r, "approve", &[("password", "wrong password value")]),
        )
        .await;
        assert_generic(&response, 403);
    }
    {
        let state = app.state.lock();
        assert_eq!(state.limits.source_failures(a), 5);
        assert_eq!(state.limits.source_failures(b), 0);
        assert_eq!(state.limits.source_failures(peer().ip()), 0);
    }
    clock.0.store(1031, Ordering::SeqCst);
    assert_eq!(login_status(&app, "192.0.2.10:5000").await, 429);
    // The pre-existing account-wide sign-in limit also refuses other addresses.
    assert_eq!(login_status(&app, "192.0.2.20:5000").await, 429);
    assert_eq!(app.state.lock().limits.source_failures(b), 0);
    let limited = call_from(
        &app,
        "192.0.2.10:5000",
        form_decision(&o, &r, "approve", &[("password", PASSWORD)]),
    )
    .await;
    assert_generic(&limited, 429);
    assert_eq!(gate.calls(), 0);
    assert_eq!(state(&app, &o, &r), "pending");
    let reasons: Vec<_> = events_of(&dir, "approval_gate", &r.needs.request_id)
        .iter()
        .map(|e| e["reason"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        reasons,
        [
            "password_rejected",
            "password_rejected",
            "password_rejected",
            "password_rejected",
            "password_rejected",
            "password_unavailable"
        ]
    );
}

#[tokio::test]
async fn approval_password_confirmation_reaches_gate_without_secrets() {
    let (dir, app, clock) = make();
    let o = signed_in_owner(&app, 155).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let wrong = call(
        &app,
        form_decision(&o, &r, "approve", &[("password", "wrong password value")]),
    )
    .await;
    assert_generic(&wrong, 403);
    clock.0.store(1002, Ordering::SeqCst);
    let right = call(
        &app,
        form_decision(&o, &r, "approve", &[("password", PASSWORD)]),
    )
    .await;
    assert_eq!(right.status(), 200, "{}", right.body());
    assert_eq!(gate.calls(), 1);
    assert!(gate.last().password_confirmed);
    assert_eq!(gate.last().channel, ApprovalChannel::Form);
    assert_eq!(state(&app, &o, &r), "approved");

    let r = pending(&app, &o);
    let mut with_password = decision_body(&r, None);
    with_password["password"] = PASSWORD.into();
    let refused = call(
        &app,
        json_post(
            &decision_path(&r),
            &o.cookie,
            Some(&o.csrf),
            &with_password.to_string(),
            Some(ORIGIN),
        ),
    )
    .await;
    assert_eq!(refused.status(), 400);
    assert_eq!(gate.calls(), 1);
    let json = call(&app, json_decision(&o, &r, "approve")).await;
    assert_eq!(json.status(), 200, "{}", json.body());
    assert_eq!(gate.calls(), 2);
    assert!(!gate.last().password_confirmed);
    assert_eq!(gate.last().channel, ApprovalChannel::Json);

    let audit = std::fs::read_to_string(dir.path().join("auth/owner-audit.jsonl")).unwrap();
    for secret in [
        PASSWORD,
        "wrong password value",
        session_id(&o.cookie).as_str(),
        o.csrf.as_str(),
    ] {
        assert!(!audit.contains(secret));
    }
}

// ---------- 6.1 item 6: signed assertion ----------

#[tokio::test]
async fn signed_assertion_refused_when_gate_requires_password() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 156).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let response = call(&app, signed_approve(&app, &o, &r)).await;
    assert_generic(&response, 403);
    assert_eq!(gate.calls(), 0);
    assert_eq!(state(&app, &o, &r), "pending");
    let denied = events_of(&dir, "approval_gate", &r.needs.request_id);
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0]["channel"], "signed_assertion");
    assert_eq!(denied[0]["reason"], "signed_assertion_refused");
}

#[tokio::test]
async fn signed_assertion_decided_by_gate_without_password() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 157).await;
    let gate = TestGate::new(false, GateMode::Refuse);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let refused = call(&app, signed_approve(&app, &o, &r)).await;
    assert_generic(&refused, 403);
    assert_eq!(state(&app, &o, &r), "pending");
    gate.set(GateMode::Allow);
    let approved = call(&app, signed_approve(&app, &o, &r)).await;
    assert_eq!(approved.status(), 200, "{}", approved.body());
    assert_eq!(state(&app, &o, &r), "approved");
    assert_eq!(gate.calls(), 2);
    assert_eq!(gate.last().session_ref, None);
    assert!(!gate.last().password_confirmed);
}

// ---------- 6.1 item 7: orphan audit ----------

fn assert_one_orphan(dir: &tempfile::TempDir, r: &ApprovalRecord, reason: &str) {
    let orphaned = events_of(dir, "approval_gate_orphaned", &r.needs.request_id);
    assert_eq!(orphaned.len(), 1);
    assert_eq!(
        keys(&orphaned[0]),
        ["args_digest", "outcome", "owner", "reason", "request_id"]
    );
    assert_eq!(orphaned[0]["outcome"], "error");
    assert_eq!(orphaned[0]["reason"], reason);
    assert_eq!(orphaned[0]["args_digest"], r.needs.args_digest.as_str());
    assert!(events_of(dir, "approval", &r.needs.request_id).is_empty());
}

#[tokio::test]
async fn approval_gate_orphan_when_request_expires() {
    let (dir, app, clock) = make();
    let o = signed_in_owner(&app, 158).await;
    let gate = TestGate::new(false, GateMode::Allow);
    {
        let clock = clock.clone();
        *gate.during.lock() = Some(Box::new(move |_: &str| {
            clock.0.store(1_000_000_000_000, Ordering::SeqCst);
        }));
    }
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let response = call(&app, signed_approve(&app, &o, &r)).await;
    assert_ne!(response.status(), 200);
    assert_eq!(gate.calls(), 1);
    assert_ne!(state(&app, &o, &r), "approved");
    assert_one_orphan(&dir, &r, "expired");
}

#[tokio::test]
async fn approval_gate_orphan_on_decision_conflict() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 159).await;
    let gate = TestGate::new(false, GateMode::Allow);
    {
        let (app2, owner) = (app.clone(), o.owner.clone());
        *gate.during.lock() = Some(Box::new(move |id: &str| {
            let key = app2.signer.signing_key_id().to_owned();
            let mut store = app2.pairing_store.lock();
            let digest = store
                .approval_detail(&owner, id, 1_000_001)
                .unwrap()
                .needs
                .args_digest;
            store
                .decide_approval(&owner, id, &digest, "deny", &key, 1_000_001)
                .unwrap();
        }));
    }
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let response = call(&app, form_decision(&o, &r, "approve", &[])).await;
    assert_eq!(response.status(), 409, "{}", response.body());
    assert_eq!(state(&app, &o, &r), "denied");
    assert_one_orphan(&dir, &r, "conflict");
}

#[tokio::test]
async fn approval_gate_orphan_on_signing_key_mismatch() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 160).await;
    let gate = TestGate::new(false, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pause_for_key(
        &app,
        &o.owner,
        &o.token,
        &o.device,
        CLIENT,
        "previous-gateway-key",
        1_000_000,
    );
    let response = call(&app, json_decision(&o, &r, "approve")).await;
    assert_ne!(response.status(), 200);
    assert_eq!(gate.calls(), 1);
    assert_eq!(state(&app, &o, &r), "cancelled");
    assert_one_orphan(&dir, &r, "key_mismatch");
}

// ---------- 6.1 item 8: owner route pre-filter and replies ----------

fn with_header(mut request: Request<String>, name: &'static str, value: &str) -> Request<String> {
    request.headers_mut().insert(name, value.parse().unwrap());
    request
}

fn without_header(mut request: Request<String>, name: &str) -> Request<String> {
    request.headers_mut().remove(name);
    request
}

fn with_method(mut request: Request<String>, method: &str) -> Request<String> {
    *request.method_mut() = method.parse().unwrap();
    request
}

#[tokio::test]
async fn owner_route_prefilter_refuses_before_handler() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 161).await;
    let routes = TestRoutes::new(RouteMode::Reply(OwnerRouteStatus::Ok, "{}".into()));
    install(&app, None, Some(&routes));
    let path = "/v1/example/thing";
    let good = || route_post(&o, path, "{}");
    let before = audit_events(&dir).len();
    let cases: Vec<(&str, Request<String>, u16)> = vec![
        ("GET", req("GET", path, ORIGIN, &o.cookie, &[]), 405),
        ("HEAD", with_method(good(), "HEAD"), 405),
        ("OPTIONS", with_method(good(), "OPTIONS"), 405),
        ("PUT", with_method(good(), "PUT"), 405),
        (
            "form content type",
            req("POST", path, ORIGIN, &o.cookie, &[("csrf", &o.csrf)]),
            415,
        ),
        (
            "json with charset",
            with_header(good(), "content-type", "application/json; charset=utf-8"),
            415,
        ),
        ("no origin", without_header(good(), "origin"), 403),
        ("null origin", with_header(good(), "origin", "null"), 403),
        (
            "foreign origin",
            with_header(good(), "origin", "https://other.example"),
            403,
        ),
        (
            "forwarded",
            with_header(good(), "forwarded", "for=192.0.2.1"),
            403,
        ),
        (
            "x-forwarded-for",
            with_header(good(), "x-forwarded-for", "192.0.2.1"),
            403,
        ),
        (
            "x-forwarded-host",
            with_header(good(), "x-forwarded-host", "owner.example"),
            403,
        ),
        (
            "x-forwarded-proto",
            with_header(good(), "x-forwarded-proto", "https"),
            403,
        ),
        (
            "authorization",
            with_header(good(), "authorization", "Bearer owner-token"),
            401,
        ),
        (
            "body over limit",
            route_post(&o, path, &format!("{{\"x\":\"{}\"}}", "a".repeat(4096))),
            413,
        ),
        ("query", route_post(&o, "/v1/example/thing?x=1", "{}"), 400),
        (
            "no session",
            json_post(path, "", Some(&o.csrf), "{}", Some(ORIGIN)),
            401,
        ),
        (
            "unknown session",
            json_post(
                path,
                &format!("{OWNER_COOKIE}=not-a-session"),
                Some(&o.csrf),
                "{}",
                Some(ORIGIN),
            ),
            401,
        ),
    ];
    for (name, request, status) in cases {
        let response = call(&app, request).await;
        assert_eq!(response.status(), status, "{name}: {}", response.body());
    }
    let setup = hyper::Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "127.0.0.1:8790")
        .header("origin", "http://127.0.0.1:8790")
        .header("content-type", "application/json")
        .body("{}".to_owned())
        .unwrap();
    let response = app.route(Context::Setup, peer(), setup).await;
    assert_eq!(response.status(), 404, "setup listener");
    assert_eq!(routes.calls(), 0);
    assert_eq!(audit_events(&dir).len(), before);
    assert_eq!(call(&app, good()).await.status(), 200);
    assert_eq!(routes.calls(), 1);
}

#[tokio::test]
async fn owner_route_requires_csrf() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 162).await;
    let routes = TestRoutes::new(RouteMode::Reply(OwnerRouteStatus::Ok, "{}".into()));
    install(&app, None, Some(&routes));
    let path = "/v1/example/thing";
    let missing = json_post(path, &o.cookie, None, "{}", Some(ORIGIN));
    assert_generic(&call(&app, missing).await, 403);
    let bad = json_post(
        path,
        &o.cookie,
        Some("not-the-session-csrf"),
        "{}",
        Some(ORIGIN),
    );
    assert_generic(&call(&app, bad).await, 403);
    assert_eq!(routes.calls(), 0);
    let ok = call(&app, route_post(&o, path, "{\"k\":1}")).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(
        *routes.seen.lock(),
        [(path.to_owned(), "{\"k\":1}".to_owned())]
    );
}

#[tokio::test]
async fn owner_route_handler_failures_are_generic() {
    let (dir, app, _) = make();
    app.set_hook_timeout_for_test(Duration::from_millis(50));
    let o = signed_in_owner(&app, 163).await;
    let routes = TestRoutes::new(RouteMode::Fail);
    install(&app, None, Some(&routes));
    let path = "/v1/example/thing";
    assert_generic(&call(&app, route_post(&o, path, "{}")).await, 500);
    routes.set(RouteMode::Panic);
    assert_generic(&call(&app, route_post(&o, path, "{}")).await, 503);
    routes.set(RouteMode::Missing);
    assert_generic(&call(&app, route_post(&o, path, "{}")).await, 404);
    routes.set(RouteMode::Reply(OwnerRouteStatus::Ok, "not json".into()));
    assert_generic(&call(&app, route_post(&o, path, "{}")).await, 500);
    routes.set(RouteMode::Reply(
        OwnerRouteStatus::Ok,
        format!("\"{}\"", "a".repeat(8 * 1024)),
    ));
    assert_generic(&call(&app, route_post(&o, path, "{}")).await, 500);
    routes.set(RouteMode::Wait);
    assert_generic(&call(&app, route_post(&o, path, "{}")).await, 503);
    routes.entered.notified().await;
    routes.resume.notify_one();
    routes.set(RouteMode::Reply(
        OwnerRouteStatus::Ok,
        format!("\"{}\"", "a".repeat(8 * 1024 - 2)),
    ));
    assert_eq!(call(&app, route_post(&o, path, "{}")).await.status(), 200);
    assert_eq!(routes.calls(), 7);
    let audit = std::fs::read_to_string(dir.path().join("auth/owner-audit.jsonl")).unwrap();
    assert!(!audit.contains("must not leak"));
    let outcomes: Vec<_> = events_of(&dir, "owner_route", "")
        .iter()
        .map(|e| {
            (
                e["status"].as_u64().unwrap(),
                e["outcome"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            (500, "error".to_owned()),
            (503, "failed".to_owned()),
            (404, "not_found".to_owned()),
            (500, "invalid_reply".to_owned()),
            (500, "invalid_reply".to_owned()),
            (503, "timeout".to_owned()),
            (200, "ok".to_owned()),
        ]
    );
}

#[tokio::test]
async fn owner_route_reply_has_only_gateway_headers() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 164).await;
    let routes = TestRoutes::new(RouteMode::Reply(
        OwnerRouteStatus::Conflict,
        "{\"state\":\"busy\"}".into(),
    ));
    install(&app, None, Some(&routes));
    let builtin = call(
        &app,
        json_post(
            "/v1/grants/revoke",
            &o.cookie,
            Some(&o.csrf),
            r#"{"grant_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV"}"#,
            Some(ORIGIN),
        ),
    )
    .await;
    let response = call(&app, route_post(&o, "/v1/example/thing", "{}")).await;
    assert_eq!(response.status(), 409);
    assert_eq!(response.body(), "{\"state\":\"busy\"}");
    assert_eq!(response.headers()["content-type"], "application/json");
    let mut names: Vec<_> = response.headers().keys().map(|k| k.as_str()).collect();
    let mut expected: Vec<_> = builtin.headers().keys().map(|k| k.as_str()).collect();
    names.sort();
    expected.sort();
    assert_eq!(names, expected);
    for forbidden in ["set-cookie", "location", "www-authenticate"] {
        assert!(!response.headers().contains_key(forbidden));
    }
    assert!(!names.iter().any(|n| n.starts_with("access-control-")));
    for (status, code) in [
        (OwnerRouteStatus::Ok, 200),
        (OwnerRouteStatus::BadRequest, 400),
        (OwnerRouteStatus::Unauthorized, 401),
        (OwnerRouteStatus::Forbidden, 403),
        (OwnerRouteStatus::NotFound, 404),
        (OwnerRouteStatus::TooManyRequests, 429),
        (OwnerRouteStatus::InternalError, 500),
        (OwnerRouteStatus::Unavailable, 503),
    ] {
        routes.set(RouteMode::Reply(status, "[]".into()));
        let response = call(&app, route_post(&o, "/v1/example/thing", "{}")).await;
        assert_eq!(response.status(), code);
        assert_eq!(response.body(), "[]");
    }
    let receipts = events_of(&dir, "owner_route", "");
    assert_eq!(receipts.len(), routes.calls());
    for receipt in &receipts {
        assert_eq!(keys(receipt), ["outcome", "owner", "prefix", "status"]);
        assert_eq!(receipt["prefix"], "/v1/example/");
    }
}

#[tokio::test]
async fn owner_route_password_check_counts_toward_sign_in_limits() {
    let (dir, app, clock) = make();
    let o = signed_in_owner(&app, 165).await;
    let routes = TestRoutes::new(RouteMode::Password);
    install(&app, None, Some(&routes));
    let a: std::net::IpAddr = "192.0.2.30".parse().unwrap();
    let wrong = call_from(
        &app,
        "192.0.2.30:5000",
        route_post(
            &o,
            "/v1/example/check",
            r#"{"password":"wrong password value"}"#,
        ),
    )
    .await;
    assert_eq!(wrong.status(), 200);
    assert_eq!(wrong.body(), r#"{"ok":false}"#);
    assert_eq!(app.state.lock().limits.source_failures(a), 1);
    assert_eq!(app.state.lock().limits.source_failures(peer().ip()), 0);
    clock.0.store(1002, Ordering::SeqCst);
    let right = call_from(
        &app,
        "192.0.2.30:5000",
        route_post(
            &o,
            "/v1/example/check",
            &serde_json::json!({ "password": PASSWORD }).to_string(),
        ),
    )
    .await;
    assert_eq!(right.status(), 200, "{}", right.body());
    assert_eq!(right.body(), r#"{"ok":true}"#);
    let audit = std::fs::read_to_string(dir.path().join("auth/owner-audit.jsonl")).unwrap();
    assert!(!audit.contains(PASSWORD));
    assert!(!audit.contains("wrong password value"));
}

// ---------- 6.1 item 10: path safety ----------

#[tokio::test]
async fn owner_route_path_safety_refuses_aliases() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 166).await;
    let routes = TestRoutes::new(RouteMode::Reply(OwnerRouteStatus::Ok, "{}".into()));
    install(&app, None, Some(&routes));
    let r = pending(&app, &o);
    let grants_before = app
        .pairing_store
        .lock()
        .list_grants(&o.owner)
        .unwrap()
        .len();
    let before = audit_events(&dir).len();
    for path in [
        "/v1/example/../grants",
        "/v1/example/%2e%2e/grants",
        "/v1/example/%2E%2E/",
        "/v1/example/a%2fb",
        "/v1/example/a%2Fb",
        "/v1/example/a%5cb",
        "/v1/example/a%5Cb",
        "/v1/example//x",
        "/v1/example/./x",
        "/v1/example/x/.",
        "/v1/example/a%00b",
        "/v1/example/a%1fb",
        "/v1/example/a%7fb",
        "/V1/example/x",
        "/v1/Example/x",
        "/V1/EXAMPLE/",
    ] {
        for request in [
            route_post(&o, path, "{}"),
            req("GET", path, ORIGIN, &o.cookie, &[]),
        ] {
            let response = call(&app, request).await;
            assert_eq!(response.status(), 404, "{path}");
        }
    }
    for raw in [
        "/v1/example/a\u{1}b",
        "/v1/example/a\u{7f}b",
        "/v1/example/a\\b",
    ] {
        assert!(
            raw.parse::<hyper::Uri>().is_err() || !routes::mount_path_is_safe(raw),
            "{raw:?}"
        );
        assert!(!routes::mount_path_is_safe(raw), "{raw:?}");
    }
    assert_eq!(routes.calls(), 0);
    assert_eq!(audit_events(&dir).len(), before);
    assert_eq!(state(&app, &o, &r), "pending");
    assert_eq!(
        app.pairing_store
            .lock()
            .list_grants(&o.owner)
            .unwrap()
            .len(),
        grants_before
    );
}

// ---------- 6.1 item 11: audit schema ----------

#[tokio::test]
async fn owner_route_audit_schema_is_fixed() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 167).await;
    let routes = TestRoutes::new(RouteMode::Audit);
    install(&app, None, Some(&routes));
    let response = call(&app, route_post(&o, "/v1/example/audit", "{}")).await;
    assert_eq!(response.status(), 200, "{}", response.body());
    let results: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(
        results["results"],
        serde_json::json!([true, false, false, false, false, false, false, false, false, true])
    );
    let written = events_of(&dir, "owner_route_event", "");
    assert_eq!(written.len(), 2);
    assert_eq!(written[0]["event"], "example_check");
    assert_eq!(written[1]["event"], "example_decision");
    assert_eq!(written[1]["outcome"], "denied");
    assert_eq!(written[1]["args_digest"], DIGEST);
    for event in &written {
        assert_eq!(
            keys(event),
            [
                "args_digest",
                "event",
                "outcome",
                "owner",
                "prefix",
                "reason",
                "request_id"
            ]
        );
    }
}

#[tokio::test]
async fn owner_route_session_ref_matches_gate() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 168).await;
    let gate = TestGate::new(false, GateMode::Allow);
    let routes = TestRoutes::new(RouteMode::SessionRef);
    install(&app, Some(&gate), Some(&routes));
    let response = call(&app, route_post(&o, "/v1/example/session", "{}")).await;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    let r = pending(&app, &o);
    assert_eq!(
        call(&app, json_decision(&o, &r, "approve")).await.status(),
        200
    );
    let expected = session::storage_key(&session_id(&o.cookie));
    assert_eq!(body["session_ref"], expected.as_str());
    assert_eq!(gate.last().session_ref.as_deref(), Some(expected.as_str()));
    assert_eq!(body["subject"], o.owner.subject.as_str());
}

// ---------- 6.1 item 12: hook snapshot ----------

#[tokio::test]
async fn hooks_are_read_once_per_request() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 169).await;
    let first = TestGate::new(false, GateMode::Wait);
    let second = TestGate::new(false, GateMode::Refuse);
    let first_routes = TestRoutes::new(RouteMode::Wait);
    let second_routes = TestRoutes::new(RouteMode::Missing);
    install(&app, Some(&first), Some(&first_routes));
    let r = pending(&app, &o);

    let approve = {
        let (app, request) = (app.clone(), json_decision(&o, &r, "approve"));
        tokio::spawn(async move { app.route(Context::PublicTls, peer(), request).await })
    };
    let route = {
        let (app, request) = (app.clone(), route_post(&o, "/v1/example/x", "{}"));
        tokio::spawn(async move { app.route(Context::PublicTls, peer(), request).await })
    };
    first.entered.notified().await;
    first_routes.entered.notified().await;
    install(&app, Some(&second), Some(&second_routes));
    first.resume.notify_one();
    first_routes.resume.notify_one();
    let approve = approve.await.unwrap();
    let route = route.await.unwrap();
    assert_eq!(approve.status(), 200, "{}", approve.body());
    assert_eq!(route.status(), 200, "{}", route.body());
    assert_eq!(state(&app, &o, &r), "approved");
    assert_eq!((second.calls(), second_routes.calls()), (0, 0));

    let r = pending(&app, &o);
    assert_eq!(
        call(&app, json_decision(&o, &r, "approve")).await.status(),
        403
    );
    assert_eq!(
        call(&app, route_post(&o, "/v1/example/x", "{}"))
            .await
            .status(),
        404
    );
    assert_eq!((second.calls(), second_routes.calls()), (1, 1));
    assert_eq!((first.calls(), first_routes.calls()), (1, 1));
}

// ---------- bounded hook tasks ----------

#[tokio::test]
async fn hook_task_limit_refuses_without_calling_hooks() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 170).await;
    let gate = TestGate::new(false, GateMode::Allow);
    let routes = TestRoutes::new(RouteMode::Reply(OwnerRouteStatus::Ok, "{}".into()));
    install(&app, Some(&gate), Some(&routes));
    let held = app
        .hook_jobs
        .clone()
        .acquire_many_owned(HOOK_TASK_LIMIT as u32)
        .await
        .unwrap();
    let r = pending(&app, &o);
    assert_generic(&call(&app, json_decision(&o, &r, "approve")).await, 503);
    assert_generic(
        &call(&app, route_post(&o, "/v1/example/x", "{}")).await,
        503,
    );
    assert_eq!((gate.calls(), routes.calls()), (0, 0));
    assert_eq!(state(&app, &o, &r), "pending");
    assert_eq!(
        events_of(&dir, "approval_gate", &r.needs.request_id)[0]["reason"],
        "hook_busy"
    );
    drop(held);
    assert_eq!(
        call(&app, json_decision(&o, &r, "approve")).await.status(),
        200
    );
    assert_eq!(
        call(&app, route_post(&o, "/v1/example/x", "{}"))
            .await
            .status(),
        200
    );
    assert_eq!((gate.calls(), routes.calls()), (1, 1));
}

#[tokio::test]
async fn hook_task_limit_refuses_before_password_check() {
    let (dir, app, _) = make();
    let o = signed_in_owner(&app, 173).await;
    let gate = TestGate::new(true, GateMode::Allow);
    install(&app, Some(&gate), None);
    let held = app
        .hook_jobs
        .clone()
        .acquire_many_owned(HOOK_TASK_LIMIT as u32)
        .await
        .unwrap();
    let r = pending(&app, &o);
    let response = call_from(
        &app,
        "192.0.2.30:5000",
        form_decision(&o, &r, "approve", &[("password", "wrong password value")]),
    )
    .await;
    assert_generic(&response, 503);
    assert_eq!(
        app.state
            .lock()
            .limits
            .source_failures("192.0.2.30".parse().unwrap()),
        0
    );
    assert_eq!(gate.calls(), 0);
    assert_eq!(state(&app, &o, &r), "pending");
    assert_eq!(
        events_of(&dir, "approval_gate", &r.needs.request_id)[0]["reason"],
        "hook_busy"
    );
    drop(held);
    let response = call_from(
        &app,
        "192.0.2.30:5000",
        form_decision(&o, &r, "approve", &[("password", PASSWORD)]),
    )
    .await;
    assert_eq!(response.status(), 200, "{}", response.body());
    assert_eq!(gate.calls(), 1);
}

struct CountingPlane {
    hits: AtomicUsize,
}

#[async_trait::async_trait]
impl OperatorPlaneHandler for CountingPlane {
    async fn handle(
        &self,
        _req: OperatorPlaneRequest<'_>,
    ) -> anyhow::Result<Option<OwnerRouteReply>> {
        self.hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Some(OwnerRouteReply {
            status: OwnerRouteStatus::Ok,
            body: "{}".into(),
        }))
    }
}

#[tokio::test]
async fn operator_plane_unpairs_without_an_owner_session() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 181).await;
    let plane_bind = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plane_addr = plane_bind.local_addr().unwrap();
    drop(plane_bind);
    let counter = Arc::new(CountingPlane {
        hits: AtomicUsize::new(0),
    });
    let hooks = Arc::new(
        base_hooks().with_operator_plane(OperatorPlane::new(plane_addr, counter.clone()).unwrap()),
    );
    assert!(matches!(
        hooks.close_live_device_socket(&o.device, LiveSocketClose::Suspend),
        Err(EmbedderError::NotAttached)
    ));
    app.install_operator_hooks(hooks.clone());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = _dir.path().join("cert.pem");
    let key_path = _dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let tls = Arc::new(crate::tls::ReloadableTls::load(&cert_path, &key_path).unwrap());
    let setup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(transport::serve(app.clone(), setup, public, tls, rx));
    let mut attached = false;
    for _ in 0..50 {
        if hooks
            .close_live_device_socket("not-a-live-socket", LiveSocketClose::LeaseRenewalFailed)
            .is_ok()
        {
            attached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(attached, "gateway did not attach operator hooks");
    let exchange = |request: &'static str| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(plane_addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let plain =
        exchange("GET /operator/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await;
    assert!(plain.starts_with("HTTP/1.1 200"), "{plain}");
    assert_eq!(counter.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    let cooked = exchange(
        "GET /operator/status HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: owner=session\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(cooked.starts_with("HTTP/1.1 401"), "{cooked}");
    assert_eq!(counter.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    let mut other = o.owner.clone();
    other.subject.push_str("-other");
    assert!(matches!(
        hooks.unpair_device(&other, &o.device).await,
        Err(EmbedderError::UnknownOwner)
    ));
    assert!(app
        .pairing_store
        .lock()
        .list(&o.owner)
        .unwrap()
        .iter()
        .any(|device| device.device_id == o.device));
    hooks.unpair_device(&o.owner, &o.device).await.unwrap();
    assert!(!app
        .pairing_store
        .lock()
        .list(&o.owner)
        .unwrap()
        .iter()
        .any(|device| device.device_id == o.device));
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn json_approve_stores_an_owner_grant_signature() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 182).await;
    let gate = TestGate::new(false, GateMode::Allow);
    install(&app, Some(&gate), None);
    let r = pending(&app, &o);
    let signature = "ab".repeat(64);
    let body = serde_json::json!({
        "request_id": r.needs.request_id,
        "args_digest": r.needs.args_digest,
        "decision": "approve",
        "grant_signature": signature,
        "signer_id": "owner.key",
    })
    .to_string();
    let response = call(
        &app,
        json_post(
            &decision_path(&r),
            &o.cookie,
            Some(&o.csrf),
            &body,
            Some(ORIGIN),
        ),
    )
    .await;
    assert_eq!(response.status(), 200, "{}", response.body());
    let saved = app
        .pairing_store
        .lock()
        .approval_detail(&o.owner, &r.needs.request_id, 1_000_001)
        .unwrap();
    assert_eq!(saved.state, "approved");
    assert_eq!(saved.grant_signature.as_deref(), Some(signature.as_str()));
    assert_eq!(saved.signer_id.as_deref(), Some("owner.key"));
    assert_eq!(
        gate.last().grant_signature.as_deref(),
        Some(signature.as_str())
    );
    assert_eq!(gate.last().signer_id.as_deref(), Some("owner.key"));
    assert_eq!(gate.last().channel, ApprovalChannel::Json);
    let parsed: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    assert_eq!(parsed["state"], "approved");
    assert_eq!(parsed["execution_available"], false);
}

#[tokio::test]
async fn json_approve_rejects_a_partial_or_short_grant_signature() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 183).await;
    for body in [
        serde_json::json!({
            "request_id": "placeholder",
            "args_digest": "placeholder",
            "decision": "approve",
            "grant_signature": "ab".repeat(64),
        }),
        serde_json::json!({
            "request_id": "placeholder",
            "args_digest": "placeholder",
            "decision": "approve",
            "grant_signature": "ab".repeat(32),
            "signer_id": "owner.key",
        }),
    ] {
        let r = pending(&app, &o);
        let mut body = body;
        body["request_id"] = r.needs.request_id.clone().into();
        body["args_digest"] = r.needs.args_digest.clone().into();
        let response = call(
            &app,
            json_post(
                &decision_path(&r),
                &o.cookie,
                Some(&o.csrf),
                &body.to_string(),
                Some(ORIGIN),
            ),
        )
        .await;
        assert_eq!(response.status(), 400, "{}", response.body());
        assert_eq!(state(&app, &o, &r), "pending");
    }
}

#[tokio::test]
async fn approval_page_signs_in_the_browser_and_states_plaintext() {
    let (_dir, app, _) = make();
    let o = signed_in_owner(&app, 184).await;
    let r = pending(&app, &o);
    let page = call(
        &app,
        req(
            "GET",
            &format!("/approvals/{}", r.needs.request_id),
            ORIGIN,
            &o.cookie,
            &[],
        ),
    )
    .await;
    assert_eq!(page.status(), 200, "{}", page.body());
    let csp = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    let body = page.body();
    assert!(body.contains("/owner/grant-signer.js"));
    assert!(body.contains(&format!("data-request-id=\"{}\"", r.needs.request_id)));
    assert!(body.contains(&format!("data-args-digest=\"{}\"", r.needs.args_digest)));
    assert!(body.contains(&format!("data-device-id=\"{}\"", r.needs.device_id)));
    assert!(body.contains(&format!("data-expires-at=\"{}\"", r.needs.expires_at)));
    assert!(body.contains(&format!("data-nonce=\"{}\"", r.needs.nonce)));
    assert!(body.contains("id=\"owner-grant-approve\""));
    assert!(body.contains(fintether_protocol::TOOL_ARGUMENTS_ARE_PLAINTEXT));
    assert!(body.contains("A password does not replace"));
    assert!(!body.contains("type=\"password\""));
    let script = call(
        &app,
        req("GET", "/owner/grant-signer.js", ORIGIN, &o.cookie, &[]),
    )
    .await;
    assert_eq!(script.status(), 200);
    assert_eq!(
        script.headers()["content-type"],
        "application/javascript; charset=utf-8"
    );
    assert!(script
        .body()
        .contains(r#"{"args_digest":"sha256:ab","device_id":"device","expires_at":5000,"nonce":"nonce","request_id":"req-1"}"#));
    let anonymous = call(&app, req("GET", "/owner/grant-signer.js", ORIGIN, "", &[])).await;
    assert_eq!(anonymous.status(), 401);
}
