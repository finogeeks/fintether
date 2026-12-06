use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use fintether_protocol::envelope::{
    now_ms, validate_timestamp, Envelope, EnvelopePayload, SignablePayload,
};
use fintether_protocol::keys::verify_signature;
use futures::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

use crate::auth_flow::{auth_rejection_close, DeviceRevokedError, DuplicateSessionError};
use crate::http_auth::{http_admin_required, unauthorized_response};
use crate::router::CallRouter;
use crate::state::{GatewayState, SharedState};
use crate::traits::{AuditSink, Authority, Notifier, PresenceStore};
use fintether_protocol::WS_FRAME_CHANNEL_CAP;

pub struct GatewayConfig {
    pub bind: SocketAddr,
    pub http_bind: SocketAddr,
    pub mcp_bind: Option<SocketAddr>,
}

pub struct Gateway {
    pub config: GatewayConfig,
    pub state: SharedState,
    pub authority: Arc<dyn Authority>,
    pub presence: Arc<dyn PresenceStore>,
    pub notifier: Arc<dyn Notifier>,
    pub audit: Arc<dyn AuditSink>,
    pub tls: Option<Arc<crate::tls::ReloadableTls>>,
}

impl Gateway {
    pub fn router(&self) -> CallRouter {
        CallRouter {
            state: self.state.clone(),
            authority: self.authority.clone(),
            presence: self.presence.clone(),
            notifier: self.notifier.clone(),
            audit: self.audit.clone(),
        }
    }

    fn device_has_live_session(&self, device_id: &str) -> bool {
        self.state.sessions.lock().contains_key(device_id)
    }

    async fn device_online_flags(&self, device_id: &str) -> (bool, bool) {
        let online = self.presence.is_online(device_id).await.unwrap_or(false);
        let callable = online && self.device_has_live_session(device_id);
        (online, callable)
    }

    pub async fn kick_device_session(&self, device_id: &str, code: u16) {
        let removed = self.state.sessions.lock().remove(device_id);
        if let Some(sess) = removed {
            if let Some(tx) = sess.session_close {
                let reason = if code == fintether_protocol::WS_CLOSE_KEY_COPIED {
                    "key_copied".into()
                } else {
                    "session_revoked".into()
                };
                let _ = tx.send((code, reason)).await;
            }
        }
        self.router().fail_pending_for_device(device_id);
        let _ = self.presence.mark_offline(device_id).await;
    }

    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        crate::tls::listen_requires_tls_or_proxy_flag(self.tls.as_deref())?;
        let ws_listener = TcpListener::bind(self.config.bind).await?;
        let http_self = self.clone();
        let http_listener = TcpListener::bind(self.config.http_bind)
            .await
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AddrInUse {
                    anyhow::anyhow!(
                        "cannot listen on {}: address already in use; pass a different address with --http-bind (default 127.0.0.1:8788)",
                        self.config.http_bind
                    )
                } else {
                    error.into()
                }
            })?;
        let http_tls = self.tls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = http_listener.accept().await else {
                    break;
                };
                let gw = http_self.clone();
                let tls = http_tls.clone();
                tokio::spawn(async move {
                    if let Some(tls) = tls {
                        match tls.accept(stream).await {
                            Ok(s) => {
                                if let Err(e) = gw.serve_http(s).await {
                                    warn!("http error: {e}");
                                }
                            }
                            Err(e) => warn!("tls accept: {e}"),
                        }
                    } else if let Err(e) = gw.serve_http(stream).await {
                        warn!("http error: {e}");
                    }
                });
            }
        });

        info!("gateway ws on {}", self.config.bind);
        info!("gateway http on {}", self.config.http_bind);

        if let Some(mcp_bind) = self.config.mcp_bind {
            let gw = self.clone();
            let mcp_tls = self.tls.clone();
            tokio::spawn(async move {
                if let Err(e) = crate::mcp::run_mcp_http(mcp_bind, gw, mcp_tls).await {
                    warn!("mcp server exited: {e}");
                }
            });
        }

        let ws_tls = self.tls.clone();
        loop {
            let (stream, _) = ws_listener.accept().await?;
            let gw = self.clone();
            let tls = ws_tls.clone();
            tokio::spawn(async move {
                let r = if let Some(tls) = tls {
                    match tls.accept(stream).await {
                        Ok(s) => gw.accept_ws_stream(s).await,
                        Err(e) => Err(e),
                    }
                } else {
                    gw.accept_ws_stream(stream).await
                };
                if let Err(e) = r {
                    warn!("ws session error: {e}");
                }
            });
        }
    }

    async fn accept_ws_stream<S>(&self, stream: S) -> anyhow::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let ws = accept_async(stream).await?;
        let (mut sink, mut stream) = ws.split();
        let (out_tx, mut out_rx) = mpsc::channel::<String>(WS_FRAME_CHANNEL_CAP);
        let (ping_tx, mut ping_rx) = mpsc::channel::<Vec<u8>>(WS_FRAME_CHANNEL_CAP);
        let router = self.router();

        let (close_tx, mut close_rx) = mpsc::channel::<(u16, String)>(2);
        let forward = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(text) = out_rx.recv() => {
                        sink.send(Message::Text(text)).await?;
                    }
                    Some(payload) = ping_rx.recv() => {
                        sink.send(Message::Pong(payload)).await?;
                    }
                    Some((code, reason)) = close_rx.recv() => {
                        let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame {
                            code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(code),
                            reason: reason.into(),
                        };
                        sink.send(Message::Close(Some(frame))).await?;
                        let _ = sink.flush().await;
                        let _ = sink.close().await;
                        break;
                    }
                    else => break,
                }
            }
            Ok::<_, anyhow::Error>(())
        });

        let connection_id = uuid::Uuid::new_v4();
        let mut authenticated_device: Option<String> = None;
        let mut device_pk: Option<VerifyingKey> = None;
        let mut authenticated = false;
        let mut close_with_code: Option<u16> = None;
        let idle = Duration::from_secs(95);
        let pre_auth_idle = pre_auth_idle_timeout();

        loop {
            let msg = if authenticated {
                match tokio::time::timeout(idle, stream.next()).await {
                    Ok(m) => m,
                    Err(_) => {
                        warn!("ws idle timeout — closing stale session");
                        break;
                    }
                }
            } else {
                match tokio::time::timeout(pre_auth_idle, stream.next()).await {
                    Ok(m) => m,
                    Err(_) => {
                        warn!("ws pre-auth idle timeout — closing connection");
                        let _ = self
                            .audit
                            .record_event(
                                "auth_failure",
                                json!({ "reason": "pre_auth_idle_timeout" }),
                            )
                            .await;
                        break;
                    }
                }
            };
            let msg = match msg {
                None => break,
                Some(Ok(m)) => m,
                Some(Err(e)) => {
                    warn!("ws read error: {e}");
                    break;
                }
            };
            let text = match msg {
                Message::Text(t) => t,
                Message::Close(_) => break,
                Message::Ping(p) => {
                    let _ = ping_tx.send(p.to_vec()).await;
                    continue;
                }
                Message::Pong(_) => continue,
                _ => continue,
            };

            let env: Envelope = serde_json::from_str(&text)?;
            if !validate_timestamp(env.ts_unix_ms, now_ms()) {
                continue;
            }

            if authenticated {
                let Some(pk) = device_pk else {
                    warn!("missing device pk after auth");
                    break;
                };
                if env.device_id != *authenticated_device.as_ref().unwrap_or(&String::new()) {
                    warn!("authenticated frame device_id mismatch");
                    continue;
                }
                let Some(sig_b64) = &env.sig else {
                    warn!("device frame missing signature (dropping)");
                    continue;
                };
                let bytes = match env.signable_bytes() {
                    Ok(b) => b,
                    Err(e) => {
                        warn!("signable_bytes: {e}");
                        continue;
                    }
                };
                let sig = B64.decode(sig_b64).unwrap_or_default();
                if !verify_signature(&pk, &bytes, &sig) {
                    warn!("device sig invalid — dropping connection");
                    break;
                }
            }

            match &env.payload {
                EnvelopePayload::Hello(hello) => {
                    if authenticated {
                        continue;
                    }
                    device_pk = Some(VerifyingKey::from_bytes(
                        &hex::decode(&hello.public_key)?
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("pk"))?,
                    )?);
                    match self.begin_device_auth(hello, out_tx.clone()).await {
                        Ok(challenge) => {
                            self.send_challenge(&out_tx, &hello.device_id, challenge)
                                .await?;
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let (code, reason) = auth_rejection_close(&msg);
                            let _ = self
                                .audit
                                .record_event(
                                    "auth_failure",
                                    json!({
                                        "device_id": hello.device_id,
                                        "reason": msg,
                                        "close_code": code,
                                    }),
                                )
                                .await;
                            close_with_code = Some(code);
                            let _ = close_tx.send((code, reason)).await;
                            break;
                        }
                    }
                }
                EnvelopePayload::AuthProof(proof) => {
                    if authenticated {
                        continue;
                    }
                    match self.complete_device_auth(proof, connection_id).await {
                        Ok(mut session) => {
                            let id = session.device_id.clone();
                            let user_id = session.user_id.clone();
                            session.session_close = Some(close_tx.clone());
                            self.state.sessions.lock().insert(id.clone(), session);
                            let _ = self.presence.mark_online(&id, &user_id).await;
                            authenticated = true;
                            authenticated_device = Some(id.clone());
                            let welcome = router
                                .welcome_device(&id, &uuid::Uuid::new_v4().to_string(), &user_id)
                                .await?;
                            router
                                .send_to_device(
                                    &id,
                                    EnvelopePayload::Welcome(welcome),
                                    &uuid::Uuid::new_v4().to_string(),
                                )
                                .await?;
                        }
                        Err(e) => {
                            warn!("auth proof rejected: {e}");
                            let msg = e.to_string();
                            let (code, reason) =
                                if e.downcast_ref::<DuplicateSessionError>().is_some() {
                                    (
                                        fintether_protocol::WS_CLOSE_DUPLICATE_SESSION,
                                        "duplicate_session".to_string(),
                                    )
                                } else if e.downcast_ref::<DeviceRevokedError>().is_some() {
                                    (
                                        fintether_protocol::WS_CLOSE_DEVICE_REVOKED,
                                        "device permanently revoked; re-enrollment denied"
                                            .to_string(),
                                    )
                                } else {
                                    auth_rejection_close(&msg)
                                };
                            close_with_code = Some(code);
                            let _ = close_tx.send((code, reason)).await;
                            let _ = self
                                .audit
                                .record_event(
                                    "auth_failure",
                                    json!({
                                        "device_id": proof.device_id,
                                        "reason": msg,
                                        "close_code": code,
                                    }),
                                )
                                .await;
                            break;
                        }
                    }
                }
                EnvelopePayload::Heartbeat { policy_version, .. } => {
                    if !authenticated {
                        continue;
                    }
                    if let Some(id) = &authenticated_device {
                        let _ = self.presence.refresh(id).await;
                        if let Some(pv) = policy_version {
                            self.state
                                .device_policy_version
                                .lock()
                                .insert(id.clone(), pv.clone());
                        }
                    }
                }
                EnvelopePayload::Mcp(frame) if authenticated => {
                    if let Some(result) = &frame.result {
                        let dev = authenticated_device.as_deref().unwrap_or_default();
                        if let Some(id) = frame.id.as_ref().and_then(|v| v.as_str()) {
                            if let crate::router::PendingDelivery::WrongDevice {
                                expected,
                                got,
                                call_id,
                            } = router.complete_pending(id, dev, result.clone())
                            {
                                let _ = self
                                    .audit
                                    .record_event(
                                        "forbidden",
                                        json!({
                                            "reason": "wrong_device_tool_result",
                                            "call_id": call_id,
                                            "expected_device_id": expected,
                                            "got_device_id": got,
                                        }),
                                    )
                                    .await;
                            }
                        } else if let Some(call_id) = result.get("call_id").and_then(|v| v.as_str())
                        {
                            let _ = router.complete_pending(call_id, dev, result.clone());
                        }
                    }
                }
                EnvelopePayload::TaskResult(result) if authenticated => {
                    let dev = authenticated_device.as_deref().unwrap_or_default();
                    match router.store_task_result_if_accepted(dev, result) {
                        Ok(()) => {
                            if matches!(
                                result.status,
                                fintether_protocol::task::TaskStatus::Succeeded
                                    | fintether_protocol::task::TaskStatus::Failed
                                    | fintether_protocol::task::TaskStatus::Denied
                                    | fintether_protocol::task::TaskStatus::TimedOut
                                    | fintether_protocol::task::TaskStatus::Cancelled
                                    | fintether_protocol::task::TaskStatus::DeviceOffline
                            ) {
                                router.complete_task_caller(&result.call_id);
                            }
                            let val = serde_json::to_value(result)?;
                            let _ = router.complete_pending(&result.call_id, dev, val);
                        }
                        Err(crate::router::TaskResultReject::WrongDevice) => {
                            let expected = router.task_device_for_call(&result.call_id);
                            let _ = self
                                .audit
                                .record_event(
                                    "forbidden",
                                    json!({
                                        "reason": "wrong_device_task_result",
                                        "call_id": result.call_id,
                                        "expected_device_id": expected,
                                        "got_device_id": dev,
                                    }),
                                )
                                .await;
                        }
                        Err(crate::router::TaskResultReject::UnknownCall) => {
                            let _ = self
                                .audit
                                .record_event(
                                    "forbidden",
                                    json!({
                                        "reason": "unknown_task_result",
                                        "call_id": result.call_id,
                                        "got_device_id": dev,
                                    }),
                                )
                                .await;
                        }
                        Err(crate::router::TaskResultReject::Duplicate) => {
                            let _ = self
                                .audit
                                .record_event(
                                    "forbidden",
                                    json!({
                                        "reason": "duplicate_task_result",
                                        "call_id": result.call_id,
                                        "got_device_id": dev,
                                    }),
                                )
                                .await;
                        }
                    }
                }
                EnvelopePayload::TaskProgress(_) if authenticated => {}
                _ => {}
            }
        }

        if let Some(id) = authenticated_device.filter(|_| authenticated) {
            let (user_id, remove) = {
                let mut sessions = self.state.sessions.lock();
                let remove = sessions
                    .get(&id)
                    .map(|s| s.connection_id == connection_id)
                    .unwrap_or(false);
                let user_id = sessions.get(&id).map(|s| s.user_id.clone());
                if remove {
                    sessions.remove(&id);
                }
                (user_id, remove)
            };
            if remove {
                router.fail_pending_for_device(&id);
                let _ = self.presence.mark_offline(&id).await;
                let _ = self
                    .audit
                    .record_event(
                        "disconnect",
                        json!({
                            "device_id": id,
                            "user_id": user_id,
                            "connection_id": connection_id.to_string(),
                        }),
                    )
                    .await;
            }
        }

        if close_with_code.is_some() {
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(msg) = stream.next().await {
                    match msg {
                        Ok(Message::Close(_)) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            })
            .await;
            let _ = tokio::time::timeout(Duration::from_secs(3), forward).await;
        } else {
            drop(close_tx);
            drop(out_tx);
            let _ = tokio::time::timeout(Duration::from_secs(1), forward).await;
        }
        Ok(())
    }

    async fn serve_http<S>(&self, stream: S) -> anyhow::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use hyper::body::Incoming;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper::{Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;

        let io = TokioIo::new(stream);
        let gw = self;
        http1::Builder::new()
            .serve_connection(
                io,
                service_fn(move |req: Request<Incoming>| {
                    let gw = gw;
                    async move {
                        match gw.route_http(req).await {
                            Ok(resp) => Ok::<_, hyper::Error>(resp),
                            Err(e) => {
                                let body = json!({ "error": e.to_string() }).to_string();
                                Ok(Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .header("content-type", "application/json")
                                    .body(body)
                                    .expect("error response body"))
                            }
                        }
                    }
                }),
            )
            .await?;
        Ok(())
    }

    async fn route_http(
        &self,
        req: hyper::Request<hyper::body::Incoming>,
    ) -> anyhow::Result<hyper::Response<String>> {
        use http_body_util::BodyExt;
        use hyper::{Method, Response, StatusCode};

        let uri = req.uri().clone();
        let path = uri.path().to_string();
        let method = req.method().clone();
        let router = self.router();

        if let Err(msg) = http_admin_required(&req) {
            return Ok(unauthorized_response(&msg));
        }

        let auth_header = req
            .headers()
            .get(hyper::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let caller_key = crate::http_limits::caller_rate_key(auth_header);
        let _inflight = match crate::http_limits::HttpInFlightGuard::enter(&caller_key) {
            Ok(g) => g,
            Err(msg) => {
                return Ok(Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .body(json!({ "error": msg }).to_string())?);
            }
        };
        if let Err(msg) = crate::http_limits::check_http_rate_limit(&caller_key) {
            return Ok(Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .body(json!({ "error": msg }).to_string())?);
        }
        self.state.prune_stale_maps();

        use http_body_util::Limited;
        let limit = crate::http_limits::max_http_body_bytes();
        let body_bytes = match Limited::new(req.into_body(), limit).collect().await {
            Ok(buf) => buf.to_bytes(),
            Err(e) => {
                if e.to_string().contains("limit") {
                    return Ok(Response::builder()
                        .status(StatusCode::PAYLOAD_TOO_LARGE)
                        .body(json!({ "error": "body too large" }).to_string())?);
                }
                return Err(anyhow::anyhow!("read body: {e}"));
            }
        };
        let body: Value = if body_bytes.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&body_bytes)?
        };

        let response = match (method, path.as_str()) {
            (Method::POST, "/v1/enroll/mint") => {
                let user_id = body
                    .get("user_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("dev-user");
                let code = self.authority.mint_enrollment_code(user_id).await?;
                json!({ "one_time_code": code })
            }
            (Method::POST, "/v1/enroll") => {
                let req: crate::traits::EnrollRequest = serde_json::from_value(body)?;
                let user_id = req.user_id.clone();
                match self.authority.enroll(req).await {
                    Ok(resp) => {
                        let _ = self
                            .audit
                            .record_event(
                                "enroll",
                                json!({
                                    "device_id": resp.device_id,
                                    "user_id": user_id,
                                }),
                            )
                            .await;
                        serde_json::to_value(resp)?
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let status = if msg.contains("re-enrollment denied")
                            || msg.contains("permanently revoked")
                        {
                            StatusCode::FORBIDDEN
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        return Ok(Response::builder()
                            .status(status)
                            .body(json!({ "error": msg }).to_string())?);
                    }
                }
            }
            (Method::GET, "/v1/devices") => {
                let user_id = uri
                    .query()
                    .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("user_id=")))
                    .unwrap_or("dev-user");
                let devices = self.authority.list_devices_for_user(user_id).await?;
                let enrolled: Vec<_> = devices.into_iter().filter(|d| !d.revoked).collect();
                let policy_versions: std::collections::HashMap<String, String> = {
                    let pv = self.state.device_policy_version.lock();
                    enrolled
                        .iter()
                        .filter_map(|d| {
                            pv.get(&d.device_id)
                                .cloned()
                                .map(|v| (d.device_id.clone(), v))
                        })
                        .collect()
                };
                let mut list = Vec::new();
                for d in enrolled {
                    let (online, callable) = self.device_online_flags(&d.device_id).await;
                    list.push(json!({
                        "device_id": d.device_id,
                        "display_name": d.display_name,
                        "platform": d.platform,
                        "user_id": d.user_id,
                        "enrolled_at_ms": d.enrolled_at_ms,
                        "policy_version": policy_versions.get(&d.device_id).cloned(),
                        "online": online,
                        "callable": callable,
                    }));
                }
                json!({ "devices": list })
            }
            (Method::GET, "/v1/devices/online") => {
                let user_id = uri
                    .query()
                    .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("user_id=")))
                    .ok_or_else(|| anyhow::anyhow!("user_id query parameter required"))?;
                let devices = self.authority.list_devices_for_user(user_id).await?;
                let enrolled: Vec<_> = devices.into_iter().filter(|d| !d.revoked).collect();
                let policy_versions: std::collections::HashMap<String, String> = {
                    let pv = self.state.device_policy_version.lock();
                    enrolled
                        .iter()
                        .filter_map(|d| {
                            pv.get(&d.device_id)
                                .cloned()
                                .map(|v| (d.device_id.clone(), v))
                        })
                        .collect()
                };
                let mut list = Vec::new();
                for d in enrolled {
                    let (online, callable) = self.device_online_flags(&d.device_id).await;
                    if !callable {
                        continue;
                    }
                    list.push(json!({
                        "device_id": d.device_id,
                        "display_name": d.display_name,
                        "platform": d.platform,
                        "online": online,
                        "callable": true,
                        "policy_version": policy_versions.get(&d.device_id).cloned(),
                    }));
                }
                json!({ "devices": list })
            }
            (Method::POST, "/v1/devices/rename") => {
                let user_id = body
                    .get("user_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("user_id required"))?;
                let device_id = body
                    .get("device_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("device_id required"))?;
                let display_name = body
                    .get("display_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("display_name required"))?;
                match self
                    .authority
                    .rename_device(user_id, device_id, display_name)
                    .await
                {
                    Ok(new_name) => {
                        let _ = self
                            .audit
                            .record_event(
                                "device_rename",
                                json!({
                                    "user_id": user_id,
                                    "device_id": device_id,
                                    "display_name": new_name,
                                }),
                            )
                            .await;
                        json!({ "ok": true, "display_name": new_name })
                    }
                    Err(e) => {
                        let _ = self
                            .audit
                            .record_event(
                                "device_rename_failed",
                                json!({
                                    "user_id": user_id,
                                    "device_id": device_id,
                                    "requested": display_name,
                                    "error": e.to_string(),
                                }),
                            )
                            .await;
                        json!({ "error": e.to_string() })
                    }
                }
            }
            (Method::POST, "/v1/devices/revoke") => {
                let device_id = body
                    .get("device_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("device_id required"))?;
                self.authority.revoke_device(device_id).await?;
                self.kick_device_session(device_id, fintether_protocol::WS_CLOSE_KEY_COPIED)
                    .await;
                let _ = self
                    .audit
                    .record_event(
                        "revoke",
                        json!({ "device_id": device_id, "source": "admin" }),
                    )
                    .await;
                json!({ "ok": true, "device_id": device_id })
            }
            (Method::POST, "/v1/tools/call") => {
                let device_ref = body["device_id"].as_str().unwrap_or_default();
                let caller = body
                    .get("user_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let device_id = match router
                    .authority
                    .resolve_device_for_user(caller, device_ref)
                    .await
                {
                    Ok(id) => id,
                    Err(e) => {
                        return Ok(Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(json!({ "error": e.to_string() }).to_string())?)
                    }
                };
                match router.authority.device_user_id(&device_id).await {
                    Err(e) => json!({ "error": e.to_string() }),
                    Ok(_owner) => {
                        if let Err(e) = router.ensure_device_owner(caller, &device_id).await {
                            let _ = self
                                .audit
                                .record_event(
                                    "forbidden",
                                    json!({
                                        "reason": "cross_tenant_tools_call",
                                        "device_id": device_id,
                                        "caller_user_id": caller,
                                    }),
                                )
                                .await;
                            json!({ "error": e.to_string() })
                        } else {
                            let tool = body["tool"].as_str().unwrap_or_default();
                            let call_id = body
                                .get("call_id")
                                .and_then(|v| v.as_str())
                                .map(String::from)
                                .unwrap_or_else(|| ulid::Ulid::new().to_string());
                            let mut arguments = body.get("arguments").cloned().unwrap_or(json!({}));
                            if tool == "delegate_task" {
                                if let Some(obj) = arguments.as_object_mut() {
                                    obj.entry("v").or_insert(json!(1));
                                    obj.entry("call_id").or_insert(json!(call_id.clone()));
                                    if let Some(scope) =
                                        obj.get_mut("scope").and_then(|v| v.as_object_mut())
                                    {
                                        scope.entry("intent_max").or_insert(json!("read"));
                                    }
                                }
                            }
                            let intent = body
                                .get("intent")
                                .and_then(|v| v.as_str())
                                .unwrap_or("read");
                            let deadline = body.get("deadline_unix_ms").and_then(|v| v.as_i64());
                            match router
                                .call_tool(
                                    &device_id,
                                    tool,
                                    arguments,
                                    intent,
                                    call_id.clone(),
                                    deadline,
                                    "http",
                                )
                                .await
                            {
                                Ok(v) => json!({ "call_id": call_id, "result": v }),
                                Err(e) => json!({ "call_id": call_id, "error": e.to_string() }),
                            }
                        }
                    }
                }
            }
            (Method::GET, path) if path.starts_with("/v1/tasks/") => {
                let call_id = path.trim_start_matches("/v1/tasks/");
                let device_ref = uri
                    .query()
                    .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("device_id=")))
                    .ok_or_else(|| anyhow::anyhow!("device_id query parameter required"))?;
                let caller = uri
                    .query()
                    .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("user_id=")))
                    .unwrap_or("dev-user");
                let device_id = router
                    .authority
                    .resolve_device_for_user(caller, device_ref)
                    .await?;
                let bound = router.task_device_for_call(call_id);
                if bound.as_deref() != Some(device_id.as_str()) {
                    return Ok(Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(r#"{"error":"not_found"}"#.into())?);
                }
                if let Some(task) = router.get_task(call_id) {
                    serde_json::to_value(task)?
                } else if router.state.task_callers.lock().contains_key(call_id) {
                    json!({
                        "call_id": call_id,
                        "status": "accepted",
                    })
                } else {
                    json!({ "error": "not_found" })
                }
            }
            _ => json!({ "error": "not_found" }),
        };

        Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(serde_json::to_string(&response)?)?)
    }
}

use serde_json::json;

fn pre_auth_idle_timeout() -> Duration {
    let secs = std::env::var("FINTETHER_WS_PRE_AUTH_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(45);
    Duration::from_secs(secs)
}

pub fn new_gateway(
    config: GatewayConfig,
    authority: Arc<dyn Authority>,
    presence: Arc<dyn PresenceStore>,
    notifier: Arc<dyn Notifier>,
    audit: Arc<dyn AuditSink>,
    tls: Option<Arc<crate::tls::ReloadableTls>>,
) -> Arc<Gateway> {
    Arc::new(Gateway {
        config,
        state: Arc::new(GatewayState::new()),
        authority,
        presence,
        notifier,
        audit,
        tls,
    })
}
