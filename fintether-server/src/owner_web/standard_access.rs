//! Agent registration, device binding, and MCP relay.
//! Allow-list decisions are made on the device.

use super::oauth::{cimd_error_response, CIMD_HTML_INVALID, CIMD_HTML_UNAVAILABLE};
use super::{one_header, response, OwnerApp};
use crate::oauth_cimd::{looks_like_cimd_client_id, CimdError};
use crate::operator_hooks::LiveSocketClose;
use crate::pairing_store::{
    AuthorizeRequest, PairingError, SigninState, StandardClient, StandardClientKind,
};
use base64::Engine;
use fintether_protocol::pairing::{
    normalize_pairing_code, pairing_code_hash, verify_key_proof, KeyProofPurpose,
    PairConfirmRequest, PairEnrollRequest,
};
use fintether_protocol::{Principal, WS_CLOSE_LIVE_SESSION_ENDED};
use futures::SinkExt;
use hyper::{Request, Response, StatusCode};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

/// Largest WebSocket message on a standard device session. Covers the
/// `hello` tool list and one escaped output chunk.
pub(super) const WS_MESSAGE_LIMIT: usize = 65_536;
/// Largest serialized `args` relayed to a device; the call frame must fit
/// the device's own 64 KiB message limit.
const MAX_ARGS_BYTES: usize = 48_000;
/// The device stops every run at its entry timeout (at most 24h). This
/// bound only frees the session if a device never answers.
const CALL_CAP: std::time::Duration = std::time::Duration::from_secs(24 * 3600 + 120);

pub(super) struct LiveCall {
    pub call_id: String,
    pub tool: String,
    pub args: Value,
    pub chunks: mpsc::UnboundedSender<(String, String)>,
    pub done: oneshot::Sender<Value>,
}

struct Slot {
    generation: u64,
    tx: mpsc::UnboundedSender<LiveCall>,
    /// Set to true when the bind is revoked, so a running call stops at once.
    revoked: watch::Sender<bool>,
    /// Set when an embedder ends the socket without revoking the bind.
    embedder_close: watch::Sender<Option<LiveSocketClose>>,
}

#[derive(Default)]
pub(super) struct StandardLive {
    next: u64,
    sessions: HashMap<String, Slot>,
}

impl StandardLive {
    fn attach(
        &mut self,
        device_id: &str,
    ) -> (
        u64,
        mpsc::UnboundedReceiver<LiveCall>,
        watch::Receiver<bool>,
        watch::Receiver<Option<LiveSocketClose>>,
    ) {
        self.next = self.next.saturating_add(1);
        let generation = self.next;
        let (tx, rx) = mpsc::unbounded_channel();
        let (revoked, revoked_rx) = watch::channel(false);
        let (embedder_close, embedder_rx) = watch::channel(None);
        self.sessions.insert(
            device_id.to_string(),
            Slot {
                generation,
                tx,
                revoked,
                embedder_close,
            },
        );
        (generation, rx, revoked_rx, embedder_rx)
    }

    /// Signals the current session to drop its websocket. The bind stays.
    pub(super) fn close_live(&mut self, device_id: &str, reason: LiveSocketClose) -> bool {
        self.sessions
            .get(device_id)
            .is_some_and(|slot| slot.embedder_close.send(Some(reason)).is_ok())
    }

    /// Ends the device's session and tells it to stop a running call.
    fn revoke(&mut self, device_id: &str) {
        if let Some(slot) = self.sessions.remove(device_id) {
            let _ = slot.revoked.send(true);
        }
    }

    fn detach(&mut self, device_id: &str, generation: u64) {
        if self
            .sessions
            .get(device_id)
            .is_some_and(|slot| slot.generation == generation)
        {
            self.sessions.remove(device_id);
        }
    }

    fn sender(&self, device_id: &str) -> Option<mpsc::UnboundedSender<LiveCall>> {
        self.sessions.get(device_id).map(|slot| slot.tx.clone())
    }
}

pub(super) fn is_post_path(path: &str) -> bool {
    matches!(
        path,
        "/oauth/register"
            | "/v1/device-binding-codes"
            | "/v1/device-binds"
            | "/v1/device-binds/confirm"
            | "/v1/device-binds/cancel"
            | "/v1/device-binds/revoke"
            | "/v1/agent-signins"
            | "/v1/agent-signins/confirm"
            | "/v1/agent-signins/cancel"
    )
}

/// Waiting page for an agent sign-in. The browser reloads it until the
/// owner approves or cancels on a device.
fn signin_page(
    client_name: &str,
    client_id: &str,
    code: &str,
    kind: StandardClientKind,
    redirect_uri: &str,
) -> Response<String> {
    let trust = match kind {
        StandardClientKind::Dcr => format!(
            "<p><strong>Self-registered.</strong> This client is not verified. Client id <code>{}</code>; redirect <code>{}</code>. The name below is not a trust signal.</p>",
            super::escape(client_id),
            super::escape(redirect_uri),
        ),
        StandardClientKind::Cimd => {
            let host = url::Url::parse(client_id)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| client_id.to_string());
            format!(
                "<p><strong>Unverified, self-asserted metadata, not first-party.</strong> Metadata URL <code>{}</code> (host <code>{}</code>). The name below is not a trust signal.</p>",
                super::escape(client_id),
                super::escape(&host),
            )
        }
    };
    let body = if code.is_empty() {
        "<h1>Waiting for the device</h1><p>Finish the prompt on the device. This page continues by itself.</p>".to_string()
    } else {
        format!(
            "<h1>Approve this agent on a device</h1>\
             {trust}\
             <p>Agent <strong>{}</strong> wants to sign in.</p>\
             <p>On the computer you want it to use, run <code>fintetherd install</code> and enter this code:</p>\
             <p><strong><code>{}</code></strong></p>\
             <p>If this agent already uses another computer, run <code>fintetherd approve-signin</code> there instead.</p>\
             <p>The code works once and expires in 10 minutes. This page continues by itself.</p>",
            super::escape(client_name),
            super::escape(code),
        )
    };
    let mut page = super::html(200, &body);
    page.headers_mut()
        .insert("refresh", "3".parse().expect("static header"));
    page
}

fn bearer(req: &Request<String>) -> Option<&str> {
    one_header(req, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic()))
}

fn valid_redirect(uri: &str) -> bool {
    if uri.len() > 512 {
        return false;
    }
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.has_host(),
        "http" => match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain("localhost")) => true,
            _ => false,
        },
        _ => false,
    }
}

fn enroll_display_name(raw: Option<&str>) -> Result<String, StatusCode> {
    let Some(raw) = raw else {
        return Err(StatusCode::BAD_REQUEST);
    };
    fintether_protocol::device_name::validate_display_name(raw).map_err(|_| StatusCode::BAD_REQUEST)
}

impl OwnerApp {
    pub(super) async fn standard_route(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        match (req.method().as_str(), req.uri().path()) {
            ("POST", "/oauth/register") => self.standard_register(req),
            ("POST", "/v1/device-binding-codes") => self.standard_mint_binding(req),
            ("POST", "/v1/device-binds") => self.standard_begin_bind(req),
            ("POST", "/v1/device-binds/confirm") => self.standard_confirm_bind(req),
            ("POST", "/v1/device-binds/cancel") => self.standard_cancel_bind(req),
            ("POST", "/v1/device-binds/revoke") => self.standard_revoke(req),
            ("POST", "/v1/agent-signins") => self.standard_signin_inspect(req),
            ("POST", "/v1/agent-signins/confirm") => self.standard_signin_decide(req, true),
            ("POST", "/v1/agent-signins/cancel") => self.standard_signin_decide(req, false),
            _ => Err(StatusCode::NOT_FOUND),
        }
    }

    fn standard_mcp_request_ok(&self, request: &AuthorizeRequest) -> bool {
        request.response_type == "code"
            && request.code_challenge_method == "S256"
            && request
                .scope
                .split_whitespace()
                .any(|s| s == "fintether.device")
            && request.resource == format!("{}/mcp", self.origin)
            && request.code_challenge.len() >= 43
    }

    fn standard_redirect_match(client: &StandardClient, redirect_uri: &str) -> bool {
        client.redirects.iter().any(|u| u == redirect_uri)
    }

    fn standard_signin_response(
        &self,
        client: &StandardClient,
        request: &AuthorizeRequest,
    ) -> Result<Response<String>, StatusCode> {
        let state = self
            .pairing_store
            .lock()
            .standard_signin_page(
                &client.client_id,
                &request.redirect_uri,
                &request.code_challenge,
                &request.state,
                self.clock.now_ms(),
            )
            .map_err(|e| match e {
                PairingError::Limited => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        let mut url =
            url::Url::parse(&request.redirect_uri).map_err(|_| StatusCode::BAD_REQUEST)?;
        match state {
            SigninState::Pending { code } => Ok(signin_page(
                &client.name,
                &client.client_id,
                &code,
                client.kind,
                &request.redirect_uri,
            )),
            SigninState::Done => Ok(super::html(
                200,
                "<h1>Sign-in finished</h1><p>You can close this window.</p>",
            )),
            SigninState::Approved { auth_code } => {
                url.query_pairs_mut()
                    .append_pair("code", &auth_code)
                    .append_pair("state", &request.state)
                    .append_pair("iss", &self.origin);
                let mut response = response(StatusCode::FOUND, "", "text/plain");
                response.headers_mut().insert(
                    "location",
                    url.as_str()
                        .parse()
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                );
                Ok(response)
            }
            SigninState::Denied => {
                url.query_pairs_mut()
                    .append_pair("error", "access_denied")
                    .append_pair("state", &request.state)
                    .append_pair("iss", &self.origin);
                let mut response = response(StatusCode::FOUND, "", "text/plain");
                response.headers_mut().insert(
                    "location",
                    url.as_str()
                        .parse()
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                );
                Ok(response)
            }
        }
    }

    async fn standard_cimd_client(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<StandardClient, Response<String>> {
        let resolved = match self.cimd.resolve(client_id).await {
            Ok(c) => c,
            Err(CimdError::Network | CimdError::Timeout | CimdError::Limited) => {
                return Err(cimd_error_response(503, CIMD_HTML_UNAVAILABLE));
            }
            Err(_) => return Err(cimd_error_response(400, CIMD_HTML_INVALID)),
        };
        let reg = resolved.registration();
        if !reg.redirect_uris.iter().any(|u| u == redirect_uri) {
            return Err(cimd_error_response(400, CIMD_HTML_INVALID));
        }
        self.pairing_store
            .lock()
            .standard_upsert_cimd(
                &reg.client_id,
                &reg.client_name,
                &reg.redirect_uris,
                self.clock.now_ms(),
            )
            .map_err(|_| cimd_error_response(503, CIMD_HTML_UNAVAILABLE))
    }

    /// Standard MCP authorize without an owner cookie (CIMD preferred, DCR fallback).
    pub(super) async fn standard_mcp_authorize(
        &self,
        request: &AuthorizeRequest,
    ) -> Result<Option<Response<String>>, StatusCode> {
        if !self.standard_mcp_request_ok(request) {
            return Ok(None);
        }
        let known = self
            .pairing_store
            .lock()
            .standard_client(&request.client_id)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let client = if let Some(client) = known {
            if client.kind == StandardClientKind::Cimd {
                match self
                    .standard_cimd_client(&request.client_id, &request.redirect_uri)
                    .await
                {
                    Ok(c) => c,
                    Err(page) => return Ok(Some(page)),
                }
            } else if !Self::standard_redirect_match(&client, &request.redirect_uri) {
                return Err(StatusCode::BAD_REQUEST);
            } else {
                client
            }
        } else if looks_like_cimd_client_id(&request.client_id) {
            match self
                .standard_cimd_client(&request.client_id, &request.redirect_uri)
                .await
            {
                Ok(c) => c,
                Err(page) => return Ok(Some(page)),
            }
        } else {
            return Err(StatusCode::BAD_REQUEST);
        };
        Ok(Some(self.standard_signin_response(&client, request)?))
    }

    /// Sync path for an already-known DCR client (tests and internal callers).
    #[allow(dead_code)]
    pub(super) fn standard_authorize(
        &self,
        request: &AuthorizeRequest,
    ) -> Result<Option<Response<String>>, StatusCode> {
        if !self.standard_mcp_request_ok(request) {
            return Ok(None);
        }
        let Some(client) = self
            .pairing_store
            .lock()
            .standard_client(&request.client_id)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        else {
            return Ok(None);
        };
        if client.kind == StandardClientKind::Cimd {
            return Ok(None);
        }
        if !Self::standard_redirect_match(&client, &request.redirect_uri) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(Some(self.standard_signin_response(&client, request)?))
    }

    fn agent_identity_json(client: &StandardClient) -> Value {
        json!({
            "client_id": client.client_id,
            "client_name": client.name,
            "client_kind": client.kind.as_str(),
            "redirect_uris": client.redirects,
        })
    }

    pub(super) fn standard_token(
        &self,
        request: &crate::pairing_store::TokenRequest,
    ) -> Result<Option<Response<String>>, StatusCode> {
        let (client_id, resource) = match request {
            crate::pairing_store::TokenRequest::Code {
                client_id,
                resource,
                ..
            }
            | crate::pairing_store::TokenRequest::Refresh {
                client_id,
                resource,
                ..
            } => (client_id, resource),
        };
        if resource != &format!("{}/mcp", self.origin) {
            return Ok(None);
        }
        let mut store = self.pairing_store.lock();
        if store
            .standard_client(client_id)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .is_none()
        {
            return Ok(None);
        }
        let now = self.clock.now_ms();
        let pair = match request {
            crate::pairing_store::TokenRequest::Code {
                client_id,
                redirect_uri,
                code,
                verifier,
                ..
            } => store.standard_exchange_code(client_id, redirect_uri, code, verifier, now),
            crate::pairing_store::TokenRequest::Refresh {
                client_id,
                refresh_token,
                ..
            } => store.standard_refresh(client_id, refresh_token, now),
        };
        match pair {
            Ok(pair) => {
                let body = json!({
                    "access_token": pair.access_token,
                    "token_type": "Bearer",
                    "expires_in": pair.expires_in,
                    "refresh_token": pair.refresh_token,
                    "scope": "fintether.device",
                });
                super::pairing::json_response(&body).map(Some)
            }
            Err(PairingError::Invalid) | Err(PairingError::Expired) => {
                Ok(Some(json_err(StatusCode::BAD_REQUEST, "invalid_grant")))
            }
            Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    }

    pub(super) fn client_for_bearer(&self, token: &str) -> Result<Option<String>, StatusCode> {
        self.pairing_store
            .lock()
            .standard_client_for_access(token, self.clock.now_ms())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Buffered MCP response for a standard agent token.
    /// `None` means this token is not a standard agent token.
    pub(super) async fn standard_mcp_json(
        &self,
        body: &str,
        token: &str,
    ) -> Result<Option<Response<String>>, StatusCode> {
        let Some(client_id) = self.client_for_bearer(token)? else {
            return Ok(None);
        };
        let value: Value = serde_json::from_str(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let id = value.get("id").cloned().unwrap_or(Value::Null);
        if id.is_null() {
            return Ok(Some(response(StatusCode::ACCEPTED, "", "application/json")));
        }
        let method = value.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fintether-standard", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "Call list_devices for every device registered to this agent, including offline ones. call_device_tool runs one allow-list entry on one device. The device decides which names exist."
            }),
            "tools/list" => json!({"tools": tools_catalog()}),
            "tools/call" => {
                let params = value.get("params").cloned().unwrap_or(Value::Null);
                self.tools_call(&client_id, &params).await
            }
            _ => {
                return Ok(Some(rpc_error(id, -32601, "unsupported_method")));
            }
        };
        Ok(Some(response(
            StatusCode::OK,
            &json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
            "application/json",
        )))
    }

    /// Same relay as [`Self::standard_mcp_json`], but stdout/stderr chunks are
    /// written as SSE frames before the final result.
    pub(super) fn open_mcp_events(
        self: &Arc<Self>,
        body: &str,
        token: &str,
    ) -> Result<Option<mpsc::UnboundedReceiver<String>>, StatusCode> {
        let Some(client_id) = self.client_for_bearer(token)? else {
            return Ok(None);
        };
        let value: Value = serde_json::from_str(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let id = value.get("id").cloned().unwrap_or(Value::Null);
        let method = value.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = value.get("params").cloned().unwrap_or(Value::Null);
        let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
        if method != "tools/call" || name != "call_device_tool" {
            return Ok(None);
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let app = Arc::clone(self);
        let client_id = client_id.clone();
        tokio::spawn(async move {
            let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
            let result = app.relay(&client_id, &arguments, Some(tx.clone())).await;
            let frame = json!({"jsonrpc":"2.0","id":id,"result":result});
            let _ = tx.send(sse(&frame.to_string()));
        });
        Ok(Some(rx))
    }

    async fn tools_call(&self, client_id: &str, params: &Value) -> Value {
        let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
        let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
        match name {
            "list_devices" => {
                let extra = arguments
                    .as_object()
                    .is_some_and(|o| o.keys().any(|k| k != "_meta"));
                if extra {
                    return tool_text(json!({"error_code":"invalid_args"}), true);
                }
                tool_text(json!({"devices": self.device_list(client_id)}), false)
            }
            "call_device_tool" => self.relay(client_id, &arguments, None).await,
            _ => tool_text(json!({"error_code":"unsupported_tool"}), true),
        }
    }

    fn device_list(&self, client_id: &str) -> Vec<Value> {
        let devices = self
            .pairing_store
            .lock()
            .standard_devices(client_id)
            .unwrap_or_default();
        let live = self.standard_live.lock();
        devices
            .into_iter()
            .map(|d| {
                let online = live.sender(&d.device_id).is_some();
                let tools: Value = serde_json::from_str(&d.tools_json).unwrap_or(json!([]));
                json!({
                    "device_id": d.device_id,
                    "display_name": d.display_name,
                    "status": if online { "online" } else { "offline" },
                    "last_seen_unix_ms": d.last_seen_ms,
                    "tools": tools,
                })
            })
            .collect()
    }

    async fn relay(
        &self,
        client_id: &str,
        arguments: &Value,
        events: Option<mpsc::UnboundedSender<String>>,
    ) -> Value {
        let device_id = arguments
            .get("device_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let tool = arguments.get("tool").and_then(|v| v.as_str()).unwrap_or("");
        let args = arguments.get("args").cloned().unwrap_or(json!({}));
        if device_id.is_empty()
            || tool.is_empty()
            || !args.is_object()
            || args.to_string().len() > MAX_ARGS_BYTES
        {
            return tool_text(json!({"error_code":"invalid_args"}), true);
        }
        let known = self
            .pairing_store
            .lock()
            .standard_device_for(client_id, device_id)
            .ok()
            .flatten();
        if known.is_none() {
            return tool_text(json!({"error_code":"unbound","device_id":device_id}), true);
        }
        let sender = self.standard_live.lock().sender(device_id);
        let Some(sender) = sender else {
            return tool_text(json!({"error_code":"offline","device_id":device_id}), true);
        };
        let (chunks_tx, mut chunks_rx) = mpsc::unbounded_channel();
        let (done_tx, mut done_rx) = oneshot::channel();
        let call_id = ulid::Ulid::new().to_string();
        let args_digest = fintether_audit::hash_json(&args);
        let mut audit = CallAudit {
            log: self.owner_audit.clone(),
            client_id,
            device_id,
            tool,
            call_id: &call_id,
            args_digest: &args_digest,
            open: false,
        };
        // No call leaves the gateway without a record of who asked for what.
        if audit.record("dispatched").is_err() {
            return tool_text(json!({"error_code":"audit_unavailable"}), true);
        }
        audit.open = true;
        if sender
            .send(LiveCall {
                call_id: call_id.clone(),
                tool: tool.to_string(),
                args,
                chunks: chunks_tx,
                done: done_tx,
            })
            .is_err()
        {
            audit.finish("offline");
            return tool_text(json!({"error_code":"offline","device_id":device_id}), true);
        }
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut image_b64 = String::new();
        let mut image_mime = None;
        let mut image_overflow = false;
        let result = loop {
            tokio::select! {
                biased;
                // The agent closed its stream. Dropping the receivers tells
                // the device session to cancel the command.
                _ = async {
                    match &events {
                        Some(events) => events.closed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    audit.finish("cancelled");
                    return tool_text(json!({"error_code":"cancelled","device_id":device_id}), true);
                }
                chunk = chunks_rx.recv() => {
                    let Some((stream, text)) = chunk else {
                        break done_rx.await.unwrap_or_else(|_| json!({"error_code":"offline","device_id":device_id}));
                    };
                    if stream == "stderr" {
                        stderr.push_str(&text);
                    } else if is_image_stream(&stream) {
                        // A screenshot is an image, not a text log line.
                        if image_b64.len() + text.len() > max_image_base64() {
                            image_overflow = true;
                        } else {
                            image_b64.push_str(&text);
                            image_mime = Some(stream.clone());
                        }
                    } else {
                        stdout.push_str(&text);
                    }
                    if !is_image_stream(&stream) {
                        if let Some(events) = &events {
                            let level = if stream == "stderr" { "error" } else { "info" };
                            let note = json!({
                                "jsonrpc":"2.0",
                                "method":"notifications/message",
                                "params":{"level":level,"logger":stream,"data":text}
                            });
                            let _ = events.send(sse(&note.to_string()));
                        }
                    }
                }
                done = &mut done_rx => {
                    break done.unwrap_or_else(|_| json!({"error_code":"offline","device_id":device_id}));
                }
            }
        };
        let mut body = result;
        if let Some(obj) = body.as_object_mut() {
            obj.entry("device_id").or_insert(json!(device_id));
            obj.entry("tool").or_insert(json!(tool));
            if !stdout.is_empty() && !obj.contains_key("stdout") {
                obj.insert("stdout".into(), json!(stdout));
            }
            if !stderr.is_empty() && !obj.contains_key("stderr") {
                obj.insert("stderr".into(), json!(stderr));
            }
        }
        let image = image_attachment(&image_b64, image_mime.as_deref(), image_overflow);
        if image.is_none() && image_overflow {
            if let Some(obj) = body.as_object_mut() {
                if !obj.contains_key("error_code") {
                    obj.insert("error_code".into(), json!("image_limit"));
                }
            }
        }
        let error = body.get("error_code").and_then(|v| v.as_str());
        audit.finish(error.unwrap_or("completed"));
        let is_error = error.is_some();
        tool_result(body, image, is_error)
    }

    fn standard_register(&self, req: Request<String>) -> Result<Response<String>, StatusCode> {
        let body: Value = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let redirects: Vec<String> = body
            .get("redirect_uris")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if redirects.is_empty() || !redirects.iter().all(|u| valid_redirect(u)) {
            return Ok(json_err(StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
        }
        let name = body
            .get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or("agent");
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Ok(json_err(StatusCode::BAD_REQUEST, "invalid_client_metadata"));
        }
        let client = self
            .pairing_store
            .lock()
            .standard_register(name, &redirects, self.clock.now_ms())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let payload = json!({
            "client_id": client.client_id,
            "client_name": client.name,
            "redirect_uris": client.redirects,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        });
        Ok(response(
            StatusCode::CREATED,
            &payload.to_string(),
            "application/json",
        ))
    }

    fn standard_mint_binding(&self, req: Request<String>) -> Result<Response<String>, StatusCode> {
        let Some(token) = bearer(&req) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let Some(client_id) = self.client_for_bearer(token)? else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let code = self
            .pairing_store
            .lock()
            .standard_mint_binding(&client_id, self.clock.now_ms())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        super::pairing::json_response(&json!({
            "binding_code": code,
            "expires_in": 600,
            "client_id": client_id,
        }))
    }

    fn standard_begin_bind(&self, req: Request<String>) -> Result<Response<String>, StatusCode> {
        let body: PairEnrollRequest =
            serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let code =
            normalize_pairing_code(&body.one_time_code).map_err(|_| StatusCode::BAD_REQUEST)?;
        let hash = pairing_code_hash(&code).map_err(|_| StatusCode::BAD_REQUEST)?;
        let binding = BTreeMap::from([("code_hash".into(), hash)]);
        if verify_key_proof(
            &body.device_key_proof,
            KeyProofPurpose::Enroll,
            &self.origin,
            &body.public_key_hex,
            &binding,
            self.clock.now_ms(),
        )
        .is_err()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let name = enroll_display_name(body.display_name.as_deref())?;
        let mut store = self.pairing_store.lock();
        match store.standard_begin_bind(&code, &body.public_key_hex, &name, self.clock.now_ms()) {
            Ok(begun) => {
                let agent = store
                    .standard_client(&begun.client_id)
                    .ok()
                    .flatten()
                    .map(|c| Self::agent_identity_json(&c))
                    .unwrap_or_else(|| {
                        json!({
                            "client_id": begun.client_id,
                            "client_name": begun.client_name,
                            "client_kind": "dcr",
                            "redirect_uris": [],
                        })
                    });
                super::pairing::json_response(&json!({
                    "enrollment_id": begun.enrollment_id,
                    "agent": agent,
                    "kind": begun.kind.as_str(),
                    "confirm_by": begun.confirm_by,
                }))
            }
            Err(PairingError::Conflict) => Ok(json_err(StatusCode::CONFLICT, "agent_has_devices")),
            Err(PairingError::Expired) | Err(PairingError::Invalid) => Err(StatusCode::BAD_REQUEST),
            Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    }

    /// A device already bound to an agent claims that agent's sign-in code.
    fn standard_signin_inspect(
        &self,
        req: Request<String>,
    ) -> Result<Response<String>, StatusCode> {
        let body: Value = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let token = body
            .get("device_token")
            .and_then(|v| v.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let raw = body
            .get("code")
            .and_then(|v| v.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let code = normalize_pairing_code(raw).map_err(|_| StatusCode::BAD_REQUEST)?;
        let mut store = self.pairing_store.lock();
        let claim = store
            .standard_signin_inspect(token, &code, self.clock.now_ms())
            .map_err(|e| match e {
                PairingError::Invalid | PairingError::Expired => StatusCode::BAD_REQUEST,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        let agent = store
            .standard_client(&claim.client_id)
            .ok()
            .flatten()
            .map(|c| Self::agent_identity_json(&c))
            .unwrap_or_else(|| {
                json!({
                    "client_id": claim.client_id,
                    "client_name": claim.client_name,
                    "client_kind": "dcr",
                    "redirect_uris": [],
                })
            });
        super::pairing::json_response(&json!({
            "claim_id": claim.claim_id,
            "agent": agent,
            "devices": claim.devices,
        }))
    }

    fn standard_signin_decide(
        &self,
        req: Request<String>,
        approve: bool,
    ) -> Result<Response<String>, StatusCode> {
        let body: Value = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let token = body
            .get("device_token")
            .and_then(|v| v.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let claim_id = body
            .get("claim_id")
            .and_then(|v| v.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        self.pairing_store
            .lock()
            .standard_signin_decide(token, claim_id, approve, self.clock.now_ms())
            .map_err(|e| match e {
                PairingError::Invalid | PairingError::Expired => StatusCode::BAD_REQUEST,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        super::pairing::json_response(&json!({"approved": approve}))
    }

    fn standard_confirm_bind(&self, req: Request<String>) -> Result<Response<String>, StatusCode> {
        let body: PairConfirmRequest =
            serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let public_key = proof_public(&body.device_key_proof).ok_or(StatusCode::BAD_REQUEST)?;
        let binding = BTreeMap::from([("enrollment_id".into(), body.enrollment_id.clone())]);
        if verify_key_proof(
            &body.device_key_proof,
            KeyProofPurpose::EnrollConfirm,
            &self.origin,
            &public_key,
            &binding,
            self.clock.now_ms(),
        )
        .is_err()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let device_key = hex::decode(&public_key)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&device_key)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let device_id = fintether_protocol::device_id_from_public(&verifying);
        let now = self.clock.now_ms();
        let (client_id, _display, token) = self
            .pairing_store
            .lock()
            .standard_confirm_bind(&body.enrollment_id, &public_key, &device_id, now)
            .map_err(|e| match e {
                PairingError::Expired | PairingError::Invalid => StatusCode::BAD_REQUEST,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        let owner = Principal {
            tenant_id: "standard".into(),
            issuer: self.origin.clone(),
            subject: client_id,
        };
        super::pairing::json_response(&json!({
            "device_id": device_id,
            "device_token": token,
            "gateway_public_key": self.signer.public_key_hex(),
            "owner": owner,
            "enrolled_at": now,
        }))
    }

    fn standard_cancel_bind(&self, req: Request<String>) -> Result<Response<String>, StatusCode> {
        let body: PairConfirmRequest =
            serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        self.pairing_store
            .lock()
            .standard_cancel_bind(&body.enrollment_id)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        super::pairing::json_response(&json!({"cancelled": true}))
    }

    fn standard_revoke(&self, req: Request<String>) -> Result<Response<String>, StatusCode> {
        let Some(token) = bearer(&req) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let Some(client_id) = self.client_for_bearer(token)? else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let body: Value = serde_json::from_str(req.body()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let device_id = body
            .get("device_id")
            .and_then(|v| v.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let removed = self
            .pairing_store
            .lock()
            .standard_revoke(&client_id, device_id)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if removed {
            self.standard_live.lock().revoke(device_id);
        }
        let _ = self.owner_audit.standard_revoke(
            &client_id,
            device_id,
            if removed { "revoked" } else { "not_bound" },
        );
        super::pairing::json_response(&json!({"revoked": removed}))
    }
}

/// Records how a relayed call ended. A call whose request future is dropped
/// (the agent closed the connection) is recorded as cancelled.
struct CallAudit<'a> {
    log: Arc<super::owner_audit::OwnerAudit>,
    client_id: &'a str,
    device_id: &'a str,
    tool: &'a str,
    call_id: &'a str,
    args_digest: &'a str,
    open: bool,
}

impl CallAudit<'_> {
    fn record(&self, result: &str) -> anyhow::Result<()> {
        self.log.standard_call(
            self.client_id,
            self.device_id,
            self.tool,
            self.call_id,
            self.args_digest,
            result,
        )
    }

    fn finish(&mut self, result: &str) {
        self.open = false;
        let _ = self.record(result);
    }
}

impl Drop for CallAudit<'_> {
    fn drop(&mut self) {
        if self.open {
            let _ = self.record("cancelled");
        }
    }
}

fn proof_public(proof: &str) -> Option<String> {
    let (payload, _) = proof.split_once('.')?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value: Value = serde_json::from_slice(&raw).ok()?;
    value.get("public_key_hex")?.as_str().map(str::to_string)
}

fn tools_catalog() -> Value {
    json!([
        {
            "name": "list_devices",
            "description": "Every device registered to this agent, including offline devices, with status and the tools each device advertised.",
            "inputSchema": {"type":"object","properties":{},"additionalProperties":false}
        },
        {
            "name": "call_device_tool",
            "description": "Run one allow-list entry on one named device.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": {"type": "string"},
                    "tool": {"type": "string"},
                    "args": {"type": "object"}
                },
                "required": ["device_id", "tool", "args"],
                "additionalProperties": false
            }
        }
    ])
}

fn tool_text(body: Value, is_error: bool) -> Value {
    tool_result(body, None, is_error)
}

fn is_image_stream(stream: &str) -> bool {
    stream == "image/png" || stream == "image/jpeg"
}

fn max_image_base64() -> usize {
    fintether_protocol::session_policy::MAX_COMPUTER_IMAGE_BYTES.div_ceil(3) * 4
}

/// Base64 image bytes from the device, checked before they are relayed as an
/// MCP image. Invalid or oversized bytes are dropped rather than returned as text.
fn image_attachment(data: &str, mime: Option<&str>, overflow: bool) -> Option<(String, String)> {
    if overflow || data.is_empty() {
        return None;
    }
    let mime = mime?;
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .ok()?;
    if bytes.len() > fintether_protocol::session_policy::MAX_COMPUTER_IMAGE_BYTES {
        return None;
    }
    let detected = fintether_protocol::session_policy::computer_image_mime(&bytes)?;
    if detected != mime {
        return None;
    }
    Some((mime.to_string(), data.to_string()))
}

fn tool_result(body: Value, image: Option<(String, String)>, is_error: bool) -> Value {
    let mut content = vec![json!({"type":"text","text":body.to_string()})];
    if let Some((mime, data)) = image {
        content.push(json!({"type":"image","data":data,"mimeType":mime}));
    }
    json!({"content":content,"isError":is_error})
}

fn rpc_error(id: Value, code: i64, message: &str) -> Response<String> {
    response(
        StatusCode::OK,
        &json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}).to_string(),
        "application/json",
    )
}

fn json_err(status: StatusCode, error: &str) -> Response<String> {
    response(
        status,
        &json!({"error": error}).to_string(),
        "application/json",
    )
}

fn sse(data: &str) -> String {
    format!("event: message\ndata: {data}\n\n")
}

pub(super) async fn session<S>(app: Arc<OwnerApp>, mut ws: WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures::StreamExt;
    let hello = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await;
    let Ok(Some(Ok(Message::Text(text)))) = hello else {
        return;
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    if value.get("type").and_then(|v| v.as_str()) != Some("hello") {
        return;
    }
    let Some(token) = value.get("device_token").and_then(|v| v.as_str()) else {
        return;
    };
    let now = app.clock.now_ms();
    let device = app
        .pairing_store
        .lock()
        .standard_device_for_token(token, now)
        .ok()
        .flatten();
    let Some(device) = device else {
        let _ = ws
            .send(Message::Text(json!({"type":"refused"}).to_string()))
            .await;
        return;
    };
    let tools = value.get("tools").cloned().unwrap_or(json!([]));
    let tools_json = tools.to_string();
    if tools_json.len() > 48_000 {
        return;
    }
    {
        let mut store = app.pairing_store.lock();
        let _ = store.standard_set_tools(&device.device_id, &tools_json, now);
        if let Some(name) = value.get("display_name").and_then(|v| v.as_str()) {
            let _ = store.standard_set_display_name(&device.device_id, name, now);
        }
    }
    let (generation, mut calls, mut revoked, mut embedder_close) =
        app.standard_live.lock().attach(&device.device_id);
    let mut revocable = true;
    let mut watch_embedder = true;
    let mut embedder_ended: Option<LiveSocketClose> = None;
    let _ = ws
        .send(Message::Text(json!({"type":"ready"}).to_string()))
        .await;
    loop {
        tokio::select! {
            call = calls.recv() => {
                let Some(call) = call else { break };
                let outbound = json!({
                    "type": "call",
                    "call_id": call.call_id,
                    "tool": call.tool,
                    "args": call.args,
                });
                let call_id = call.call_id.clone();
                let chunks = call.chunks;
                let mut done = Some(call.done);
                if ws.send(Message::Text(outbound.to_string())).await.is_err() {
                    if let Some(done) = done.take() {
                        let _ = done.send(json!({"error_code":"offline"}));
                    }
                    break;
                }
                let mut finished = false;
                let cap = tokio::time::sleep(CALL_CAP);
                tokio::pin!(cap);
                let cancel = json!({"type": "cancel", "call_id": call_id}).to_string();
                loop {
                    let msg = tokio::select! {
                        msg = ws.next() => msg,
                        _ = &mut cap => {
                            let _ = ws.send(Message::Text(cancel.clone())).await;
                            break;
                        }
                        // The agent stopped waiting. The command must not keep running.
                        _ = async {
                            match done.as_mut() {
                                Some(done) => done.closed().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let _ = ws.send(Message::Text(cancel.clone())).await;
                            done = None;
                            finished = true;
                            break;
                        }
                        // Revoke removes the slot and drops this sender. That is
                        // not an embedder close; the revoked branch sends cancel.
                        change = embedder_close.changed(), if watch_embedder => {
                            if change.is_err() {
                                watch_embedder = false;
                                continue;
                            }
                            let reason = *embedder_close.borrow();
                            if let Some(reason) = reason {
                                embedder_ended = Some(reason);
                                let _ = ws.send(Message::Text(cancel.clone())).await;
                                if let Some(done) = done.take() {
                                    let _ = done.send(json!({"error_code":"offline"}));
                                }
                                break;
                            }
                            continue;
                        }
                        change = revoked.changed(), if revocable => {
                            if change.is_err() {
                                // A newer session replaced this one; nothing was revoked.
                                revocable = false;
                                continue;
                            }
                            if !*revoked.borrow() {
                                continue;
                            }
                            let _ = ws.send(Message::Text(cancel.clone())).await;
                            if let Some(done) = done.take() {
                                let _ = done.send(json!({"error_code":"revoked"}));
                            }
                            break;
                        }
                    };
                    let text = match msg {
                        Some(Ok(Message::Text(text))) => text,
                        Some(Ok(Message::Ping(p))) => {
                            let _ = ws.send(Message::Pong(p)).await;
                            continue;
                        }
                        Some(Ok(Message::Pong(_) | Message::Binary(_) | Message::Frame(_))) => continue,
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    };
                    let Ok(frame) = serde_json::from_str::<Value>(&text) else { continue };
                    if frame.get("call_id").and_then(|v| v.as_str()) != Some(call_id.as_str()) {
                        continue;
                    }
                    match frame.get("type").and_then(|v| v.as_str()) {
                        Some("output") => {
                            let stream = frame.get("stream").and_then(|v| v.as_str()).unwrap_or("stdout");
                            let chunk = frame.get("chunk").and_then(|v| v.as_str()).unwrap_or("");
                            let _ = chunks.send((stream.to_string(), chunk.to_string()));
                        }
                        Some("result") => {
                            if let Some(done) = done.take() {
                                let _ = done.send(frame);
                            }
                            finished = true;
                            break;
                        }
                        _ => {}
                    }
                }
                if !finished {
                    if let Some(done) = done.take() {
                        let _ = done.send(json!({"error_code":"offline"}));
                    }
                    break;
                }
            }
            msg = ws.next() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Ping(p))) => { let _ = ws.send(Message::Pong(p)).await; }
                    _ => {}
                }
            }
            closed = embedder_close.changed(), if watch_embedder => {
                if closed.is_err() {
                    watch_embedder = false;
                } else if let Some(reason) = *embedder_close.borrow() {
                    embedder_ended = Some(reason);
                    break;
                }
            }
            change = revoked.changed(), if revocable => {
                match change {
                    Ok(()) if *revoked.borrow() => break,
                    Ok(()) => {}
                    Err(_) => revocable = false,
                }
            }
        }
    }
    if let Some(reason) = embedder_ended {
        let _ = ws
            .close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(
                    WS_CLOSE_LIVE_SESSION_ENDED,
                ),
                reason: reason.reason().into(),
            }))
            .await;
    }
    app.standard_live
        .lock()
        .detach(&device.device_id, generation);
}

/// Test and embedder hook: take the device side of a live session.
pub(super) fn attach_for_test(
    app: &OwnerApp,
    device_id: &str,
) -> (u64, mpsc::UnboundedReceiver<LiveCall>) {
    let (generation, calls, _, _) = app.standard_live.lock().attach(device_id);
    (generation, calls)
}

#[allow(dead_code)]
pub(super) fn detach_for_test(app: &OwnerApp, device_id: &str, generation: u64) {
    app.standard_live.lock().detach(device_id, generation);
}

#[cfg(test)]
mod image_relay {
    use super::*;
    use base64::Engine;

    fn png() -> Vec<u8> {
        vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x05, 0xFE,
            0x02, 0xFE, 0xDC, 0xCC, 0x59, 0xE7, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
            0xAE, 0x42, 0x60, 0x82,
        ]
    }

    #[test]
    fn screenshot_is_an_image_content_block() {
        let data = base64::engine::general_purpose::STANDARD.encode(png());
        let body = json!({"exit_code":0,"tool":"desk_screenshot"});
        let result = tool_result(
            body,
            image_attachment(&data, Some("image/png"), false),
            false,
        );
        assert_eq!(result["content"][0]["type"], "text");
        assert!(!result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&data));
        assert_eq!(result["content"][1]["type"], "image");
        assert_eq!(result["content"][1]["mimeType"], "image/png");
        assert_eq!(result["content"][1]["data"], data);
        assert_eq!(result["isError"], false);
    }

    #[test]
    fn a_text_stream_is_not_accepted_as_an_image() {
        assert!(image_attachment("not-an-image", Some("image/png"), false).is_none());
        assert!(image_attachment("aaaa", Some("image/png"), true).is_none());
    }
}
