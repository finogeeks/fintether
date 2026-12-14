//! Authentication-only owner WSS. Never dispatches tools or creates grants.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use fintether_protocol::envelope::EnvelopePayload;
use fintether_protocol::{
    auth::{hello_proof_signable_bytes, DeviceAuthChallenge},
    hello::DeviceWelcome,
    owner_frame::{OwnerFrame, Role, SessionEnd},
    Envelope, WS_CLOSE_LIVE_SESSION_ENDED,
};
use futures::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    tungstenite::{protocol::frame::coding::CloseCode, protocol::CloseFrame, Message},
    WebSocketStream,
};
#[derive(Debug)]
struct EmbedderClose(crate::operator_hooks::LiveSocketClose);
impl std::fmt::Display for EmbedderClose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.reason())
    }
}
impl std::error::Error for EmbedderClose {}

struct UntrackOwnerSocket {
    sockets: Arc<Mutex<super::live_sockets::LiveSockets>>,
    device_id: String,
    generation: u64,
}
impl Drop for UntrackOwnerSocket {
    fn drop(&mut self) {
        self.sockets
            .lock()
            .untrack(&self.device_id, self.generation);
    }
}

fn single<'a, B>(req: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = req.headers().get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}
pub(super) fn upgrade<B>(app: &OwnerApp, req: &Request<B>) -> Result<Response<String>, StatusCode> {
    if req.method() != "GET"
        || req.uri().query().is_some()
        || req.uri().authority().is_some()
        || req.uri().scheme().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if single(req, "host") != Some(&app.host)
        || req.headers().contains_key("cookie")
        || req.headers().contains_key("authorization")
    {
        return Err(StatusCode::FORBIDDEN);
    }
    for name in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "content-length",
        "transfer-encoding",
    ] {
        if req.headers().contains_key(name) {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    if req.headers().contains_key("origin") && single(req, "origin") != Some(&app.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    if req.headers().contains_key("sec-fetch-dest")
        || req.headers().contains_key("sec-websocket-protocol")
        || req.headers().contains_key("sec-websocket-extensions")
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if app.state.lock().owner.is_none() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if single(req, "upgrade").is_none_or(|v| !v.eq_ignore_ascii_case("websocket"))
        || single(req, "connection").is_none_or(|v| {
            !v.split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
        })
        || single(req, "sec-websocket-version") != Some("13")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let key = single(req, "sec-websocket-key").ok_or(StatusCode::BAD_REQUEST)?;
    if STANDARD.decode(key).map(|v| v.len()).ok() != Some(16) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut result = response(StatusCode::SWITCHING_PROTOCOLS, "", "text/plain");
    result
        .headers_mut()
        .insert("upgrade", "websocket".parse().unwrap());
    result
        .headers_mut()
        .insert("connection", "Upgrade".parse().unwrap());
    result.headers_mut().insert(
        "sec-websocket-accept",
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes())
            .parse()
            .unwrap(),
    );
    Ok(result)
}
pub(super) fn timestamp(app: &OwnerApp) -> i64 {
    app.clock.now_ms()
}
async fn read<T: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<T>,
    seconds: u64,
) -> anyhow::Result<OwnerFrame> {
    let message = tokio::time::timeout(Duration::from_secs(seconds), ws.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("device closed"))??;
    match message {
        Message::Text(text) if text.len() <= 16384 => Ok(serde_json::from_str(&text)?),
        _ => anyhow::bail!("device frame refused"),
    }
}
#[allow(unused_mut)]
async fn send<T: AsyncRead + AsyncWrite + Unpin>(
    app: &OwnerApp,
    ws: &mut WebSocketStream<T>,
    hello: &OwnerFrame,
    seq: u64,
    nonce: &str,
    #[cfg_attr(not(test), allow(unused_mut))] mut payload: EnvelopePayload,
) -> anyhow::Result<()> {
    #[cfg(test)]
    if let EnvelopePayload::Mcp(ref mut m) = payload {
        if m.method.as_deref() == Some("owner/approval_decision") {
            if let Some(params) = m.params.as_mut() {
                super::a17_wire_fault::apply_approval_dispatch(params);
            }
        }
    }
    let mut frame = OwnerFrame {
        role: Role::Gateway,
        gateway_origin: app.origin.clone(),
        owner: hello.owner.clone(),
        tenant_id: hello.owner.tenant_id.clone(),
        signing_key_id: Some(app.signer.signing_key_id().into()),
        daemon: hello.daemon.clone(),
        envelope: Envelope {
            v: 1,
            device_id: hello.envelope.device_id.clone(),
            seq,
            ts_unix_ms: timestamp(app),
            call_id: nonce.into(),
            sig: None,
            payload,
        },
        signature: String::new(),
    };
    frame.signature = hex::encode(
        app.signer
            .sign(&frame.signing_bytes()?, app.signer.signing_key_id())
            .await?
            .to_bytes(),
    );
    let text = serde_json::to_string(&frame)?;
    tokio::time::timeout(Duration::from_secs(5), ws.send(Message::Text(text))).await??;
    Ok(())
}
struct Live {
    ids: Arc<Mutex<std::collections::HashSet<String>>>,
    id: String,
    channels: super::signed_read::Channels,
    environment_channels: super::environments::Channels,
    defaults: Arc<Mutex<std::collections::HashMap<String, crate::pairing_store::DefaultAdmission>>>,
    contexts: super::target_provenance::LiveDeviceContexts,
}
impl Drop for Live {
    fn drop(&mut self) {
        self.channels.lock().remove(&self.id);
        self.environment_channels.lock().remove(&self.id);
        self.defaults.lock().remove(&self.id);
        self.ids.lock().remove(&self.id);
        self.contexts.lock().remove(&self.id);
    }
}
/// Per-session flow control for terminal ACK replay. A confirm already on the
/// wire is not resent on every 250 ms tick while the daemon is still draining
/// its queue. Without this, a large unreceipted backlog was re-sent faster than
/// the daemon could answer, the duplicate confirms piled up in the daemon's
/// inbound queue, and a lost-receipt redelivery waited seconds behind them.
/// A confirmed receipt clears its entry, so a later lost receipt is redelivered
/// on the next tick. Data-only: this never grants or extends authority.
#[derive(Default)]
struct AckInflight {
    sent: std::collections::HashMap<String, tokio::time::Instant>,
}
const ACK_RETRY: Duration = Duration::from_secs(5);
const ACK_INFLIGHT_MAX: usize = 1024;
impl AckInflight {
    /// Returns true and records the send when `call_id` may be (re)sent now.
    fn begin(&mut self, call_id: &str, now: tokio::time::Instant) -> bool {
        if let Some(at) = self.sent.get(call_id) {
            if now.saturating_duration_since(*at) < ACK_RETRY {
                return false;
            }
        } else if self.sent.len() >= ACK_INFLIGHT_MAX {
            self.sent
                .retain(|_, at| now.saturating_duration_since(*at) < ACK_RETRY);
            if self.sent.len() >= ACK_INFLIGHT_MAX {
                return false;
            }
        }
        self.sent.insert(call_id.to_owned(), now);
        true
    }
    fn confirmed(&mut self, call_id: &str) {
        self.sent.remove(call_id);
    }
}
async fn replay_terminal_acks<T: AsyncRead + AsyncWrite + Unpin>(
    app: &OwnerApp,
    ws: &mut WebSocketStream<T>,
    hello: &OwnerFrame,
    nonce: &str,
    tx_seq: &mut u64,
    inflight: &mut AckInflight,
) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let device = hello.envelope.device_id.clone();
        // Replay runs on a tick; a full admission pool waits for the next one.
        let ids = match app
            .pairing_work(None, move |s, o, n| {
                s.terminal_ack_candidates(&o, &device, n)
            })
            .await
        {
            Ok(ids) => ids,
            Err(StatusCode::SERVICE_UNAVAILABLE) => return Ok(()),
            Err(_) => anyhow::bail!("terminal ACK candidates refused"),
        };
        for id in ids {
            let device = hello.envelope.device_id.clone();
            let signing = app.signer.signing_key_id().to_owned();
            let ack = match app
                .pairing_work(None, move |s, o, n| {
                    s.stored_terminal_ack(&o, &device, &id, &signing, n)
                })
                .await
            {
                Ok(ack) => ack,
                Err(StatusCode::SERVICE_UNAVAILABLE) => return Ok(()),
                Err(_) => anyhow::bail!("terminal ACK authority refused"),
            };
            if let Some((call, ack)) = ack {
                if !inflight.begin(&call.call_id, tokio::time::Instant::now()) {
                    continue;
                }
                let payload = EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame {
                    jsonrpc: "2.0".into(),
                    id: Some(serde_json::json!(call.call_id)),
                    method: Some(
                        if hello
                            .daemon
                            .capabilities
                            .iter()
                            .any(|v| v == "owner_terminal_ack_receipt_v1")
                        {
                            "owner/result_ack_confirm"
                        } else {
                            "owner/result_ack"
                        }
                        .into(),
                    ),
                    params: Some(serde_json::to_value(ack)?),
                    result: None,
                    error: None,
                });
                app.owner_audit.read(&call, "terminal_ack_replayed")?;
                send(app, ws, hello, *tx_seq, nonce, payload).await?;
                *tx_seq = tx_seq
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("sequence exhausted"))?;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}
pub(super) async fn session<T: AsyncRead + AsyncWrite + Unpin>(
    app: Arc<OwnerApp>,
    mut ws: WebSocketStream<T>,
) {
    let result = tokio::time::timeout(Duration::from_secs(15), authenticate(&app, &mut ws)).await;
    let mut embedder_close = None;
    let mut ended = result
        .as_ref()
        .ok()
        .and_then(|r| r.as_ref().err())
        .and_then(|e| e.downcast_ref::<SessionEnd>())
        .copied();
    if let Ok(Ok((hello, key, token, nonce, _live))) = result {
        let device_for_lease = hello.envelope.device_id.clone();
        let mut leased = false;
        let session_hooks = app.hooks.lock().clone();
        if let Some(hooks) = session_hooks {
            let tenant = app
                .state
                .lock()
                .owner
                .as_ref()
                .map(|o| o.tenant_id.clone())
                .unwrap_or_else(|| "default".into());
            match hooks
                .connection_router
                .claim_device_session(&tenant, &device_for_lease, &hooks.gateway_instance_id)
                .await
            {
                Ok(true) => leased = true,
                _ => return,
            }
        }
        let (mut rx_seq, mut tx_seq) = (3u64, 3u64);
        let mut inflight = AckInflight::default();
        let (sender, mut jobs) = tokio::sync::mpsc::channel(1);
        let supports_read = hello
            .daemon
            .capabilities
            .iter()
            .any(|v| v == "owner_signed_read_v1")
            && matches!(&hello.envelope.payload,EnvelopePayload::Hello(h) if h.tools.iter().any(|t|t.name=="fs_read"&&t.intent==fintether_protocol::tool::ToolIntent::Read&&!t.long_running));
        if supports_read {
            app.read_channels
                .lock()
                .insert(hello.envelope.device_id.clone(), sender);
        }
        if hello
            .daemon
            .capabilities
            .iter()
            .any(|v| v == "owner_terminal_data_v1")
        {
            // Restart/ACK-loss replay deletes DATA only after re-reading a durable
            // terminal row under the current owner/device/key/grant and original TTL.
            if replay_terminal_acks(&app, &mut ws, &hello, &nonce, &mut tx_seq, &mut inflight)
                .await
                .is_err()
            {
                return;
            }
            tokio::spawn(super::signed_read::resume_results(
                app.clone(),
                hello.envelope.device_id.clone(),
                match &hello.envelope.payload {
                    EnvelopePayload::Hello(h) => h.paused_request_ids.clone(),
                    _ => vec![],
                },
            ));
        }
        let (environment_sender, mut environment_jobs) = tokio::sync::mpsc::channel(4);
        let supports_environments = hello
            .daemon
            .capabilities
            .iter()
            .any(|c| c == fintether_protocol::environment::CAPABILITY)
            && matches!(&hello.envelope.payload,EnvelopePayload::Hello(h) if h.tools.iter().any(|t|t.name=="get_device_environments"));
        if supports_environments {
            app.environment_channels
                .lock()
                .insert(hello.envelope.device_id.clone(), environment_sender);
        }
        let mut environment_pending: Option<super::environments::Pending> = None;
        let mut environment_active: Vec<super::environments::Active> = Vec::new();
        let mut environment_tick = tokio::time::interval(Duration::from_secs(2));
        let mut pending: Option<super::signed_read::PendingRead> = None;
        let supports_cancel = hello
            .daemon
            .capabilities
            .iter()
            .any(|v| v == "owner_scoped_cancel_v1");
        let mut paused = match &hello.envelope.payload {
            EnvelopePayload::Hello(h) => h.paused_request_ids.clone(),
            _ => vec![],
        };
        let terminal_data = hello
            .daemon
            .capabilities
            .iter()
            .any(|v| v == "owner_terminal_data_v1");
        let mut ack_tick = tokio::time::interval(Duration::from_millis(250));
        ack_tick.tick().await;
        let mut pause_tick = tokio::time::interval(Duration::from_millis(250));
        let mut cancel_sent = false;
        // Long-running jobs stay here after the accepted ack so grant revoke can
        // still best-effort cancel them (R-1). Bound matches paused tracking.
        let mut executing: Vec<(
            fintether_protocol::owner_read::ReadCall,
            fintether_protocol::owner_read::ApprovalDecision,
        )> = Vec::new();
        let mut executing_cancel_sent: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        // Only active globally-permit-bounded calls; no unbounded paused-record scan.
        let mut authority_tick = tokio::time::interval(Duration::from_millis(100));
        let (socket_generation, mut close_rx) =
            app.live_sockets.lock().track(&hello.envelope.device_id);
        let _untrack = UntrackOwnerSocket {
            sockets: app.live_sockets.clone(),
            device_id: hello.envelope.device_id.clone(),
            generation: socket_generation,
        };
        loop {
            let deadline = pending
                .as_ref()
                .map(|p| p.deadline)
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(10));
            let environment_deadline = environment_pending
                .as_ref()
                .map(|j| j.deadline)
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(10));
            let step: anyhow::Result<()> = async {
                tokio::select! {
                    changed = close_rx.changed() => {
                        if changed.is_err() {
                            anyhow::bail!("live socket replaced");
                        }
                        if let Some(reason) = *close_rx.borrow() {
                            return Err(anyhow::Error::new(EmbedderClose(reason)));
                        }
                    }
                    _=environment_tick.tick(),if supports_environments=>{
                        let mut ended=Vec::new();
                        for active in &environment_active {
                            let allowed=timestamp(&app)<active.until && super::environments::admitted(&app,&active.access,&active.call).await.is_ok();
                            let lease=fintether_protocol::environment::Lease{binding:active.call.binding.clone(),preparation_id:active.preparation_id.clone(),plan_digest:active.plan_digest.clone(),valid_until:if allowed {timestamp(&app)+fintether_protocol::environment::LEASE_MS}else{0}};
                            let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(lease.preparation_id)),method:Some("owner/environment_lease".into()),params:Some(serde_json::to_value(lease)?),result:None,error:None});
                            send(&app,&mut ws,&hello,tx_seq,&nonce,payload).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                            if !allowed {app.owner_audit.environment(&active.call,"authorization_ended")?;ended.push(active.preparation_id.clone());}
                        }
                        environment_active.retain(|a|!ended.contains(&a.preparation_id));
                    },
                    _=tokio::time::sleep_until(environment_deadline),if environment_pending.is_some()=>{
                        if let Some(job)=environment_pending.take(){let _=job.reply.send(Err("timed_out"));}anyhow::bail!("environment response deadline");
                    },
                    job=environment_jobs.recv(),if supports_environments&&environment_pending.is_none()&&pending.is_none()=>{
                        let job=job.ok_or_else(||anyhow::anyhow!("environment channel ended"))?;
                        if job.reply.is_closed(){return Ok(());}
                        if tokio::time::Instant::now()>=job.deadline||!job.call.valid(timestamp(&app))||super::environments::admitted(&app,&job.access,&job.call).await.is_err(){app.owner_audit.environment(&job.call,"authorization_ended")?;let _=job.reply.send(Err("authorization_ended"));return Ok(());}
                        if matches!(job.call.operation,fintether_protocol::environment::Operation::Workspace{..}) && !hello.daemon.capabilities.iter().any(|c|c==fintether_protocol::workspace::CAPABILITY){let _=job.reply.send(Err("workspace_execution_unsupported"));return Ok(());}
                        // Refuse new work before dispatch when completion has not
                        // been observed for too many jobs. Poll/cancel must remain
                        // serviceable; exhaustion must not close the paired socket.
                        if environment_active.len()>=16 && matches!(job.call.operation,fintether_protocol::environment::Operation::Prepare{..}|fintether_protocol::environment::Operation::Workspace{request:fintether_protocol::workspace::Operation::Run{..}}) {let _=job.reply.send(Err("job_tracking_limit_poll_existing_jobs"));return Ok(());}
                        send(&app,&mut ws,&hello,tx_seq,&nonce,super::environments::payload(&job.call)).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                        environment_pending=Some(job);
                    },
                    _=ack_tick.tick(),if terminal_data&&pending.is_none()=>{replay_terminal_acks(&app,&mut ws,&hello,&nonce,&mut tx_seq,&mut inflight).await?;},
                    _=pause_tick.tick(),if supports_cancel&&pending.is_none()&&!paused.is_empty()=>{
                        // At most16 tracked pauses; never send another pause control
                        // into an active executor's request-bound cancellation stream.
                        let ids=paused.clone();let device=hello.envelope.device_id.clone();let public=hex::encode(key.as_bytes());let signing=app.signer.signing_key_id().to_owned();
                        let stops=match app.pairing_work(None,move|s,o,n|s.cancelled_pauses(&o,&device,&public,&signing,&ids,n)).await {Ok(stops)=>stops,Err(StatusCode::SERVICE_UNAVAILABLE)=>return Ok(()),Err(_)=>anyhow::bail!("paused cancellation authority refused")};
                        tokio::time::timeout(Duration::from_secs(5),async {
                            for r in stops {
                                let cancellation=fintether_protocol::owner_read::CancelCall::for_call(&r.call)?;
                                let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(r.call.call_id)),method:Some("owner/cancel_call".into()),params:Some(serde_json::to_value(cancellation)?),result:None,error:None});
                                app.owner_audit.read(&r.call,"paused_cancel_dispatched")?;
                                send(&app,&mut ws,&hello,tx_seq,&nonce,payload).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                                paused.retain(|id|id!=&r.needs.request_id);
                            }
                            Ok::<(),anyhow::Error>(())
                        }).await??;
                    },
                    _=authority_tick.tick(),if pending.is_none()||!cancel_sent=>{
                        // An idle session has no job/input to trigger these checks.
                        // Observe removal on the existing bounded authority tick,
                        // not only after the next daemon heartbeat. Keep active
                        // execution on the scoped best-effort cancel path below.
                        // Admission is fail-fast; a full pool here only means the
                        // next tick asks again, never that authority ended.
                        if pending.is_none() {
                            let public=hex::encode(key.as_bytes());let handle=token.clone();let device=hello.envelope.device_id.clone();
                            let removed=match app.pairing_work(None,move|store,owner,_|store.session_end(&device,&public,&handle,&owner)).await {Ok(removed)=>removed,Err(StatusCode::SERVICE_UNAVAILABLE)=>return Ok(()),Err(_)=>anyhow::bail!("device authorization ended")};
                            let end=removed.or_else(||app.daemon_policy.lock().admit(&hello.daemon).err().map(|_|SessionEnd::UpgradeRequired));
                            if let Some(end)=end {send(&app,&mut ws,&hello,tx_seq,&nonce,end.payload()).await?;return Err(anyhow::Error::new(end));}
                            if supports_cancel {
                                let mut i=0;
                                while i<executing.len() {
                                    let (call,decision)=&executing[i];
                                    if executing_cancel_sent.contains(&call.call_id) {i+=1;continue;}
                                    let d=fintether_protocol::owner_read::ApprovalDispatch{call:call.clone(),decision:decision.clone()};
                                    let key_id=app.signer.signing_key_id().to_owned();
                                    match app.pairing_work(None,move|s,owner,now|s.check_approval_dispatch(&owner,&d,&key_id,now)).await {
                                        Ok(())=>{i+=1;continue;},
                                        Err(StatusCode::SERVICE_UNAVAILABLE)=>return Ok(()),
                                        Err(_)=>{},
                                    }
                                    let cancellation=fintether_protocol::owner_read::CancelCall::for_call(call)?;
                                    let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(call.call_id)),method:Some("owner/cancel_call".into()),params:Some(serde_json::to_value(cancellation)?),result:None,error:None});
                                    app.owner_audit.read(call,"cancel_dispatched")?;
                                    send(&app,&mut ws,&hello,tx_seq,&nonce,payload).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                                    executing_cancel_sent.insert(call.call_id.clone());
                                    i+=1;
                                }
                            }
                            return Ok(());
                        }
                        let job=pending.as_ref().ok_or_else(||anyhow::anyhow!("pending required"))?;
                        if !matches!(super::signed_read::admitted_job(&app,job).await,Ok(())|Err(StatusCode::SERVICE_UNAVAILABLE)) {
                            if supports_cancel {
                                let cancellation=fintether_protocol::owner_read::CancelCall::for_call(&job.call)?;
                                let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(job.call.call_id)),method:Some("owner/cancel_call".into()),params:Some(serde_json::to_value(cancellation)?),result:None,error:None});
                                // Audit first; failure closes instead of unlogged dispatch.
                                app.owner_audit.read(&job.call,"cancel_dispatched")?;
                                send(&app,&mut ws,&hello,tx_seq,&nonce,payload).await?;
                                tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                            }
                            cancel_sent=true;
                        }
                    },
                    _=tokio::time::sleep_until(deadline),if pending.is_some()=>{if let Some(p)=pending.take(){let _=p.reply.send(Err("timed_out"));}anyhow::bail!("read response deadline");},
                    job=jobs.recv(),if supports_read&&pending.is_none()&&environment_pending.is_none()=>{
                        let job=job.ok_or_else(||anyhow::anyhow!("read channel ended"))?;
                        if job.reply.is_closed(){return Ok(());}
                        if tokio::time::Instant::now()>=job.deadline || super::signed_read::admitted_job(&app,&job).await.is_err(){let _=job.reply.send(Err("authorization_ended"));return Ok(());}
                        // Current device enrollment and version checked immediately below too.
                        let public=hex::encode(key.as_bytes());let handle=token.clone();let device=hello.envelope.device_id.clone();
                        let end=app.pairing_work(None,move|store,owner,_|store.session_end(&device,&public,&handle,&owner)).await.map_err(|_|anyhow::anyhow!("enrollment ended"))?;
                        anyhow::ensure!(end.is_none()&&app.daemon_policy.lock().admit(&hello.daemon).is_ok(),"device not admitted");
                        let declared=matches!(&hello.envelope.payload,EnvelopePayload::Hello(h) if h.tools.iter().any(|t|t.name==job.call.tool&&t.intent==job.call.intent));
                        if !declared || (job.call.tool=="fs_write"&&!hello.daemon.capabilities.iter().any(|v|v=="owner_approved_write_v1")){let _=job.reply.send(Err("grant_denied"));return Ok(());}
                        let (method,params)=if let Some(a)=&job.approval{anyhow::ensure!(hello.daemon.capabilities.iter().any(|v|v=="owner_approval_read_v1"),"approval capability required");(if job.recovery {anyhow::ensure!(hello.daemon.capabilities.iter().any(|v|v=="owner_terminal_data_v1"),"terminal data capability required");"owner/result_recover"}else{"owner/approval_decision"},serde_json::to_value(fintether_protocol::owner_read::ApprovalDispatch{call:job.call.clone(),decision:a.clone()})?)}else{("owner/read",serde_json::to_value(&job.call)?)};
                        let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(job.call.call_id)),method:Some(method.into()),params:Some(params),result:None,error:None});
                        app.owner_audit.read(&job.call,"dispatched")?;
                        send(&app,&mut ws,&hello,tx_seq,&nonce,payload).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;pending=Some(job);cancel_sent=false;
                    },
                    received=read(&mut ws,45)=>{
                        let frame=received?;frame.verify(&key,Role::Device,&app.origin,&hello.owner,&hello.envelope.device_id,rx_seq,timestamp(&app))?;
                        anyhow::ensure!(frame.daemon==hello.daemon&&frame.envelope.call_id==nonce,"session context mismatch");rx_seq=rx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                        let public=hex::encode(key.as_bytes());let handle=token.clone();let device=hello.envelope.device_id.clone();
                        let removed=app.pairing_work(None,move|store,owner,_|store.session_end(&device,&public,&handle,&owner)).await.map_err(|_|anyhow::anyhow!("device authorization ended"))?;
                        let end=removed.or_else(||app.daemon_policy.lock().admit(&hello.daemon).err().map(|_|SessionEnd::UpgradeRequired));
                        if let Some(end)=end {send(&app,&mut ws,&hello,tx_seq,&nonce,end.payload()).await?;return Err(anyhow::Error::new(end));}
                        match frame.envelope.payload {
                            EnvelopePayload::Heartbeat{seq,display_name,..} if seq==frame.envelope.seq=>{
                                if let Some(name) = display_name {
                                    publish_standard_display_name(&app, &hello.envelope.device_id, &name);
                                }
                                send(&app,&mut ws,&hello,tx_seq,&nonce,EnvelopePayload::Heartbeat{seq:tx_seq,policy_version:None,display_name:None}).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                            },
                            EnvelopePayload::Mcp(m)=>{
                                if m.method.as_deref()==Some("owner/environment_result") {
                                    let job=environment_pending.take().ok_or_else(||anyhow::anyhow!("unsolicited environment result"))?;
                                    anyhow::ensure!(m.jsonrpc=="2.0"&&m.params.is_none()&&m.error.is_none()&&m.id==Some(serde_json::json!(job.call.request_id)),"environment correlation mismatch");
                                    let result:fintether_protocol::environment::Reply=serde_json::from_value(m.result.ok_or_else(||anyhow::anyhow!("environment result required"))?)?;
                                    anyhow::ensure!(result.matches(&job.call),"environment result context mismatch");
                                    if super::environments::admitted(&app,&job.access,&job.call).await.is_err(){app.owner_audit.environment(&job.call,"authorization_ended")?;let _=job.reply.send(Err("authorization_ended"));return Ok(());}
                                    if let Some(v)=&result.value {
                                        if let Some(id)=v.get("preparation_id").or_else(||v.get("execution_id")).and_then(serde_json::Value::as_str){
                                            if matches!(job.call.operation,fintether_protocol::environment::Operation::Prepare{..}|fintether_protocol::environment::Operation::Workspace{request:fintether_protocol::workspace::Operation::Run{..}})&&v.get("state").and_then(serde_json::Value::as_str)==Some("running") {
                                                environment_active.retain(|a|a.preparation_id!=id);
                                                anyhow::ensure!(environment_active.len()<16,"environment active bound");
                                                environment_active.push(super::environments::Active{call:job.call.clone(),access:job.access.clone(),preparation_id:id.into(),plan_digest:v.get("plan_digest").or_else(||v.get("authorization_digest")).and_then(serde_json::Value::as_str).ok_or_else(||anyhow::anyhow!("plan digest required"))?.into(),until:timestamp(&app)+600_000});
                                            }else if v.get("state").and_then(serde_json::Value::as_str).is_some_and(|s|matches!(s,"ready"|"failed"|"cancelled"|"interrupted"|"succeeded"|"program_failed"|"launch_failed"|"timed_out"|"artifact_failed")){
                                                environment_active.retain(|a|a.preparation_id!=id);
                                            }else if let Some(active)=environment_active.iter_mut().find(|a|a.preparation_id==id&&a.call.binding==job.call.binding){
                                                if super::environments::admitted(&app,&job.access,&active.call).await.is_ok(){active.access=job.access.clone();}
                                            }
                                        }
                                    }
                                    app.owner_audit.environment(&job.call,if result.error_code.is_some(){"refused"}else{"completed"})?;
                                    let _=job.reply.send(Ok(result));
                                    return Ok(());
                                }
                                if m.method.as_deref()==Some("owner/result_acked") {
                                    anyhow::ensure!(hello.daemon.capabilities.iter().any(|v|v=="owner_terminal_ack_receipt_v1")&&m.jsonrpc=="2.0"&&m.result.is_none()&&m.error.is_none(),"ACK receipt frame");
                                    let ack:fintether_protocol::owner_read::ResultAck=serde_json::from_value(m.params.ok_or_else(||anyhow::anyhow!("ACK receipt context"))?)?;
                                    anyhow::ensure!(m.id==Some(serde_json::json!(ack.call_id)),"ACK receipt correlation");
                                    let device=hello.envelope.device_id.clone();let signing=app.signer.signing_key_id().to_owned();
                                    let call=app.pairing_work(None,move|s,o,n|s.confirm_terminal_ack(&o,&device,&signing,&ack,n)).await.map_err(|_|anyhow::anyhow!("ACK confirmation refused"))?;
                                    inflight.confirmed(&call.call_id);app.owner_audit.read(&call,"terminal_ack_confirmed")?;
                                    return Ok(());
                                }
                                let job=pending.take().ok_or_else(||anyhow::anyhow!("unsolicited read result"))?;
                                anyhow::ensure!(m.jsonrpc=="2.0"&&m.method.is_none()&&m.params.is_none()&&m.error.is_none()&&m.id.as_ref().and_then(serde_json::Value::as_str)==Some(job.call.call_id.as_str()),"result correlation mismatch");
                                let result:fintether_protocol::owner_read::ReadResult=serde_json::from_value(m.result.ok_or_else(||anyhow::anyhow!("result required"))?)?;
                                anyhow::ensure!(result.matches(&job.call),"request digest/call mismatch");
                                if super::signed_read::admitted_job(&app,&job).await.is_err(){app.owner_audit.read(&job.call,"authorization_ended")?;let _=job.reply.send(Err("authorization_ended"));}
                                else {
                                    if let Some(needs)=result.approval.clone(){
                                      let access=job.access.clone();let call=job.call.clone();let public=hex::encode(key.as_bytes());let signing=app.signer.signing_key_id().to_owned();
                                      let record=app.pairing_work(None,move|s,owner,now|s.pause_approval(&owner,&access,call,needs,crate::pairing_store::ApprovalKeys{device_key:public,gateway_signing_key_id:signing},now)).await.map_err(|_|anyhow::anyhow!("approval admission refused"))?;app.owner_audit.approval(&record)?;
                                      let notify_hooks=app.hooks.lock().clone();
                                      if let Some(hooks)=notify_hooks{
                                        let owner=record.owner.clone();
                                        let request=record.needs.request_id.clone();
                                        let url=format!("{}/approvals/{}",app.origin,request);
                                        let expires=record.needs.expires_at;
                                        let tenant=owner.tenant_id.clone();
                                        let notes=hooks.notifications.clone();
                                        tokio::spawn(async move {let _=notes.enqueue_approval_notification(&tenant,&owner,&request,&url,expires).await;});
                                      }
                                      if !paused.contains(&record.needs.request_id){anyhow::ensure!(paused.len()<16,"paused tracking bound");paused.push(record.needs.request_id.clone());}
                                    }
                                    if let Some(decision)=&job.approval {
                                        paused.retain(|id|id!=&decision.request_id);
                                        let request=decision.request_id.clone();let terminal=result.clone();
                                        app.pairing_work(None,move|s,o,n|s.finish_approval(&o,&request,Some(terminal),n)).await.map_err(|_|anyhow::anyhow!("terminal persistence refused"))?;
                                        if hello.daemon.capabilities.iter().any(|v|v=="owner_terminal_data_v1") {
                                            let device=hello.envelope.device_id.clone();let request=decision.request_id.clone();let signing=app.signer.signing_key_id().to_owned();
                                            if let Some((_,ack))=app.pairing_work(None,move|s,o,n|s.stored_terminal_ack(&o,&device,&request,&signing,n)).await.map_err(|_|anyhow::anyhow!("stored ACK authority refused"))? {
                                            let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(job.call.call_id)),method:Some(if hello.daemon.capabilities.iter().any(|v|v=="owner_terminal_ack_receipt_v1"){"owner/result_ack_confirm"}else{"owner/result_ack"}.into()),params:Some(serde_json::to_value(ack)?),result:None,error:None});
                                            app.owner_audit.read(&job.call,"terminal_stored_ack")?;
                                            send(&app,&mut ws,&hello,tx_seq,&nonce,payload).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow::anyhow!("sequence exhausted"))?;
                                            }
                                        }
                                    }
                                    let accepted=result.approval.is_none()&&result.error_code.is_none()&&result.result.as_ref().and_then(|v|v.get("status")).and_then(|v|v.as_str())==Some("accepted");
                                    if accepted {
                                        if let Some(decision)=job.approval.clone() {
                                            if executing.len()<16 && !executing.iter().any(|(c,_)|c.call_id==job.call.call_id) {
                                                executing.push((job.call.clone(),decision));
                                            }
                                        }
                                    } else {
                                        executing.retain(|(c,_)|c.call_id!=job.call.call_id);
                                        executing_cancel_sent.remove(&job.call.call_id);
                                    }
                                    app.owner_audit.read(&job.call,if result.approval.is_some(){"needs_approval"}else{result.error_code.as_deref().unwrap_or("succeeded")})?;let _=job.reply.send(Ok(result));}
                            },
                            _=>anyhow::bail!("unsupported device frame"),
                        }
                    }
                }
                Ok(())
            }.await;
            if let Err(error) = step {
                embedder_close = error.downcast_ref::<EmbedderClose>().map(|close| close.0);
                ended = error.downcast_ref::<SessionEnd>().copied();
                // A removed enrollment can make idle ACK/paused cleanup refuse
                // before the next heartbeat checks it. Never leave the daemon
                // with an unsigned close in place of its authenticated lifecycle
                // control. Only the original proved full context can find this
                // durable terminal marker; a live session gets no new authority.
                if ended.is_none() {
                    let device = hello.envelope.device_id.clone();
                    let public = hex::encode(key.as_bytes());
                    let handle = token.clone();
                    if let Ok(Some(end)) = app
                        .pairing_work(None, move |store, owner, _| {
                            store.session_end(&device, &public, &handle, &owner)
                        })
                        .await
                    {
                        if send(&app, &mut ws, &hello, tx_seq, &nonce, end.payload())
                            .await
                            .is_ok()
                        {
                            ended = Some(end);
                        }
                    }
                }
                break;
            }
        }
        if leased {
            let release_hooks = app.hooks.lock().clone();
            if let Some(hooks) = release_hooks {
                let _ = hooks
                    .connection_router
                    .release_device_session(&device_for_lease)
                    .await;
            }
        }
    }

    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        ws.close(Some(CloseFrame {
            code: ended
                .map(|e| CloseCode::from(e.close_code()))
                .or_else(|| embedder_close.map(|_| CloseCode::from(WS_CLOSE_LIVE_SESSION_ENDED)))
                .unwrap_or(CloseCode::Policy),
            reason: ended
                .map(|e| e.code())
                .or_else(|| embedder_close.map(|reason| reason.reason()))
                .unwrap_or("device session ended")
                .into(),
        })),
    )
    .await;
}
fn publish_standard_display_name(app: &OwnerApp, device_id: &str, raw: &str) {
    let Ok(name) = fintether_protocol::device_name::validate_display_name(raw) else {
        return;
    };
    let now = app.clock.now_ms();
    let _ = app
        .pairing_store
        .lock()
        .standard_set_display_name(device_id, &name, now);
}

async fn authenticate<T: AsyncRead + AsyncWrite + Unpin>(
    app: &OwnerApp,
    ws: &mut WebSocketStream<T>,
) -> anyhow::Result<(OwnerFrame, VerifyingKey, String, String, Live)> {
    let hello = read(ws, 5).await?;
    let device = match &hello.envelope.payload {
        EnvelopePayload::Hello(h) => h,
        _ => anyhow::bail!("hello required"),
    };
    anyhow::ensure!(
        device.v == 1
            && device.device_id == hello.envelope.device_id
            && device.connection_count > 0
            && device.connection_count <= i64::MAX as u64
            && valid_advertised_tools(&device.tools, &hello.daemon.capabilities),
        "invalid device hello"
    );
    let bytes: [u8; 32] = hex::decode(&device.public_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid device key"))?;
    let key = VerifyingKey::from_bytes(&bytes)?;
    anyhow::ensure!(
        hex::encode(bytes) == device.public_key
            && fintether_protocol::device_id_from_public(&key) == device.device_id,
        "device key mismatch"
    );
    hello.verify(
        &key,
        Role::Device,
        &app.origin,
        &hello.owner,
        &device.device_id,
        1,
        timestamp(app),
    )?;
    let id = device.device_id.clone();
    let public = device.public_key.clone();
    let token = device.token.clone();
    let handle = token.clone();
    let public2 = public.clone();
    let id2 = id.clone();
    let pinned_owner = hello.owner.clone();
    let removed = app
        .pairing_work(None, move |store, owner, _| {
            if owner != pinned_owner {
                return Err(crate::pairing_store::PairingError::Denied);
            }
            store.session_end(&id2, &public2, &handle, &owner)
        })
        .await
        .map_err(|_| anyhow::anyhow!("device lookup refused"))?;
    if removed.is_none() && app.daemon_policy.lock().admit(&hello.daemon).is_err() {
        // Safe, non-mutating early refusal bound to the device's fresh Hello
        // nonce and valid key signature. Never clears a pin or admits live state.
        send(
            app,
            ws,
            &hello,
            1,
            &hello.envelope.call_id,
            SessionEnd::UpgradeRequired.payload(),
        )
        .await?;
        return Err(anyhow::Error::new(SessionEnd::UpgradeRequired));
    }
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    let issued = timestamp(app);
    let expires = issued + 10000;
    send(
        app,
        ws,
        &hello,
        1,
        &nonce,
        EnvelopePayload::AuthChallenge(DeviceAuthChallenge {
            v: 1,
            device_id: id.clone(),
            nonce: nonce.clone(),
            connection_count: device.connection_count,
            issued_unix_ms: issued,
            expires_unix_ms: expires,
        }),
    )
    .await?;
    let reply = read(ws, 10).await?;
    reply.verify(
        &key,
        Role::Device,
        &app.origin,
        &hello.owner,
        &id,
        2,
        timestamp(app),
    )?;
    anyhow::ensure!(
        reply.daemon == hello.daemon && reply.envelope.call_id == nonce,
        "proof context mismatch"
    );
    let proof = match reply.envelope.payload {
        EnvelopePayload::AuthProof(p) => p,
        _ => anyhow::bail!("proof required"),
    };
    anyhow::ensure!(
        proof.v == 1
            && proof.device_id == id
            && proof.nonce == nonce
            && proof.connection_count == device.connection_count
            && timestamp(app) <= expires
            && proof.ts_unix_ms.abs_diff(timestamp(app)) <= 60000,
        "proof mismatch or expiry"
    );
    let signature = Signature::from_slice(&hex::decode(proof.signature)?)?;
    key.verify_strict(
        &hello_proof_signable_bytes(&nonce, &id, proof.connection_count, proof.ts_unix_ms),
        &signature,
    )?;
    // Recheck removal after proof: a device may be removed while challenged.
    let id_check = id.clone();
    let key_check = public.clone();
    let token_check = token.clone();
    let owner_check = hello.owner.clone();
    let current = app
        .pairing_work(None, move |store, owner, _| {
            if owner != owner_check {
                return Err(crate::pairing_store::PairingError::Denied);
            }
            store.session_end(&id_check, &key_check, &token_check, &owner)
        })
        .await
        .map_err(|_| anyhow::anyhow!("device authorization ended"))?;
    if let Some(end) = current.or(removed) {
        send(app, ws, &hello, 2, &nonce, end.payload()).await?;
        return Err(anyhow::Error::new(end));
    }
    if app.daemon_policy.lock().admit(&hello.daemon).is_err() {
        send(
            app,
            ws,
            &hello,
            2,
            &nonce,
            SessionEnd::UpgradeRequired.payload(),
        )
        .await?;
        return Err(anyhow::Error::new(SessionEnd::UpgradeRequired));
    }
    // Reject newer duplicate while retaining the existing authenticated session.
    {
        let mut ids = app.live_devices.lock();
        anyhow::ensure!(!ids.contains(&id), "duplicate device session");
        ids.insert(id.clone());
    }
    if let EnvelopePayload::Hello(h) = &hello.envelope.payload {
        if let Some(roots) = h.workspace_roots.clone() {
            app.live_device_context.lock().insert(id.clone(), roots);
        }
    }
    let live = Live {
        ids: app.live_devices.clone(),
        channels: app.read_channels.clone(),
        environment_channels: app.environment_channels.clone(),
        defaults: app.default_devices.clone(),
        contexts: app.live_device_context.clone(),
        id: id.clone(),
    };
    let build = hello.daemon.clone();
    let count = proof.connection_count;
    let handle = token.clone();
    let pinned_owner = hello.owner.clone();
    let id2 = id.clone();
    app.pairing_work(None, move |store, owner, now| {
        if owner != pinned_owner {
            return Err(crate::pairing_store::PairingError::Denied);
        }
        store.admit_session(
            &id2,
            &public,
            &handle,
            &owner,
            crate::pairing_store::SessionAdmission {
                connection_count: count,
                build: &build,
                now_unix_ms: now,
            },
        )
    })
    .await
    .map_err(|_| anyhow::anyhow!("authenticated device admission refused"))?;
    if let EnvelopePayload::Hello(h) = &hello.envelope.payload {
        if let Some(name) = &h.display_name {
            publish_standard_display_name(app, &id, name);
        }
    }
    let paused = match &hello.envelope.payload {
        EnvelopePayload::Hello(h) => h.paused_request_ids.clone(),
        _ => vec![],
    };
    let reconcile_device = id.clone();
    app.pairing_work(None, move |s, o, n| {
        s.reconcile_approvals(&o, &reconcile_device, &paused, n)
    })
    .await
    .map_err(|_| anyhow::anyhow!("paused set refused"))?;

    let tools = match &hello.envelope.payload {
        EnvelopePayload::Hello(h) => h
            .tools
            .iter()
            .filter(|t| advertised_hello_tool(t, &hello.daemon.capabilities))
            .filter(|t| {
                t.name != "fs_write"
                    || hello
                        .daemon
                        .capabilities
                        .iter()
                        .any(|v| v == "owner_approved_write_v1")
            })
            .map(|t| t.name.clone())
            .collect(),
        _ => vec![],
    };
    app.default_devices.lock().insert(
        id.clone(),
        crate::pairing_store::DefaultAdmission {
            owner: hello.owner.clone(),
            device_id: id.clone(),
            public_key_hex: hex::encode(key.as_bytes()),
            gateway_signing_key_id: app.signer.signing_key_id().into(),
            connection_count: count,
            build: hello.daemon.clone(),
            tools,
        },
    );
    send(
        app,
        ws,
        &hello,
        2,
        &nonce,
        EnvelopePayload::Welcome(DeviceWelcome {
            gateway_keys: if hello
                .daemon
                .capabilities
                .iter()
                .any(|v| v == "gateway_successor_prepare_v1")
            {
                app.signer.successor_public_roster(&hello.owner)?
            } else if hello
                .daemon
                .capabilities
                .iter()
                .any(|v| v == "gateway_current_roster_v1")
            {
                app.signer.current_public_roster(&hello.owner.tenant_id)?
            } else {
                Vec::new()
            },
            v: 1,
            device_id: id,
            gateway_public_key: app.signer.public_key_hex(),
            heartbeat_interval_secs: 15,
            server_time_unix_ms: timestamp(app),
            session_nonce: nonce.clone(),
            enrolled_user_id: None,
        }),
    )
    .await?;
    Ok((hello, key, token, nonce, live))
}

fn valid_advertised_tools(
    tools: &[fintether_protocol::tool::ToolDescriptor],
    caps: &[String],
) -> bool {
    if tools.is_empty() {
        return true;
    }
    if tools.len() > 32
        || !tools.iter().enumerate().all(|(n, t)| {
            !tools[..n].iter().any(|old| old.name == t.name) && advertised_hello_tool(t, caps)
        })
    {
        return false;
    }
    let rooted_reader = caps.iter().any(|c| c == "owner_signed_read_v1")
        && tools.iter().any(|t| {
            t.name == "fs_read"
                && t.intent == fintether_protocol::tool::ToolIntent::Read
                && !t.long_running
        });
    let environments = caps
        .iter()
        .any(|c| c == fintether_protocol::environment::CAPABILITY)
        && tools.iter().all(|t| super::environments::is_tool(&t.name));
    rooted_reader || environments
}

fn advertised_hello_tool(t: &fintether_protocol::tool::ToolDescriptor, caps: &[String]) -> bool {
    let name_ok = (1..=128).contains(&t.name.len())
        && t.name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if !name_ok {
        return false;
    }
    if super::environments::is_tool(&t.name) {
        let workspace_tool = fintether_protocol::workspace::TOOL_NAMES.contains(&t.name.as_str());
        if workspace_tool
            && !caps
                .iter()
                .any(|c| c == fintether_protocol::workspace::CAPABILITY)
        {
            return false;
        }
        let expected = if fintether_protocol::workspace::read_tool(&t.name)
            || matches!(
                t.name.as_str(),
                "get_device_environments" | "get_environment_preparation"
            ) {
            fintether_protocol::tool::ToolIntent::Read
        } else {
            fintether_protocol::tool::ToolIntent::Write
        };
        return caps
            .iter()
            .any(|c| c == fintether_protocol::environment::CAPABILITY)
            && t.intent == expected
            && !t.long_running;
    }
    match (t.name.as_str(), t.intent, t.long_running) {
        ("fs_read", fintether_protocol::tool::ToolIntent::Read, false) => true,
        ("fs_write", fintether_protocol::tool::ToolIntent::Write, false) => {
            caps.iter().any(|v| v == "owner_approved_write_v1")
        }
        ("fs_list" | "surface_info" | "fs_delete", _, _) => false,
        (_, _, _) => true,
    }
}

#[cfg(test)]
mod ack_inflight_tests {
    use super::{AckInflight, ACK_INFLIGHT_MAX, ACK_RETRY};
    use std::time::Duration;
    #[test]
    fn unconfirmed_ack_is_not_resent_every_tick_but_lost_receipt_is_redelivered_next_tick() {
        let t0 = tokio::time::Instant::now();
        let mut f = AckInflight::default();
        assert!(f.begin("a", t0));
        // 250 ms replay ticks while the daemon is still draining: no duplicate confirms.
        for n in 1..20u64 {
            assert!(!f.begin("a", t0 + Duration::from_millis(250 * n)));
        }
        // A daemon that never answers is retried after the bounded window.
        assert!(f.begin("a", t0 + ACK_RETRY));
        // Receipt confirmed, then lost at the gateway: the next tick redelivers it.
        f.confirmed("a");
        assert!(f.begin("a", t0 + ACK_RETRY + Duration::from_millis(250)));
    }
    #[test]
    fn inflight_tracking_is_bounded_and_expires() {
        let t0 = tokio::time::Instant::now();
        let mut f = AckInflight::default();
        for n in 0..ACK_INFLIGHT_MAX {
            assert!(f.begin(&n.to_string(), t0));
        }
        assert!(!f.begin("overflow", t0 + Duration::from_millis(250)));
        assert!(f.sent.len() <= ACK_INFLIGHT_MAX);
        assert!(f.begin("overflow", t0 + ACK_RETRY));
        assert!(f.sent.len() == 1);
    }
    #[test]
    fn full_cap_never_starves_an_unreceipted_confirm() {
        // Worst case: a burst fills the cap and the daemon answers nothing,
        // while the steady 250 ms / 16-candidate replay keeps retrying the
        // existing entries. A skipped confirm must still be admitted once
        // the burst entries age past ACK_RETRY (steady rate is 320 < cap per window).
        let t0 = tokio::time::Instant::now();
        let mut f = AckInflight::default();
        for n in 0..ACK_INFLIGHT_MAX {
            assert!(f.begin(&n.to_string(), t0));
        }
        let mut admitted_at = None;
        for tick in 1..=40u64 {
            let now = t0 + Duration::from_millis(250 * tick);
            for k in 0..15u64 {
                let _ = f.begin(
                    &(((tick * 15 + k) as usize) % ACK_INFLIGHT_MAX).to_string(),
                    now,
                );
            }
            if f.begin("starved", now) {
                admitted_at = Some(tick);
                break;
            }
        }
        let tick = admitted_at.expect("starved confirm admitted");
        assert!(Duration::from_millis(250 * tick) <= ACK_RETRY + Duration::from_millis(250));
    }
}

#[cfg(test)]
mod environment_hello_tests {
    use super::*;
    #[test]
    fn environment_only_toolset_requires_its_own_capability_and_no_reader_capability() {
        let t = fintether_protocol::tool::ToolDescriptor {
            name: "get_device_environments".into(),
            description: "test".into(),
            intent: fintether_protocol::tool::ToolIntent::Read,
            input_schema: serde_json::json!({"type":"object"}),
            long_running: false,
        };
        assert!(valid_advertised_tools(
            std::slice::from_ref(&t),
            &[fintether_protocol::environment::CAPABILITY.into()]
        ));
        assert!(!valid_advertised_tools(
            std::slice::from_ref(&t),
            &["owner_signed_read_v1".into()]
        ));
        assert!(!valid_advertised_tools(
            &[t.clone(), t.clone()],
            &[fintether_protocol::environment::CAPABILITY.into()]
        ));
        let mut arbitrary = t;
        arbitrary.name = "undeclared_command".into();
        assert!(!valid_advertised_tools(
            &[arbitrary],
            &[fintether_protocol::environment::CAPABILITY.into()]
        ));
    }
    #[test]
    fn workspace_tools_require_the_new_capability_and_correct_intent() {
        let mut t = fintether_protocol::tool::ToolDescriptor {
            name: "get_workspace_execution".into(),
            description: "test".into(),
            intent: fintether_protocol::tool::ToolIntent::Read,
            input_schema: serde_json::json!({"type":"object"}),
            long_running: false,
        };
        let old = vec![fintether_protocol::environment::CAPABILITY.into()];
        assert!(!valid_advertised_tools(&[t.clone()], &old));
        let caps = vec![
            fintether_protocol::environment::CAPABILITY.into(),
            fintether_protocol::workspace::CAPABILITY.into(),
        ];
        assert!(valid_advertised_tools(&[t.clone()], &caps));
        t.name = "run_workspace_action".into();
        assert!(!valid_advertised_tools(&[t.clone()], &caps));
        t.intent = fintether_protocol::tool::ToolIntent::Write;
        assert!(valid_advertised_tools(&[t], &caps));
    }
}
