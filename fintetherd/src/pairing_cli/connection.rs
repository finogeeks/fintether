//! Paired signed connection with opt-in rooted reads. No legacy token/Authority fallback.
use super::{private_identity, terminal};
use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signer, VerifyingKey};
use fintether_agent::pairing_state::PairingPins;
#[cfg(not(test))]
use fintether_protocol::envelope::now_ms;
use fintether_protocol::{
    auth::{hello_proof_signable_bytes, DeviceAuthProof},
    daemon_version::DaemonBuild,
    envelope::EnvelopePayload,
    hello::DeviceHello,
    owner_frame::{OwnerFrame, Role, SessionEnd},
    Envelope,
};
use futures::{SinkExt, StreamExt};
use std::{
    ffi::OsString,
    io::{Read, Write},
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    tungstenite::{protocol::WebSocketConfig, Message},
    MaybeTlsStream, WebSocketStream,
};

#[cfg(test)]
fn now_ms() -> i64 {
    super::a17_support::now_ms().unwrap_or_else(fintether_protocol::envelope::now_ms)
}

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks must never be built for release");
mod execution_ledger;
pub(super) mod gateway_roster;
mod owner_grant_signer;
mod read;
mod terminal_results;
type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;
pub(super) async fn run(
    values: Vec<OsString>,
    selection: crate::owner_backend::OwnerBackendSelection,
) -> Result<()> {
    let cancel = terminal::Cancellation::new()?;
    tokio::select! {result=inner(values,selection)=>result.map_err(|e|if e.is::<PairingInProgress>(){anyhow!("pairing in progress: another fintetherd operation holds this data directory; saved owner pins and device key unchanged")}else{anyhow!("owner-mode secure connection refused; saved owner pins and device key unchanged")}),_=terminal::cancelled(cancel.receiver.clone())=>Ok(())}
}
/// Only the data directory's own lock means pairing is in progress; the same
/// refusal from audit or ledger locks mid-session keeps the generic message.
#[derive(Debug)]
struct PairingInProgress;
impl std::fmt::Display for PairingInProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pairing in progress")
    }
}
impl std::error::Error for PairingInProgress {}
pub(super) fn metadata() -> DaemonBuild {
    let mut b = DaemonBuild::pairing_development();
    b.daemon_build_id = "fintether-local-owner-wss-development".into();
    b.capabilities.extend([
        "gateway_current_roster_v1".into(),
        "gateway_successor_prepare_v1".into(),
        "gateway_manual_rotation_v1".into(),
        "gateway_repeated_rotation_v1".into(),
        "owner_bound_wss_v1".into(),
    ]);
    b.capabilities.push("signed_session_control_v1".into());
    b.capabilities.push("owner_signed_read_v1".into());
    b.capabilities.push("owner_approval_read_v1".into());
    b.capabilities.push("owner_approved_write_v1".into());
    b.capabilities.push("owner_scoped_cancel_v1".into());
    b.capabilities.push("owner_terminal_data_v1".into());
    b.capabilities.push("owner_terminal_ack_receipt_v1".into());
    b.capabilities
        .push(fintether_protocol::environment::CAPABILITY.into());
    b.capabilities
        .push(fintether_protocol::workspace::CAPABILITY.into());
    #[cfg(feature = "test-hooks")]
    b.capabilities.push("test_execution_hooks".into());
    b
}
fn frame(pins: &PairingPins, seq: u64, nonce: &str, payload: EnvelopePayload) -> OwnerFrame {
    OwnerFrame {
        role: Role::Device,
        gateway_origin: pins.gateway_origin().into(),
        owner: pins.owner().clone(),
        tenant_id: pins.owner().tenant_id.clone(),
        signing_key_id: None,
        daemon: metadata(),
        envelope: Envelope {
            v: 1,
            device_id: pins.device_id().into(),
            seq,
            ts_unix_ms: now_ms(),
            call_id: nonce.into(),
            sig: None,
            payload,
        },
        signature: String::new(),
    }
}
async fn send(ws: &mut Ws, mut frame: OwnerFrame, key: &ed25519_dalek::SigningKey) -> Result<()> {
    frame.sign(key)?;
    tokio::time::timeout(
        Duration::from_secs(5),
        ws.send(Message::Text(serde_json::to_string(&frame)?)),
    )
    .await??;
    Ok(())
}
async fn receive(
    ws: &mut Ws,
    pins: &PairingPins,
    _key: &VerifyingKey,
    seq: u64,
    dir: &std::path::Path,
    seconds: u64,
) -> Result<OwnerFrame> {
    let message = tokio::time::timeout(Duration::from_secs(seconds), ws.next())
        .await?
        .ok_or_else(|| anyhow::Error::new(TransportClosed))??;
    let text = match message {
        Message::Text(text) => text,
        Message::Close(None) => return Err(anyhow::Error::new(TransportClosed)),
        Message::Close(Some(c)) if close_frame_is_transport(c.code) => {
            return Err(anyhow::Error::new(TransportClosed))
        }
        _ => bail!("application frame required"),
    };
    let frame: OwnerFrame = serde_json::from_str(&text)?;
    let key = gateway_roster::verification_key(
        dir,
        pins,
        frame.signing_key_id.as_deref(),
        frame.envelope.ts_unix_ms,
    )?;
    frame.verify(
        &key,
        Role::Gateway,
        pins.gateway_origin(),
        &frame.owner,
        pins.device_id(),
        seq,
        now_ms(),
    )?;
    gateway_roster::check_cached(dir, pins, Some(&frame)).map_err(|_| {
        anyhow!("gateway_key_stale: authenticated roster or owner recovery required")
    })?;
    // Attribute owner mismatch only after pinned-key signature and remaining
    // wire context verify; untrusted JSON cannot fabricate an audit accusation.
    if &frame.owner != pins.owner() {
        audit_owner_mismatch(dir)?;
        bail!("owner mismatch");
    }
    anyhow::ensure!(frame.daemon == metadata(), "daemon context mismatch");
    Ok(frame)
}
async fn inner(
    values: Vec<OsString>,
    selection: crate::owner_backend::OwnerBackendSelection,
) -> Result<()> {
    for flag in [
        "FINTETHER_ALLOW_INSECURE_PLAINTEXT",
        "FINTETHER_ALLOW_UNPINNED_GATEWAY",
    ] {
        anyhow::ensure!(
            std::env::var_os(flag).is_none(),
            "unsafe escape flag refused"
        );
    }
    if selection.kind == crate::owner_backend::OwnerBackendKind::Finsafe
        && values.iter().any(|a| a == "--environment-policy")
    {
        anyhow::bail!(crate::owner_backend::REFUSAL);
    }
    let mut environment_policy = None;
    let mut data_dir_parts = Vec::new();
    let mut remaining = Vec::new();
    let mut args = values.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--environment-policy" {
            anyhow::ensure!(environment_policy.is_none(), "duplicate environment policy");
            environment_policy =
                Some(std::path::PathBuf::from(args.next().ok_or_else(|| {
                    anyhow!("environment policy path required")
                })?));
        } else if arg == "--data-dir" {
            data_dir_parts.push(arg);
            data_dir_parts.push(
                args.next()
                    .ok_or_else(|| anyhow!("data dir path required"))?,
            );
        } else {
            remaining.push(arg);
        }
    }
    let dir: std::path::PathBuf = if data_dir_parts.is_empty() {
        "./fintetherd-data".into()
    } else {
        super::args(data_dir_parts)?
    };
    let (rest, mut reader) = read::Reader::parse(remaining, &selection, &dir)?;
    anyhow::ensure!(rest.is_empty(), "unsupported pairing arguments");
    eprintln!("Execution backend: {}", selection.kind.label());
    audit_event(
        &dir,
        "execution_backend",
        serde_json::json!({
            "backend": selection.kind.label(),
            "finsafe_cli_version": selection.finsafe_cli_version,
        }),
    )?;
    if let Some(r) = reader.as_mut() {
        r.attach_tools(dir.join("tools.toml"));
    }
    std::fs::symlink_metadata(&dir)?;
    let _lock = private_identity::prepare(&dir).map_err(|e| {
        if e.is::<private_identity::LockHeld>() {
            anyhow::Error::new(PairingInProgress)
        } else {
            e
        }
    })?;
    let key = private_identity::load_existing(&dir)?;
    let pins = PairingPins::load(
        dir.join("pairing.json"),
        &hex::encode(key.signing.verifying_key().as_bytes()),
    )?;
    if super::device_profile::read_display_name(&dir)?.as_deref() == Some("device") {
        eprintln!(
            "This device still uses the default display name \"device\". Choose a label with: fintetherd rename --name <display_name>"
        );
    }
    let workspace_finsafe = reader.as_ref().and_then(|r| r.workspace_finsafe_invoker());
    let environments = environment_policy
        .map(|p| crate::environment_service::Service::open(&dir, p, workspace_finsafe.clone()))
        .transpose()?;
    if let Some(service) = environments.as_ref() {
        eprintln!("{}", service.connect_isolation_banner());
        audit_event(&dir, "workspace_isolation", service.isolation_report())?;
    }
    let ipc = super::bootstrap_ipc::Service::start(&dir, &key.signing, &pins)?;
    let mut retries = 0u32;
    loop {
        // A transport retry must not silently adopt locally replaced credentials/pins.
        let saved = PairingPins::load(
            dir.join("pairing.json"),
            &hex::encode(key.signing.verifying_key().as_bytes()),
        )?;
        anyhow::ensure!(
            saved.owner() == pins.owner()
                && saved.gateway_origin() == pins.gateway_origin()
                && saved.device_id() == pins.device_id()
                && saved.device_public_key() == pins.device_public_key()
                && saved.gateway_public_key() == pins.gateway_public_key()
                && saved.device_token() == pins.device_token(),
            "saved pairing context changed"
        );
        anyhow::ensure!(
            private_identity::load_existing(&dir)?
                .signing
                .verifying_key()
                == key.signing.verifying_key(),
            "local device identity changed"
        );
        if gateway_roster::check_cached(&dir, &pins, None).is_err() {
            audit_event(
                &dir,
                "gateway_key_stale",
                serde_json::json!({"phase":"cache"}),
            )?;
            bail!("gateway_key_stale: authenticated roster or owner recovery required");
        }
        let mut connected = false;
        match connect_once(
            &dir,
            &key.signing,
            &pins,
            &mut reader,
            environments.as_ref(),
            &mut connected,
            &ipc.online,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(e) if retryable_transport(&e) => {
                // Transport / gateway-down errors keep retrying until the process is stopped.
                // Auth, TLS identity, and signed-context failures still exit (see retryable_transport).
                // Docs: reconnect after network drops or gateway restarts without a new pairing code.
                if connected {
                    retries = 0;
                }
                retries = retries.saturating_add(1);
                let paused = reader
                    .as_mut()
                    .map(|r| r.reconnect_pauses().len())
                    .unwrap_or(0);
                audit_event(
                    &dir,
                    "transport_retry",
                    serde_json::json!({"attempt":retries,"paused_count":paused}),
                )?;
                println!("Owner-pinned transport interrupted; retrying with fresh proof.");
                std::io::stdout().flush()?;
                tokio::time::sleep(Duration::from_millis(
                    (250u64 << retries.saturating_sub(1).min(5)).min(15_000),
                ))
                .await;
            }
            Err(e) => return Err(e),
        }
    }
}
#[derive(Debug)]
struct TransportClosed;
impl std::fmt::Display for TransportClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "owner transport closed")
    }
}
impl std::error::Error for TransportClosed {}
fn close_frame_is_transport(
    code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode,
) -> bool {
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    matches!(
        code,
        CloseCode::Normal | CloseCode::Away | CloseCode::Restart | CloseCode::Error
    ) || u16::from(code) == fintether_protocol::WS_CLOSE_LIVE_SESSION_ENDED
}

pub(super) async fn enroll_owner_grant_key(values: Vec<OsString>) -> Result<()> {
    owner_grant_signer::enroll(values).await
}

pub(super) fn owner_grant_signer_id(dir: &std::path::Path) -> Result<Option<String>> {
    Ok(owner_grant_signer::load(dir)?.map(|signer| signer.signer_id))
}

#[cfg(test)]
pub(super) fn install_owner_grant_signer_for_test(
    dir: &std::path::Path,
    signer_id: &str,
    public_key: &str,
) -> Result<()> {
    owner_grant_signer::install(dir, signer_id, public_key)
}

fn retryable_transport(e: &anyhow::Error) -> bool {
    use tokio_tungstenite::tungstenite::{error::ProtocolError, Error};
    let io = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::NotConnected
                | std::io::ErrorKind::WouldBlock
        )
    };
    if e.is::<TransportClosed>() || e.is::<tokio::time::error::Elapsed>() {
        return true;
    }
    if let Some(e) = e.downcast_ref::<std::io::Error>() {
        return io(e);
    }
    if let Some(err) = e.downcast_ref::<Error>() {
        return match err {
            Error::ConnectionClosed
            | Error::AlreadyClosed
            | Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => true,
            Error::Io(e) if io(e) => true,
            // Gateway missing / port-forward empty: HTTP upgrade can fail with 5xx.
            Error::Http(resp) if resp.status().is_server_error() => true,
            _ => false,
        };
    }
    // rustls / nested IO often surfaces only in the error chain after a dead peer.
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>().is_some_and(&io)
            || c.downcast_ref::<tokio::time::error::Elapsed>().is_some()
    })
}
async fn connect_once(
    dir: &std::path::Path,
    key: &ed25519_dalek::SigningKey,
    pins: &PairingPins,
    reader: &mut Option<read::Reader>,
    environments: Option<&crate::environment_service::Service>,
    connected: &mut bool,
    online: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    let mut tools = if let Some(r) = reader.as_ref() {
        r.descriptors().await?
    } else {
        vec![]
    };
    if environments.is_some() {
        tools.extend(crate::environment_service::Service::descriptors());
    }
    let pin_bytes: [u8; 32] = hex::decode(pins.gateway_public_key())?
        .try_into()
        .map_err(|_| anyhow!("pin invalid"))?;
    let pin = VerifyingKey::from_bytes(&pin_bytes)?;
    let count = private_identity::reserve_connection_count(dir)?;
    let mut url = reqwest::Url::parse(pins.gateway_origin())?;
    let host = url.host_str().ok_or_else(|| anyhow!("host"))?.to_owned();
    let port = url.port_or_known_default().ok_or_else(|| anyhow!("port"))?;
    url.set_scheme("wss").map_err(|_| anyhow!("scheme"))?;
    url.set_path("/v1/device/ws");
    #[cfg(test)]
    let fixture_connector = super::a17_support::connector()?;
    #[cfg(not(test))]
    let fixture_connector = None;
    let connector = if fixture_connector.is_some() {
        fixture_connector
    } else if let Some(path) = std::env::var_os("FINTETHER_TLS_CA_FILE") {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(65537)
            .read_to_end(&mut bytes)?;
        anyhow::ensure!(bytes.len() <= 65536, "CA bound");
        let mut roots = rustls::RootCertStore::empty();
        let mut reader = std::io::Cursor::new(bytes);
        for certificate in rustls_pemfile::certs(&mut reader) {
            roots.add(certificate?)?;
        }
        anyhow::ensure!(!roots.is_empty(), "CA unavailable");
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Some(tokio_tungstenite::Connector::Rustls(Arc::new(config)))
    } else {
        None
    };
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((host.as_str(), port)),
    )
    .await??;
    let config = WebSocketConfig {
        write_buffer_size: 8192,
        max_write_buffer_size: 32768,
        max_message_size: Some(16384),
        max_frame_size: Some(16384),
        ..Default::default()
    };
    let (mut ws, _) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::client_async_tls_with_config(url.as_str(), tcp, Some(config), connector),
    )
    .await??;
    let hello_nonce = hex::encode(rand::random::<[u8; 32]>());
    send(
        &mut ws,
        frame(
            pins,
            1,
            &hello_nonce,
            EnvelopePayload::Hello(DeviceHello {
                v: 1,
                device_id: pins.device_id().into(),
                public_key: hex::encode(key.verifying_key().as_bytes()),
                connection_count: count,
                token: pins.device_token().into(),
                tools,
                policy_version: None,
                paused_request_ids: reader
                    .as_mut()
                    .map(|r| r.reconnect_pauses())
                    .unwrap_or_default(),
                workspace_roots: reader.as_mut().map(|r| r.workspace_roots_for_hello()),
                display_name: super::device_profile::read_display_name(dir).ok().flatten(),
            }),
        ),
        key,
    )
    .await?;
    let challenge = receive(&mut ws, pins, &pin, 1, dir, 10).await?;
    if let Some(end) = SessionEnd::decode(&challenge.envelope.payload) {
        anyhow::ensure!(
            end == SessionEnd::UpgradeRequired && challenge.envelope.call_id == hello_nonce,
            "early control context"
        );
        return idle_upgrade(ws, pins).await;
    }
    let c = match &challenge.envelope.payload {
        EnvelopePayload::AuthChallenge(c) => c,
        _ => bail!("challenge required"),
    };
    anyhow::ensure!(
        c.v == 1
            && c.device_id == pins.device_id()
            && c.connection_count == count
            && c.nonce.len() == 64
            && hex::decode(&c.nonce).is_ok()
            && c.nonce == challenge.envelope.call_id
            && c.issued_unix_ms.abs_diff(now_ms()) <= 60000
            && c.expires_unix_ms > now_ms()
            && c.expires_unix_ms
                .checked_sub(c.issued_unix_ms)
                .is_some_and(|n| n > 0 && n <= 30000),
        "challenge mismatch"
    );
    let nonce = c.nonce.clone();
    let now = now_ms();
    let proof = DeviceAuthProof {
        v: 1,
        device_id: pins.device_id().into(),
        nonce: nonce.clone(),
        connection_count: count,
        ts_unix_ms: now,
        signature: hex::encode(
            key.sign(&hello_proof_signable_bytes(
                &nonce,
                pins.device_id(),
                count,
                now,
            ))
            .to_bytes(),
        ),
    };
    send(
        &mut ws,
        frame(pins, 2, &nonce, EnvelopePayload::AuthProof(proof)),
        key,
    )
    .await?;
    let welcome = receive(&mut ws, pins, &pin, 2, dir, 10).await?;
    anyhow::ensure!(
        welcome.signing_key_id == challenge.signing_key_id && welcome.envelope.call_id == nonce,
        "welcome context"
    );
    if let Some(end) = SessionEnd::decode(&welcome.envelope.payload) {
        return handle_end(ws, pins, dir, end).await;
    }
    let w = match &welcome.envelope.payload {
        EnvelopePayload::Welcome(w) => w,
        _ => bail!("welcome required"),
    };
    anyhow::ensure!(
        w.v == 1
            && w.device_id == pins.device_id()
            && w.gateway_public_key
                == hex::encode(
                    gateway_roster::verification_key(
                        dir,
                        pins,
                        welcome.signing_key_id.as_deref(),
                        welcome.envelope.ts_unix_ms
                    )?
                    .as_bytes()
                )
            && w.session_nonce == nonce
            && w.enrolled_user_id.is_none()
            && w.server_time_unix_ms.abs_diff(now_ms()) <= 60000
            && (1..=30).contains(&w.heartbeat_interval_secs),
        "welcome binding mismatch"
    );
    if gateway_roster::refresh(dir, pins, &welcome).is_err() {
        audit_event(
            dir,
            "gateway_key_stale",
            serde_json::json!({"phase":"welcome"}),
        )?;
        bail!("gateway_key_stale: authenticated roster or owner recovery required");
    }
    audit_event(
        dir,
        "gateway_key_roster_persisted",
        serde_json::json!({"keys":w.gateway_keys.len()}),
    )?;
    let interval = w.heartbeat_interval_secs;
    *connected = true;
    let _signing_live = super::bootstrap_ipc::Live::new(online);
    println!(
        "Owner-authenticated WSS connected; {}.",
        match (reader.is_some(), environments.is_some()) {
            (true, true) => "signed file tools and managed environment service configured",
            (true, false) =>
                "signed rooted file tools configured; writes require exact owner approval",
            (false, true) => "managed environment service configured; file tools disabled",
            (false, false) => "tool access is not enabled",
        }
    );
    if let Some(r) = reader.as_ref() {
        println!("{}", r.shared_directory_notice());
    }
    std::io::stdout().flush()?;
    let _environment_connection =
        crate::environment_service::ConnectionGuard(environments.cloned());
    let (mut tx_seq, mut rx_seq) = (3u64, 3u64);
    let mut last_published_display = super::device_profile::read_display_name(dir).ok().flatten();
    let mut ticker = tokio::time::interval(Duration::from_secs(interval.into()));
    ticker.tick().await;
    loop {
        tokio::select! {
            _=ticker.tick()=>{
                terminal_results::prune(dir)?;
                let display_name = super::device_profile::read_display_name(dir).ok().flatten()
                    .filter(|n| last_published_display.as_ref() != Some(n));
                if display_name.is_some() {
                    last_published_display = display_name.clone();
                }
                send(&mut ws,frame(pins,tx_seq,&nonce,EnvelopePayload::Heartbeat{seq:tx_seq,policy_version:None,display_name}),key).await?;
                tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
            },
            received=receive(&mut ws,pins,&pin,rx_seq,dir,45)=>{
                let reply=match received {Ok(v)=>v,Err(e)=>{if !retryable_transport(&e){audit_event(dir,"owner_frame_refused",serde_json::json!({"reason":"session_input_refused"}))?;}return Err(e);}};
                if reply.signing_key_id!=challenge.signing_key_id || reply.envelope.call_id!=nonce {audit_event(dir,"owner_frame_refused",serde_json::json!({"reason":"session_binding_refused"}))?;bail!("session binding mismatch");}
                rx_seq=rx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
                if let Some(end)=SessionEnd::decode(&reply.envelope.payload){return handle_end(ws,pins,dir,end).await;}
                match reply.envelope.payload {
                    EnvelopePayload::Heartbeat{seq,..} if seq==reply.envelope.seq=>{println!("Owner-authenticated heartbeat verified; signed control transport active.");std::io::stdout().flush()?;},
                    EnvelopePayload::Mcp(m)=>{
                        if matches!(m.method.as_deref(),Some("owner/environment_call"|"owner/environment_lease")) {
                            anyhow::ensure!(m.jsonrpc=="2.0"&&m.result.is_none()&&m.error.is_none(),"environment frame shape");
                            let service=environments.ok_or_else(||anyhow!("environment service disabled"))?;
                            if m.method.as_deref()==Some("owner/environment_lease") {
                                let lease:fintether_protocol::environment::Lease=serde_json::from_value(m.params.ok_or_else(||anyhow!("environment lease required"))?)?;
                                anyhow::ensure!(lease.binding.owner==*pins.owner()&&lease.binding.device_id==pins.device_id()&&m.id==Some(serde_json::json!(lease.preparation_id)),"environment lease context");
                                note_environment_lease(dir, service, lease)?;
                            }else{
                                let call:fintether_protocol::environment::Call=serde_json::from_value(m.params.ok_or_else(||anyhow!("environment call required"))?)?;
                                anyhow::ensure!(call.binding.owner==*pins.owner()&&call.binding.device_id==pins.device_id()&&m.id==Some(serde_json::json!(call.request_id)),"environment call context");
                                audit_event(dir,"environment_request",serde_json::json!({"request_id":call.request_id,"grant_id":call.binding.grant_id,"scope":call.operation.scope(),"request_digest":fintether_protocol::environment::digest(&call)}))?;
                                let mut result=service.handle(&call);
                                if serde_json::to_vec(&result)?.len()>10000 {result.value=None;result.error_code=Some("environment_result_too_large".into());}
                                let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(call.request_id)),method:Some("owner/environment_result".into()),params:None,result:Some(serde_json::to_value(result)?),error:None});
                                send(&mut ws,frame(pins,tx_seq,&nonce,payload),key).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
                            }
                            continue;
                        }
                        if matches!(m.method.as_deref(),Some("owner/result_ack"|"owner/result_ack_confirm")) {
                            let confirm=m.method.as_deref()==Some("owner/result_ack_confirm");
                            anyhow::ensure!(m.jsonrpc=="2.0"&&m.result.is_none()&&m.error.is_none(),"result ACK frame");
                            let ack:fintether_protocol::owner_read::ResultAck=serde_json::from_value(m.params.ok_or_else(||anyhow!("result ACK context"))?)?;
                            anyhow::ensure!(m.id==Some(serde_json::json!(ack.call_id)),"ACK correlation");
                            reader.as_ref().ok_or_else(||anyhow!("root required"))?.ack(&ack,&execution_ledger::Identity::pinned(pins,&nonce),dir)?;
                            if confirm {
                                let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(ack.call_id)),method:Some("owner/result_acked".into()),params:Some(serde_json::to_value(&ack)?),result:None,error:None});
                                send(&mut ws,frame(pins,tx_seq,&nonce,payload),key).await?;tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
                            }
                            continue;
                        }
                        // Late cancellation is data-only/no-op, never authority for a future call.
                        if m.method.as_deref()==Some("owner/cancel_call") {
                            anyhow::ensure!(m.jsonrpc=="2.0"&&m.result.is_none()&&m.error.is_none(),"cancel frame");
                            let c:fintether_protocol::owner_read::CancelCall=serde_json::from_value(m.params.ok_or_else(||anyhow!("cancel context"))?)?;
                            anyhow::ensure!(m.id==Some(serde_json::json!(c.call_id)),"cancel correlation");
                            let removed=if let Some(r)=reader.as_mut(){r.cancel_paused(&c,dir)?||r.cancel_inflight(&c,dir)?}else{false};
                            if !removed {audit_event(dir,"cancel_ignored",serde_json::json!({"reason":"no_active_or_paused_call"}))?;}
                            continue;
                        }
                        let recovering=m.method.as_deref()==Some("owner/result_recover");
                        let params_snapshot=m.params.clone();
                        let parsed=(||->Result<(fintether_protocol::owner_read::ReadCall,Option<fintether_protocol::owner_read::ApprovalDecision>)>{
                            anyhow::ensure!(m.jsonrpc=="2.0"&&matches!(m.method.as_deref(),Some("owner/read"|"owner/approval_decision"|"owner/result_recover"))&&m.result.is_none()&&m.error.is_none(),"file frame required");
                            let decision=m.method.as_deref()!=Some("owner/read");
                            let params=m.params.ok_or_else(||anyhow!("file context"))?;
                            let (call,approval)=if decision {let d:fintether_protocol::owner_read::ApprovalDispatch=serde_json::from_value(params)?;(d.call,Some(d.decision))}else{(serde_json::from_value(params)?,None)};
                            anyhow::ensure!(m.id.as_ref().and_then(serde_json::Value::as_str)==Some(call.call_id.as_str()),"call correlation");
                            Ok((call,approval))
                        })();
                        let (call,approval)=match parsed {
                            Ok(v)=>v,
                            Err(e)=>{
                                audit_event(dir,"approval_rejected",serde_json::json!({"reason":"invalid_operation_context"}))?;
                                if m.method.as_deref()==Some("owner/approval_decision") {
                                    if let (Some(params), Some(id))=(params_snapshot.as_ref(),m.id.as_ref().and_then(|v|v.as_str())) {
                                        if let Ok(call)=serde_json::from_value::<fintether_protocol::owner_read::ReadCall>(params.get("call").cloned().ok_or_else(||anyhow!("call required"))?) {
                                            if id==call.call_id {
                                                if let Some(reader)=reader.as_mut(){reader.refuse_parsed_decision(&call,dir)?;}
                                                let result=fintether_protocol::owner_read::ReadResult{call_id:call.call_id.clone(),request_digest:call.digest()?,result:None,error_code:Some("approval_denied".into()),approval:None};
                                                let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(call.call_id)),method:None,params:None,result:Some(serde_json::to_value(result)?),error:None});
                                                send(&mut ws,frame(pins,tx_seq,&nonce,payload),key).await?;
                                                tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
                                                continue;
                                            }
                                        }
                                    }
                                }
                                return Err(e);
                            }
                        };
                        let reader=reader.as_mut().ok_or_else(||anyhow!("no read root selected"))?;
                        let (cancel,cancelled)=tokio::sync::watch::channel(false);
                        reader.arm_cancel(cancelled);
                        let identity=execution_ledger::Identity::pinned(pins,&nonce);
                        #[cfg(feature="test-terminal-ack-loss")]
                        let hold_terminal=approval.is_some()&&!recovering;
                        let mut result={
                        let work=async {if recovering {reader.recover(&call,approval.as_ref().ok_or_else(||anyhow!("recovery context"))?,&identity,dir)}else if let Some(a)=approval{reader.decide(&call,&a,&identity,dir).await}else{reader.execute(&call,pins.device_id(),dir,Some(&identity.owner)).await}};
                        tokio::pin!(work);
                        loop {
                            tokio::select! {
                                result=&mut work=>break result?,
                                _=ticker.tick()=>{
                                    let display_name = super::device_profile::read_display_name(dir).ok().flatten()
                                        .filter(|n| last_published_display.as_ref() != Some(n));
                                    if display_name.is_some() {
                                        last_published_display = display_name.clone();
                                    }
                                    send(&mut ws,frame(pins,tx_seq,&nonce,EnvelopePayload::Heartbeat{seq:tx_seq,policy_version:None,display_name}),key).await?;
                                    tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
                                },
                                incoming=receive(&mut ws,pins,&pin,rx_seq,dir,45)=>{
                                    let incoming=incoming?;
                                    anyhow::ensure!(incoming.signing_key_id==challenge.signing_key_id&&incoming.envelope.call_id==nonce,"active session binding");
                                    rx_seq=rx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
                                    if let Some(end)=SessionEnd::decode(&incoming.envelope.payload) {
                                        let _=cancel.send(true);
                                        // Dropping an unfinished durable claim leaves uncertainty, never retry.
                                        return handle_end(ws,pins,dir,end).await;
                                    }
                                    match incoming.envelope.payload {
                                        EnvelopePayload::Heartbeat{seq,..} if seq==incoming.envelope.seq=>{},
                                        EnvelopePayload::Mcp(m)=>{
                                            if m.method.as_deref()==Some("owner/environment_lease") {
                                                anyhow::ensure!(m.jsonrpc=="2.0"&&m.result.is_none()&&m.error.is_none(),"environment lease shape");
                                                let lease:fintether_protocol::environment::Lease=serde_json::from_value(m.params.ok_or_else(||anyhow!("environment lease required"))?)?;
                                                anyhow::ensure!(lease.binding.owner==*pins.owner()&&lease.binding.device_id==pins.device_id()&&m.id==Some(serde_json::json!(lease.preparation_id)),"environment lease binding");
                                                note_environment_lease(dir, environments.ok_or_else(||anyhow!("environment service disabled"))?, lease)?;
                                                continue;
                                            }
                                            let parsed=(||->Result<()> {
                                                anyhow::ensure!(m.jsonrpc=="2.0"&&m.method.as_deref()==Some("owner/cancel_call")&&m.result.is_none()&&m.error.is_none()&&m.id==Some(serde_json::json!(call.call_id)),"scoped cancel frame");
                                                let c:fintether_protocol::owner_read::CancelCall=serde_json::from_value(m.params.ok_or_else(||anyhow!("cancel context"))?)?;
                                                anyhow::ensure!(c.binds(&call),"cancel operation binding");Ok(())
                                            })();
                                            if let Err(e)=parsed {audit_event(dir,"cancel_refused",serde_json::json!({"reason":"operation_binding_refused"}))?;return Err(e);}
                                            audit_event(dir,"cancel_received",serde_json::json!({"call_id":call.call_id,"args_digest":call.args_digest}))?;
                                            let _=cancel.send(true);
                                        },
                                        _=>bail!("unsupported active control")
                                    }
                                }
                            }
                        }
                        };
                        // Even a provider that completes concurrently cannot release result data
                        // after an authenticated cancellation was consumed. No rollback claim.
                        if *cancel.borrow() {result.result=None;result.approval=None;result.error_code=Some("cancelled".into());}
                        let payload=EnvelopePayload::Mcp(fintether_protocol::envelope::McpFrame{jsonrpc:"2.0".into(),id:Some(serde_json::json!(call.call_id)),method:None,params:None,result:Some(serde_json::to_value(result)?),error:None});
                        send(&mut ws,frame(pins,tx_seq,&nonce,payload),key).await?;
                        tx_seq=tx_seq.checked_add(1).ok_or_else(||anyhow!("sequence exhausted"))?;
                        #[cfg(feature="test-terminal-ack-loss")]
                        if hold_terminal {reader.checkpoint("after_terminal_send",&call).await?;}
                    },
                    _=>bail!("unsupported signed frame"),
                }
            }
        }
    }
}

// Dedicated private bounded local chain, never the attacker-controlled frame.
// An audit I/O failure still refuses the session and never rewrites pins.
fn audit_owner_mismatch(dir: &std::path::Path) -> Result<()> {
    audit_event(
        dir,
        "owner_mismatch",
        serde_json::json!({"component":"owner_wss","action":"session_refused"}),
    )
}
/// A lease the device refuses stays on that job. It must not close the
/// owner channel or drop file tools that share it.
fn note_environment_lease(
    dir: &std::path::Path,
    service: &crate::environment_service::Service,
    lease: fintether_protocol::environment::Lease,
) -> Result<()> {
    let preparation_id = lease.preparation_id.clone();
    if let Err(error) = service.lease(lease) {
        if environment_lease_ends_session(&error) {
            return Err(error);
        }
        audit_event(
            dir,
            "environment_lease_refused",
            serde_json::json!({
                "preparation_id": preparation_id,
                "error": error.to_string().chars().take(160).collect::<String>(),
            }),
        )?;
    }
    Ok(())
}
fn environment_lease_ends_session(error: &anyhow::Error) -> bool {
    let _ = error;
    false
}
pub(super) fn audit_event(
    dir: &std::path::Path,
    kind: &str,
    fields: serde_json::Value,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let audit_dir = dir.join("owner-wss-audit");
    let _lock = private_identity::prepare(&audit_dir)?;
    let path = audit_dir.join("events.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)?;
    let m = file.metadata()?;
    anyhow::ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.len() <= 1024 * 1024,
        "private audit unavailable"
    );
    if m.len() > 0 {
        anyhow::ensure!(
            fintether_audit::verify_chain(&path)?.ok,
            "audit chain invalid"
        );
    }
    let log = fintether_audit::ChainedJsonl::open(
        path,
        fintether_audit::JsonlOptions {
            fsync_each: true,
            max_bytes: u64::MAX,
        },
    )?;
    log.append(kind, fields)?;
    Ok(())
}

async fn handle_end(
    ws: Ws,
    pins: &PairingPins,
    dir: &std::path::Path,
    end: SessionEnd,
) -> Result<()> {
    if end == SessionEnd::UpgradeRequired {
        return idle_upgrade(ws, pins).await;
    }
    // Caller already verified signature/full pin context, nonce and key id.
    gateway_roster::clear(dir, pins)?;
    pins.clear_after_authenticated_removal(dir.join("pairing.json"))?;
    drop(ws);
    println!("Authenticated enrollment ended; pairing credentials cleared, device key retained.");
    Ok(())
}
async fn idle_upgrade(mut ws: Ws, pins: &PairingPins) -> Result<()> {
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.close(None)).await;
    drop(ws);
    let mut link = reqwest::Url::parse(pins.gateway_origin())?;
    link.set_path("/owner/upgrade");
    link.query_pairs_mut()
        .append_pair("build", &metadata().daemon_build_id);
    println!("Authenticated upgrade required; pairing preserved. Local connection idle. Owner upgrade page: {link}");
    std::io::stdout().flush()?;
    std::future::pending::<Result<()>>().await
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    #[test]
    fn reconnect_retries_transport_not_auth_tls_storage_or_signed_context_errors() {
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            assert!(retryable_transport(&std::io::Error::from(kind).into()));
        }
        let unavailable = http::Response::builder().status(503).body(None).unwrap();
        assert!(retryable_transport(
            &tokio_tungstenite::tungstenite::Error::Http(unavailable).into()
        ));
        for kind in [
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::NotFound,
        ] {
            assert!(!retryable_transport(&std::io::Error::from(kind).into()));
            assert!(!retryable_transport(
                &tokio_tungstenite::tungstenite::Error::Io(std::io::Error::from(kind)).into()
            ));
        }
        for failure in [
            "owner mismatch",
            "session binding mismatch",
            "signature refused",
            "cancel operation binding",
            "durable state unavailable",
        ] {
            assert!(!retryable_transport(&anyhow!(failure)));
        }
        assert!(retryable_transport(&anyhow::Error::new(TransportClosed)));
    }

    #[test]
    fn a_refused_environment_lease_does_not_end_the_session() {
        for reason in ["invalid lease duration", "lease binding mismatch"] {
            assert!(!environment_lease_ends_session(&anyhow!(reason)));
            assert!(!retryable_transport(&anyhow!(reason)));
        }
    }

    #[test]
    fn private_audit_refuses_symlink_without_touching_target() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("owner-wss-audit");
        drop(private_identity::prepare(&audit).unwrap());
        let target = dir.path().join("unchanged");
        std::fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, audit.join("events.jsonl")).unwrap();
        assert!(audit_owner_mismatch(dir.path()).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"unchanged");
    }

    #[test]
    fn live_session_ended_is_retryable_and_unpair_is_not() {
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        assert!(close_frame_is_transport(CloseCode::from(
            fintether_protocol::WS_CLOSE_LIVE_SESSION_ENDED
        )));
        assert!(close_frame_is_transport(CloseCode::Normal));
        assert!(!close_frame_is_transport(CloseCode::from(
            fintether_protocol::WS_CLOSE_DEVICE_UNPAIRED
        )));
        assert!(!close_frame_is_transport(CloseCode::from(
            fintether_protocol::WS_CLOSE_DEVICE_REVOKED
        )));
    }
}
