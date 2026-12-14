use super::workspace_target::workspace_target_dir;
use super::*;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
#[tokio::test]
async fn actual_tls_device_upgrade_is_available_only_in_protected_owner_mode() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let tls = Arc::new(crate::tls::ReloadableTls::load(&cert_path, &key_path).unwrap());
    let setup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = public.local_addr().unwrap();
    let origin = format!("https://localhost:{}", addr.port());
    let app = Arc::new(
        OwnerApp::open(
            dir.path().join("private/owner.sqlite3"),
            &origin,
            &format!("http://{}", setup.local_addr().unwrap()),
        )
        .unwrap(),
    );
    let password = hex::encode(rand::random::<[u8; 32]>());
    let owner = app.store.lock().provision(&password, &password).unwrap();
    app.state.lock().owner = Some(owner);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(transport::serve(app, setup, public, tls, rx));
    let url = format!("wss://localhost:{}/v1/device/ws", addr.port());
    let result = tokio_tungstenite::client_async_tls_with_config(
        url,
        TcpStream::connect(addr).await.unwrap(),
        None,
        Some(tokio_tungstenite::Connector::Rustls(Arc::new(config))),
    )
    .await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    // Static class only: never print handshake headers, tokens or frame bodies.
    let category = match &result {
        Ok(_) => "accepted".to_owned(),
        Err(tokio_tungstenite::tungstenite::Error::Http(reply)) => {
            format!("HTTP {}", reply.status().as_u16())
        }
        Err(tokio_tungstenite::tungstenite::Error::Tls(_)) => "TLS failure".to_owned(),
        Err(tokio_tungstenite::tungstenite::Error::Protocol(error)) => {
            use tokio_tungstenite::tungstenite::error::ProtocolError::*;
            match error {
                MissingConnectionUpgradeHeader => "protocol:missing_connection_upgrade",
                MissingUpgradeWebSocketHeader => "protocol:missing_upgrade_websocket",
                SecWebSocketAcceptKeyMismatch => "protocol:accept_key_mismatch",
                HandshakeIncomplete => "protocol:handshake_incomplete",
                InvalidHeader(_) => "protocol:invalid_header",
                WrongHttpVersion => "protocol:wrong_http_version",
                WrongHttpMethod => "protocol:wrong_http_method",
                JunkAfterRequest => "protocol:junk_after_request",
                _ => "protocol:other_static_subtype",
            }
            .to_owned()
        }
        Err(tokio_tungstenite::tungstenite::Error::Io(_)) => "IO failure".to_owned(),
        Err(_) => "other static transport class".to_owned(),
    };
    assert!(
        result.is_ok(),
        "provisioned protected TLS gateway must permit bounded device upgrade; class={category}"
    );
}

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use fintether_protocol::{
    auth::{hello_proof_signable_bytes, DeviceAuthProof},
    daemon_version::DaemonBuild,
    envelope::{EnvelopePayload, McpFrame},
    hello::DeviceHello,
    owner_frame::{OwnerFrame, Role},
    pairing::{
        pairing_code_hash, sign_key_proof, KeyProofPayload, KeyProofPurpose, PairConfirmRequest,
        PairEnrollRequest, PairPlatform,
    },
    Envelope,
};
use futures::{SinkExt, StreamExt};
use std::{collections::BTreeMap, time::Duration};
type Client = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;
struct Fixture {
    dir: tempfile::TempDir,
    app: Arc<OwnerApp>,
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    stop: tokio::sync::watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    key: SigningKey,
    token: String,
    id: String,
    owner: Principal,
}
impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let tls = Arc::new(crate::tls::ReloadableTls::load(&cert_path, &key_path).unwrap());
        let setup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = public.local_addr().unwrap();
        let app = Arc::new(
            OwnerApp::open(
                dir.path().join("private/owner.sqlite3"),
                &format!("https://localhost:{}", addr.port()),
                &format!("http://{}", setup.local_addr().unwrap()),
            )
            .unwrap(),
        );
        let password = hex::encode(rand::random::<[u8; 32]>());
        let owner = app.store.lock().provision(&password, &password).unwrap();
        app.state.lock().owner = Some(owner.clone());
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let now = app.clock.now() * 1000;
        let code = app
            .pairing_store
            .lock()
            .mint(&owner, addr.ip(), now)
            .unwrap();
        let public_key = hex::encode(key.verifying_key().as_bytes());
        let payload = KeyProofPayload {
            purpose: KeyProofPurpose::Enroll,
            gateway_origin: app.origin.clone(),
            public_key_hex: public_key.clone(),
            binding: BTreeMap::from([(
                "code_hash".into(),
                pairing_code_hash(&code.one_time_code).unwrap(),
            )]),
            iat: now,
        };
        let request = PairEnrollRequest {
            daemon: Some(DaemonBuild::pairing_development()),
            one_time_code: code.one_time_code,
            public_key_hex: public_key.clone(),
            platform: PairPlatform::Desktop,
            display_name: None,
            device_key_proof: sign_key_proof(&key, &payload).unwrap(),
        };
        let pending = app
            .pairing_store
            .lock()
            .redeem(&request, addr.ip(), now)
            .unwrap();
        let payload = KeyProofPayload {
            purpose: KeyProofPurpose::EnrollConfirm,
            gateway_origin: app.origin.clone(),
            public_key_hex: public_key,
            binding: BTreeMap::from([("enrollment_id".into(), pending.enrollment_id.clone())]),
            iat: now,
        };
        let result = app
            .pairing_store
            .lock()
            .confirm(
                &PairConfirmRequest {
                    daemon: Some(DaemonBuild::pairing_development()),
                    enrollment_id: pending.enrollment_id,
                    device_key_proof: sign_key_proof(&key, &payload).unwrap(),
                },
                now,
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let config = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(transport::serve(app.clone(), setup, public, tls, rx));
        eprintln!("OWN_RESOURCE started aa9 signed-WSS TLS fixture");
        Self {
            dir,
            app,
            addr,
            config,
            stop,
            task: Some(task),
            key,
            token: result.device_token,
            id: result.device.device_id,
            owner,
        }
    }
    async fn open(&self) -> anyhow::Result<Client> {
        let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
            format!("wss://localhost:{}/v1/device/ws", self.addr.port()),
            TcpStream::connect(self.addr).await?,
            None,
            Some(tokio_tungstenite::Connector::Rustls(self.config.clone())),
        )
        .await?;
        Ok(ws)
    }
    fn device_frame(&self, count: u64) -> OwnerFrame {
        let mut daemon = DaemonBuild::pairing_development();
        daemon.capabilities.push("owner_bound_wss_v1".into());
        daemon.capabilities.push("signed_session_control_v1".into());
        OwnerFrame {
            role: Role::Device,
            gateway_origin: self.app.origin.clone(),
            owner: self.owner.clone(),
            tenant_id: self.owner.tenant_id.clone(),
            signing_key_id: None,
            daemon,
            envelope: Envelope {
                v: 1,
                device_id: self.id.clone(),
                seq: 1,
                ts_unix_ms: fintether_protocol::envelope::now_ms(),
                call_id: "hello".into(),
                sig: None,
                payload: EnvelopePayload::Hello(DeviceHello {
                    v: 1,
                    device_id: self.id.clone(),
                    public_key: hex::encode(self.key.verifying_key().as_bytes()),
                    connection_count: count,
                    token: self.token.clone(),
                    tools: vec![],
                    policy_version: None,
                    paused_request_ids: vec![],
                    workspace_roots: None,
                    display_name: None,
                }),
            },
            signature: String::new(),
        }
    }
    async fn send(&self, ws: &mut Client, mut frame: OwnerFrame) -> anyhow::Result<()> {
        frame.sign(&self.key)?;
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            serde_json::to_string(&frame)?,
        ))
        .await?;
        Ok(())
    }
    async fn read(ws: &mut Client) -> anyhow::Result<OwnerFrame> {
        let m = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("closed"))??;
        if let tokio_tungstenite::tungstenite::Message::Text(text) = m {
            Ok(serde_json::from_str(&text)?)
        } else {
            anyhow::bail!("not an application frame")
        }
    }
    fn verify(&self, frame: &OwnerFrame, seq: u64) -> anyhow::Result<()> {
        let bytes: [u8; 32] = hex::decode(self.app.signer.public_key_hex())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("pin"))?;
        frame.verify(
            &VerifyingKey::from_bytes(&bytes)?,
            Role::Gateway,
            &self.app.origin,
            &self.owner,
            &self.id,
            seq,
            fintether_protocol::envelope::now_ms(),
        )?;
        Ok(())
    }
    async fn authenticate(&self, count: u64, bad_nonce: bool) -> anyhow::Result<(Client, String)> {
        self.authenticate_frame(count, bad_nonce, self.device_frame(count))
            .await
    }
    async fn authenticate_frame(
        &self,
        count: u64,
        bad_nonce: bool,
        hello: OwnerFrame,
    ) -> anyhow::Result<(Client, String)> {
        let mut ws = self.open().await?;
        let saved = serde_json::to_string(&hello)?;
        self.send(&mut ws, hello).await?;
        let challenge = Self::read(&mut ws).await?;
        self.verify(&challenge, 1)?;
        let nonce = match &challenge.envelope.payload {
            EnvelopePayload::AuthChallenge(c)
                if c.v == 1
                    && c.device_id == self.id
                    && c.connection_count == count
                    && c.nonce == challenge.envelope.call_id =>
            {
                c.nonce.clone()
            }
            _ => anyhow::bail!("challenge binding"),
        };
        let claimed = if bad_nonce {
            "invalid-fixture-nonce".to_owned()
        } else {
            nonce.clone()
        };
        let now = fintether_protocol::envelope::now_ms();
        let proof = DeviceAuthProof {
            v: 1,
            device_id: self.id.clone(),
            nonce: claimed.clone(),
            connection_count: count,
            ts_unix_ms: now,
            signature: hex::encode(
                self.key
                    .sign(&hello_proof_signable_bytes(&claimed, &self.id, count, now))
                    .to_bytes(),
            ),
        };
        let mut reply: OwnerFrame = serde_json::from_str(&saved)?;

        reply.envelope.seq = 2;
        reply.envelope.call_id = nonce.clone();
        reply.envelope.payload = EnvelopePayload::AuthProof(proof);
        self.send(&mut ws, reply).await?;
        let welcome = Self::read(&mut ws).await?;
        self.verify(&welcome, 2)?;
        anyhow::ensure!(
            welcome.signing_key_id == challenge.signing_key_id
                && welcome.daemon == challenge.daemon
                && welcome.envelope.call_id == nonce,
            "welcome header binding"
        );
        anyhow::ensure!(
            matches!(welcome.envelope.payload,EnvelopePayload::Welcome(ref w) if w.v==1&&w.device_id==self.id&&w.gateway_public_key==self.app.signer.public_key_hex()&&w.session_nonce==nonce&&w.enrolled_user_id.is_none()),
            "welcome body binding"
        );
        Ok((ws, nonce))
    }
    fn count(&self) -> i64 {
        self.app.pairing_store.lock().list(&self.owner).unwrap()[0].connection_count
    }
    async fn heartbeat(&self, ws: &mut Client, nonce: &str, seq: u64) -> anyhow::Result<()> {
        let mut frame = self.device_frame(1);
        frame.envelope.seq = seq;
        frame.envelope.call_id = nonce.into();
        frame.envelope.payload = EnvelopePayload::Heartbeat {
            seq,
            policy_version: None,
            display_name: None,
        };
        self.send(ws, frame).await?;
        let reply = Self::read(ws).await?;
        self.verify(&reply, seq)?;
        anyhow::ensure!(
            reply.envelope.call_id == nonce
                && matches!(reply.envelope.payload,EnvelopePayload::Heartbeat{seq:s,..}if s==seq),
            "heartbeat context"
        );
        Ok(())
    }
    async fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.await.unwrap().unwrap();
        }
        eprintln!("OWN_RESOURCE stopped aa9 signed-WSS TLS fixture");
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            eprintln!("OWN_RESOURCE aborted owned aa9 signed-WSS fixture task");
        }
    }
}
fn check(value: bool, count: &mut usize) -> anyhow::Result<()> {
    anyhow::ensure!(value, "static labelled check failed");
    *count += 1;
    Ok(())
}
#[tokio::test]
async fn signed_owner_wss_auth_and_negative_state_boundaries() {
    let f = Fixture::new().await;
    let mut checks = 0;
    let result = async {
        check(f.authenticate(1, true).await.is_err(), &mut checks)?;
        check(
            f.count() == 0 && f.app.live_devices.lock().is_empty(),
            &mut checks,
        )?;
        for mode in ["owner", "key", "token", "version", "capability"] {
            let mut ws = f.open().await?;
            let mut frame = f.device_frame(1);
            match mode {
                "owner" => frame.owner.subject.push_str("-other"),
                "key" => {
                    if let EnvelopePayload::Hello(h) = &mut frame.envelope.payload {
                        h.public_key = hex::encode(
                            SigningKey::generate(&mut rand::rngs::OsRng)
                                .verifying_key()
                                .as_bytes(),
                        );
                    }
                }
                "token" => {
                    if let EnvelopePayload::Hello(h) = &mut frame.envelope.payload {
                        h.token = "0".repeat(64);
                    }
                }
                "version" => frame.daemon.daemon_security_version = "0.0.9".into(),
                "capability" => frame
                    .daemon
                    .capabilities
                    .retain(|s| s != "owner_bound_wss_v1"),
                _ => unreachable!(),
            }
            f.send(&mut ws, frame).await?;
            if mode == "version" || mode == "capability" {
                let rejected = Fixture::read(&mut ws).await?;
                f.verify(&rejected, 1)?;
                check(
                    fintether_protocol::owner_frame::SessionEnd::decode(&rejected.envelope.payload)
                        == Some(fintether_protocol::owner_frame::SessionEnd::UpgradeRequired),
                    &mut checks,
                )?;
            } else {
                check(Fixture::read(&mut ws).await.is_err(), &mut checks)?;
            }
            check(
                f.count() == 0 && f.app.live_devices.lock().is_empty(),
                &mut checks,
            )?;
        }
        let (mut ws, nonce) = f.authenticate(1, false).await?;
        check(
            f.count() == 1 && f.app.live_devices.lock().contains(&f.id),
            &mut checks,
        )?;
        f.heartbeat(&mut ws, &nonce, 3).await?;
        checks += 1;
        check(f.authenticate(2, false).await.is_err(), &mut checks)?;
        check(
            f.count() == 1 && f.app.live_devices.lock().contains(&f.id),
            &mut checks,
        )?;
        f.heartbeat(&mut ws, &nonce, 4).await?;
        checks += 1;
        // Even a correctly signed gateway frame cannot rewrite the pinned owner.
        let mut challenge = f.device_frame(1);
        challenge.role = Role::Gateway;
        challenge.signing_key_id = Some(f.app.signer.signing_key_id().into());
        challenge.owner.subject.push_str("-rewritten");
        challenge.signature = hex::encode(
            f.app
                .signer
                .sign(&challenge.signing_bytes()?, f.app.signer.signing_key_id())
                .await?
                .to_bytes(),
        );
        check(f.verify(&challenge, 1).is_err(), &mut checks)?;
        // Signed MCP is not authorized merely by an owner-bound device session.
        let mut mcp = f.device_frame(1);
        mcp.envelope.seq = 5;
        mcp.envelope.call_id = nonce.clone();
        mcp.envelope.payload = EnvelopePayload::Mcp(McpFrame {
            jsonrpc: "2.0".into(),
            id: Some(serde_json::json!(1)),
            method: Some("tools/list".into()),
            params: None,
            result: None,
            error: None,
        });
        f.send(&mut ws, mcp).await?;
        check(Fixture::read(&mut ws).await.is_err(), &mut checks)?;
        check(f.authenticate(1, false).await.is_err(), &mut checks)?;
        check(f.count() == 1, &mut checks)?;
        let (mut next, nonce) = f.authenticate(2, false).await?;
        f.heartbeat(&mut next, &nonce, 3).await?;
        check(f.count() == 2, &mut checks)?;
        // Durable store reload retains the authenticated counter/declaration.
        let reloaded = crate::pairing_store::PairingStore::open(
            f.dir.path().join("private/owner.sqlite3"),
            &f.app.origin,
        )?;
        check(
            reloaded.list(&f.owner)?[0].connection_count == 2,
            &mut checks,
        )?;
        f.app
            .pairing_store
            .lock()
            .revoke(&f.owner, &f.id, f.app.clock.now() * 1000)?;
        check(
            f.heartbeat(&mut next, &nonce, 4).await.is_err(),
            &mut checks,
        )?;
        check(f.authenticate(3, false).await.is_err(), &mut checks)?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        result.is_ok(),
        "signed WSS checks incomplete after {checks} labelled passes (no raw error printed)"
    );
    eprintln!("PASS actual TLS signed WSS auth: {checks} labelled checks; reference protocol client, NOT actual daemon/MCP compatibility");
}
#[tokio::test]
async fn healthy_signed_owner_wss_survives_120_seconds() {
    let f = Fixture::new().await;
    let mut checks = 0;
    let result = async {
        let (mut ws, nonce) = f.authenticate(1, false).await?;
        let start = tokio::time::Instant::now();
        for seq in 3..=11 {
            tokio::time::sleep(Duration::from_secs(15)).await;
            f.heartbeat(&mut ws, &nonce, seq).await?;
            checks += 1;
        }
        anyhow::ensure!(
            start.elapsed() >= Duration::from_secs(120),
            "real monotonic duration"
        );
        check(f.app.live_devices.lock().contains(&f.id), &mut checks)?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        result.is_ok(),
        "healthy lifetime failed after {checks} checks"
    );
    eprintln!("PASS actual TLS healthy WSS lifetime: 135s target, {checks} labelled heartbeat/live checks; no 120s cutoff");
}

#[tokio::test]
async fn actual_daemon_rejects_validly_signed_wrong_owner_device_or_replayed_welcome() {
    let f = Fixture::new().await;
    let mut checks = 0;
    let result = async {
        let target = workspace_target_dir();
        let binary = target.join("debug/fintetherd");
        anyhow::ensure!(binary.is_file(), "build actual daemon first");
        for mode in ["owner", "device", "replay", "forged-owner", "bare-unpair", "bare-revoke", "control-replay", "control-nonce", "control-kid", "control-build", "control-owner", "control-forged", "roster-missing", "roster-key", "roster-tenant", "roster-id", "roster-expired", "roster-future", "roster-revoked", "roster-extra"] {
            eprintln!("HOSTILE_WELCOME_MODE {mode}");
            let attempts = if mode == "owner" { 2 } else { 1 };
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let origin = format!("https://localhost:{port}");
            let dir = f.dir.path().join(format!("hostile-device-{mode}"));
            std::fs::create_dir(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
            let key_path = dir.join("device.key");
            std::fs::write(&key_path, f.key.to_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
            }
            fintether_agent::pairing_state::PairingPins::new(
                origin.clone(),
                f.id.clone(),
                hex::encode(f.key.verifying_key().as_bytes()),
                f.owner.clone(),
                f.app.signer.public_key_hex(),
                f.token.clone(),
                f.app.clock.now() * 1000,
            )?
            .publish_new(dir.join("pairing.json"))?;
            let before = std::fs::read(dir.join("pairing.json"))?;
            let signer = f.app.signer.clone();
            let tls = crate::tls::ReloadableTls::load(
                &f.dir.path().join("cert.pem"),
                &f.dir.path().join("key.pem"),
            )?;
            let origin2 = origin.clone();
            let peer = tokio::spawn(async move {
                for _ in 0..attempts {
                let (stream, _) = listener.accept().await?;
                let stream = tls.accept(stream).await?;
                let mut ws = tokio_tungstenite::accept_async(stream).await?;
                let message = ws.next().await.ok_or_else(|| anyhow::anyhow!("closed"))??;
                let tokio_tungstenite::tungstenite::Message::Text(text) = message else {
                    anyhow::bail!("hello")
                };
                let hello: OwnerFrame = serde_json::from_str(&text)?;
                let h = match &hello.envelope.payload {
                    EnvelopePayload::Hello(h) => h,
                    _ => anyhow::bail!("hello"),
                };
                let count = h.connection_count;
                let nonce = hex::encode(rand::random::<[u8; 32]>());
                let now = fintether_protocol::envelope::now_ms();
                let mut reply = OwnerFrame {
                    role: Role::Gateway,
                    gateway_origin: origin2.clone(),
                    owner: hello.owner.clone(),
                    tenant_id: hello.owner.tenant_id.clone(),
                    signing_key_id: Some(signer.signing_key_id().into()),
                    daemon: hello.daemon.clone(),
                    envelope: Envelope {
                        v: 1,
                        device_id: hello.envelope.device_id.clone(),
                        seq: 1,
                        ts_unix_ms: now,
                        call_id: nonce.clone(),
                        sig: None,
                        payload: EnvelopePayload::AuthChallenge(
                            fintether_protocol::auth::DeviceAuthChallenge {
                                v: 1,
                                device_id: hello.envelope.device_id.clone(),
                                nonce: nonce.clone(),
                                connection_count: count,
                                issued_unix_ms: now,
                                expires_unix_ms: now + 10000,
                            },
                        ),
                    },
                    signature: String::new(),
                };
                reply.signature = hex::encode(
                    signer
                        .sign(&reply.signing_bytes()?, signer.signing_key_id())
                        .await?
                        .to_bytes(),
                );
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    serde_json::to_string(&reply)?,
                ))
                .await?;
                let proof = ws
                    .next()
                    .await
                    .ok_or_else(|| anyhow::anyhow!("no proof"))??;
                anyhow::ensure!(
                    matches!(proof, tokio_tungstenite::tungstenite::Message::Text(_)),
                    "proof expected"
                );
                if mode == "bare-unpair" || mode == "bare-revoke" {
            ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(
                    if mode == "bare-unpair" { 4406 } else { 4405 },
                ),
                reason: "terminal".into(),
            }))
            .await?;
            continue;
        }
                reply.envelope.seq = 2;
                reply.envelope.ts_unix_ms = fintether_protocol::envelope::now_ms();
                reply.envelope.payload =
                    EnvelopePayload::Welcome(fintether_protocol::hello::DeviceWelcome {
                        gateway_keys: signer.current_public_roster(&hello.owner.tenant_id)?,
                        v: 1,
                        device_id: hello.envelope.device_id.clone(),
                        gateway_public_key: signer.public_key_hex(),
                        heartbeat_interval_secs: 15,
                        server_time_unix_ms: fintether_protocol::envelope::now_ms(),
                        session_nonce: nonce,
                        enrolled_user_id: None,
                    });
                if mode.starts_with("control-") { reply.envelope.payload=EnvelopePayload::Error{code:"device_unpaired".into(),message:"ignored peer text".into()}; }
                match mode {
                    "control-replay"=>reply.envelope.seq=1,
                    "control-nonce"=>reply.envelope.call_id="previous-session".into(),
                    "control-kid"=>reply.signing_key_id=Some("different-key-id".into()),
                    "control-build"=>reply.daemon.daemon_build_id.push_str("-other"),
                    "control-owner"=>reply.owner.subject.push_str("-wrong-owner"),
                    "control-forged"=>(),
                    "owner" | "forged-owner" => reply.owner.subject.push_str("-wrong-owner"),
                    "device" => reply.envelope.device_id.push_str("-other"),
                    "replay" => reply.envelope.seq = 1,
                    mode if mode.starts_with("roster-") => {
                        let stamp=reply.envelope.ts_unix_ms;
                        let w=match &mut reply.envelope.payload { EnvelopePayload::Welcome(w)=>w,_=>unreachable!() };
                        match mode {
                            "roster-missing"=>w.gateway_keys.clear(),
                            "roster-key"=>w.gateway_keys[0].public_key="ab".repeat(32),
                            "roster-tenant"=>w.gateway_keys[0].tenant_id.push_str("-other"),
                            "roster-id"=>w.gateway_keys[0].signing_key_id.push_str("-other"),
                            "roster-expired"=>w.gateway_keys[0].not_after=Some(stamp-1),
                            "roster-future"=>w.gateway_keys[0].not_before=stamp+1,
                            "roster-revoked"=>w.gateway_keys[0].status="revoked".into(),
                            "roster-extra"=>w.gateway_keys.push(w.gateway_keys[0].clone()),
                            _=>unreachable!(),
                        }
                    },
                    _ => unreachable!(),
                }
                reply.signature = hex::encode(
                    signer
                        .sign(&reply.signing_bytes()?, signer.signing_key_id())
                        .await?
                        .to_bytes(),
                );
                if mode == "forged-owner" || mode=="control-forged" { reply.signature = "00".repeat(64); }
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    serde_json::to_string(&reply)?,
                ))
                .await?;
                let _ = tokio::time::timeout(Duration::from_secs(3), ws.next()).await;
                }
                Ok::<(), anyhow::Error>(())
            });
            for _ in 0..attempts {
            let mut command = tokio::process::Command::new(&binary);
            command
                .arg("connect")
                .arg("--data-dir")
                .arg(&dir)
                .env_clear()
                .env("FINTETHER_TLS_CA_FILE", f.dir.path().join("cert.pem"))
                .kill_on_drop(true);
            let child = command
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            let pid = child.id().unwrap_or(0);
            eprintln!("OWN_RESOURCE started aa9 hostile-Welcome daemon pid={pid}");
            // Capture output, never print peer errors or credentials.
            let output =
                tokio::time::timeout(Duration::from_secs(15), child.wait_with_output()).await??;

            eprintln!("OWN_RESOURCE stopped aa9 hostile-Welcome daemon pid={pid}");
            check(
                !output.status.success()
                    && !output
                        .stdout
                        .windows(b"Owner-authenticated WSS connected".len())
                        .any(|s| s == b"Owner-authenticated WSS connected"),
                &mut checks,
            )?;
            check(
                std::fs::read(dir.join("pairing.json"))? == before
                    && std::fs::read(&key_path)? == f.key.to_bytes(),
                &mut checks,
            )?;
            }
            peer.await??;
            let audit_path = dir.join("owner-wss-audit/events.jsonl");
            if mode == "owner" || mode=="control-owner" {
                check(audit_path.is_file(), &mut checks)?;
                let report = fintether_audit::verify_chain(&audit_path)?;
                check(report.ok, &mut checks)?;
                let records = std::fs::read_to_string(&audit_path)?;
                let events: Vec<serde_json::Value> = records.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
                let mismatches: Vec<&serde_json::Value> =
                    events.iter().filter(|v| v["kind"] == "owner_mismatch").collect();
                let backends: Vec<&serde_json::Value> = events
                    .iter()
                    .filter(|v| v["kind"] == "execution_backend")
                    .collect();
                check(
                    mismatches.len() == attempts,
                    &mut checks,
                )?;
                check(backends.len() == attempts, &mut checks)?;
                check(
                    mismatches.iter().all(|v| {
                        v["payload"]
                            == serde_json::json!({"component":"owner_wss", "action":"session_refused"})
                    }),
                    &mut checks,
                )?;
                check(
                    backends.iter().all(|v| v["payload"]["backend"] == "builtin"),
                    &mut checks,
                )?;
                check(
                    events.len() == mismatches.len() + backends.len(),
                    &mut checks,
                )?;
                check(report.records == events.len(), &mut checks)?;
                check(!records.contains(&f.token) && !records.contains(&hex::encode(f.key.to_bytes())), &mut checks)?;
                #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; check(std::fs::metadata(audit_path)?.permissions().mode() & 0o777 == 0o600, &mut checks)?; }
            } else if mode.starts_with("roster-") {
                let report = fintether_audit::verify_chain(&audit_path)?;
                check(report.ok, &mut checks)?;
                let records = std::fs::read_to_string(&audit_path)?;
                let events: Vec<serde_json::Value> = records
                    .lines()
                    .map(serde_json::from_str)
                    .collect::<Result<_, _>>()?;
                let stale: Vec<&serde_json::Value> = events
                    .iter()
                    .filter(|v| v["kind"] == "gateway_key_stale")
                    .collect();
                let backends: Vec<&serde_json::Value> = events
                    .iter()
                    .filter(|v| v["kind"] == "execution_backend")
                    .collect();
                check(stale.len() == 1, &mut checks)?;
                check(backends.len() == attempts, &mut checks)?;
                check(
                    stale
                        .iter()
                        .all(|v| v["payload"]["phase"] == "welcome"),
                    &mut checks,
                )?;
                check(
                    events.len() == stale.len() + backends.len(),
                    &mut checks,
                )?;
                check(report.records == events.len(), &mut checks)?;
                check(!records.contains(&f.token) && !records.contains(&hex::encode(f.key.to_bytes())), &mut checks)?;
            } else if audit_path.exists() {
                let report = fintether_audit::verify_chain(&audit_path)?;
                let records = std::fs::read_to_string(&audit_path)?;
                let events: Vec<serde_json::Value> = records
                    .lines()
                    .map(serde_json::from_str)
                    .collect::<Result<_, _>>()?;
                let backends: Vec<&serde_json::Value> = events
                    .iter()
                    .filter(|v| v["kind"] == "execution_backend")
                    .collect();
                check(backends.len() == attempts, &mut checks)?;
                check(
                    events.iter().all(|v| v["kind"] == "execution_backend"),
                    &mut checks,
                )?;
                check(events.len() == backends.len(), &mut checks)?;
                check(report.records == events.len(), &mut checks)?;
                check(!records.contains(&f.token) && !records.contains(&hex::encode(f.key.to_bytes())), &mut checks)?;
            } else {
                check(true, &mut checks)?;
            }
        }
        check(
            f.count() == 0 && f.app.live_devices.lock().is_empty(),
            &mut checks,
        )?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        result.is_ok(),
        "hostile actual-daemon checks incomplete after {checks}"
    );
    eprintln!("PASS actual daemon rejects pinned-key signed wrong-owner/device/replay Welcome: {checks} labelled checks; authenticated owner_mismatch audit + real daemon restart chain and forged-owner non-attribution measured");
}

#[tokio::test]
async fn expired_handle_refresh_is_atomic_with_proof_duplicates_and_removal() {
    use rusqlite::OptionalExtension;
    let mut checks = 0;
    for revoked in [false, true] {
        let f = Fixture::new().await;
        let result = async {
            let path = f.dir.path().join("private/owner.sqlite3");
            let db = rusqlite::Connection::open(&path)?;
            let expiry = || -> anyhow::Result<Option<i64>> {
                Ok(db
                    .query_row(
                        "SELECT expires FROM pairing_token_leases WHERE device_id=?1",
                        [&f.id],
                        |r| r.get(0),
                    )
                    .optional()?)
            };
            check(
                expiry()?.is_some_and(|t| (t - f.app.clock.now() * 1000 - 3_600_000).abs() <= 1000),
                &mut checks,
            )?;
            db.execute(
                "UPDATE pairing_token_leases SET expires=0 WHERE device_id=?1",
                [&f.id],
            )?;
            drop(crate::pairing_store::PairingStore::open(
                &path,
                &f.app.origin,
            )?);
            check(expiry()? == Some(0), &mut checks)?;
            check(f.authenticate(1, true).await.is_err(), &mut checks)?;
            check(expiry()? == Some(0) && f.count() == 0, &mut checks)?;
            let (mut ws, nonce) = f.authenticate(1, false).await?;
            check(
                expiry()?.is_some_and(|t| t > f.app.clock.now() * 1000),
                &mut checks,
            )?;
            db.execute(
                "UPDATE pairing_token_leases SET expires=0 WHERE device_id=?1",
                [&f.id],
            )?;
            check(f.authenticate(2, false).await.is_err(), &mut checks)?;
            check(expiry()? == Some(0) && f.count() == 1, &mut checks)?;
            f.heartbeat(&mut ws, &nonce, 3).await?;
            check(expiry()? == Some(0), &mut checks)?;
            if revoked {
                f.app
                    .pairing_store
                    .lock()
                    .revoke(&f.owner, &f.id, f.app.clock.now() * 1000)?;
            } else {
                f.app
                    .pairing_store
                    .lock()
                    .unpair(&f.owner, &f.id, f.app.clock.now() * 1000)?;
            }
            check(expiry()?.is_none(), &mut checks)?;
            check(f.heartbeat(&mut ws, &nonce, 4).await.is_err(), &mut checks)?;
            check(f.authenticate(3, false).await.is_err(), &mut checks)?;
            drop(crate::pairing_store::PairingStore::open(
                &path,
                &f.app.origin,
            )?);
            check(
                expiry()?.is_none() && f.app.pairing_store.lock().list(&f.owner)?.is_empty(),
                &mut checks,
            )?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        f.stop().await;
        assert!(
            result.is_ok(),
            "lease/removal checks incomplete after {checks}"
        );
    }
    eprintln!("PASS actual TLS opaque lease/proof/duplicate/unpair/revoke boundaries: {checks} labelled checks; store removal not owner API/grant orchestration");
}

/// Starts the real `fintetherd connect` against `f` with stdout piped. Returns
/// its data directory and the `pairing.json` it was given.
fn spawn_actual_daemon(
    f: &Fixture,
) -> anyhow::Result<(std::path::PathBuf, Vec<u8>, tokio::process::Child)> {
    let dir = f.dir.path().join("terminal-device");
    std::fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    std::fs::write(dir.join("device.key"), f.key.to_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("device.key"),
            std::fs::Permissions::from_mode(0o600),
        )?;
    }
    fintether_agent::pairing_state::PairingPins::new(
        f.app.origin.clone(),
        f.id.clone(),
        hex::encode(f.key.verifying_key().as_bytes()),
        f.owner.clone(),
        f.app.signer.public_key_hex(),
        f.token.clone(),
        f.app.clock.now() * 1000,
    )?
    .publish_new(dir.join("pairing.json"))?;
    let before = std::fs::read(dir.join("pairing.json"))?;
    let binary = workspace_target_dir().join("debug/fintetherd");
    anyhow::ensure!(binary.is_file(), "build actual daemon first");
    let child = tokio::process::Command::new(binary)
        .arg("connect")
        .arg("--data-dir")
        .arg(&dir)
        .env_clear()
        .env("FINTETHER_TLS_CA_FILE", f.dir.path().join("cert.pem"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    Ok((dir, before, child))
}

#[tokio::test]
async fn actual_daemon_obeys_authenticated_removal_without_losing_device_key() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut checks = 0;
    for mode in [
        "unpair-live",
        "revoke-live",
        "unpair-reconnect",
        "revoke-reconnect",
        "upgrade-live",
        "upgrade-initial",
    ] {
        let f = Fixture::new().await;
        let result = async {
            let revoked = mode.starts_with("revoke");
            let reconnect = mode.ends_with("reconnect");
            let upgrade = mode.starts_with("upgrade");
            let policy = || {
                fintether_protocol::daemon_version::DaemonPolicy::new(
                    "0.2.0",
                    vec!["0.2.0".into()],
                    vec![],
                )
                .unwrap()
            };
            if reconnect {
                if revoked {
                    f.app
                        .pairing_store
                        .lock()
                        .revoke(&f.owner, &f.id, f.app.clock.now() * 1000)?;
                } else {
                    f.app
                        .pairing_store
                        .lock()
                        .unpair(&f.owner, &f.id, f.app.clock.now() * 1000)?;
                }
                let reopened = crate::pairing_store::PairingStore::open(
                    f.dir.path().join("private/owner.sqlite3"),
                    &f.app.origin,
                )?;
                check(
                    reopened.session_end(
                        &f.id,
                        &hex::encode(f.key.verifying_key().as_bytes()),
                        &f.token,
                        &f.owner,
                    )? == Some(if revoked {
                        fintether_protocol::owner_frame::SessionEnd::Revoked
                    } else {
                        fintether_protocol::owner_frame::SessionEnd::Unpaired
                    }),
                    &mut checks,
                )?;
                check(
                    reopened
                        .session_device(
                            &f.id,
                            &hex::encode(f.key.verifying_key().as_bytes()),
                            &f.token,
                            &f.owner,
                        )
                        .is_err(),
                    &mut checks,
                )?;
                drop(reopened);
            }
            if mode == "upgrade-initial" {
                *f.app.daemon_policy.lock() = policy();
            }
            let (dir, before, mut child) = spawn_actual_daemon(&f)?;
            let pid = child.id().unwrap_or(0);
            eprintln!("OWN_RESOURCE started aa9 terminal daemon pid={pid}");
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            if !reconnect && mode != "upgrade-initial" {
                let ready =
                    tokio::time::timeout(Duration::from_secs(12), lines.next_line()).await??;
                check(
                    ready.is_some_and(|s| s.starts_with("Owner-authenticated WSS connected")),
                    &mut checks,
                )?;
                if upgrade {
                    *f.app.daemon_policy.lock() = policy();
                } else if revoked {
                    f.app
                        .pairing_store
                        .lock()
                        .revoke(&f.owner, &f.id, f.app.clock.now() * 1000)?;
                } else {
                    f.app
                        .pairing_store
                        .lock()
                        .unpair(&f.owner, &f.id, f.app.clock.now() * 1000)?;
                }
            }
            if upgrade {
                let line = tokio::time::timeout(Duration::from_secs(25), lines.next_line())
                    .await??
                    .ok_or_else(|| anyhow::anyhow!("upgrade status absent"))?;
                check(
                    line.starts_with("Authenticated upgrade required")
                        && line.contains(&format!(
                            "{}/owner/upgrade?build=fintether-local-owner-wss-development",
                            f.app.origin
                        )),
                    &mut checks,
                )?;
                check(
                    child.try_wait()?.is_none()
                        && std::fs::read(dir.join("pairing.json"))? == before,
                    &mut checks,
                )?;
                check(
                    f.count() == if mode == "upgrade-initial" { 0 } else { 1 },
                    &mut checks,
                )?;
                unsafe {
                    libc::kill(pid as i32, libc::SIGINT);
                }
            }
            let status = tokio::time::timeout(Duration::from_secs(25), child.wait()).await??;
            eprintln!("OWN_RESOURCE stopped aa9 terminal daemon pid={pid}");
            check(status.success(), &mut checks)?;
            check(dir.join("pairing.json").exists() == upgrade, &mut checks)?;
            check(
                std::fs::read(dir.join("device.key"))? == f.key.to_bytes(),
                &mut checks,
            )?;
            check(f.app.live_devices.lock().is_empty(), &mut checks)?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        f.stop().await;
        assert!(
            result.is_ok(),
            "authenticated terminal mode {mode} incomplete after {checks} checks"
        );
    }
    eprintln!("PASS actual daemon/gateway signed live/reconnect removal and initial/live unsupported idle: {checks} labelled checks; no grant/approval cancellation claim");
}

/// Admission to the pairing store is fail-fast and shared with owner traffic.
/// A full pool must not read as lost authority on the idle session's
/// periodic checks, which would close it with 1008 and end the daemon.
#[tokio::test]
async fn actual_daemon_session_survives_a_busy_admission_pool() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let f = Fixture::new().await;
    let result = async {
        let (_, _, mut child) = spawn_actual_daemon(&f)?;
        let pid = child.id().unwrap_or(0);
        eprintln!("OWN_RESOURCE started aa9 terminal daemon pid={pid}");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(12), lines.next_line()).await??;
        anyhow::ensure!(
            ready.is_some_and(|s| s.starts_with("Owner-authenticated WSS connected")),
            "daemon did not connect"
        );
        let held = f.app.pairing_jobs.clone().acquire_many_owned(2).await?;
        // Several 100 ms authority ticks run while the pool is full.
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        drop(held);
        tokio::time::sleep(Duration::from_millis(500)).await;
        anyhow::ensure!(child.try_wait()?.is_none(), "busy pool ended the daemon");
        anyhow::ensure!(f.count() == 1, "busy pool ended the device session");
        unsafe {
            libc::kill(pid as i32, libc::SIGINT);
        }
        let status = tokio::time::timeout(Duration::from_secs(25), child.wait()).await??;
        eprintln!("OWN_RESOURCE stopped aa9 terminal daemon pid={pid}");
        anyhow::ensure!(status.success(), "daemon did not stop cleanly");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    f.stop().await;
    result.unwrap();
}

#[tokio::test]
async fn upgrade_page_requires_owner_and_escapes_build_without_external_redirects() {
    let f = Fixture::new().await;
    let (id, _) = f
        .app
        .state
        .lock()
        .sessions
        .issue(f.owner.clone(), f.app.clock.now())
        .unwrap();
    let mut checks = 0;
    let long = format!("build={}", "x".repeat(129));
    let cases = [
        (false, "/owner/upgrade?build=local", 401),
        (true, "/owner/upgrade?build=local", 200),
        (true, "/owner/upgrade?build=%3Cscript%3E", 200),
        (true, "/owner/upgrade", 400),
        (true, "/owner/upgrade?", 400),
        (true, "/owner/upgrade?build=", 400),
        (true, "/owner/upgrade?next=https%3A%2F%2Fevil.invalid", 400),
        (
            true,
            "/owner/upgrade?build=x&next=https%3A%2F%2Fevil.invalid",
            400,
        ),
        (true, "/owner/upgrade?build=x&build=y", 400),
        (true, "/owner/upgrade?b%75ild=x", 400),
        (true, "/owner/upgrade?build=%", 400),
        (true, "/owner/upgrade?build=%GG", 400),
        (true, "/owner/upgrade?build=%00", 400),
        (true, "/owner/upgrade?build=%0a", 400),
        (true, "/owner/upgrade?build=a+b", 400),
        (true, "/owner/upgrade?build=%FF", 400),
        (true, &format!("/owner/upgrade?{long}"), 400),
        (true, "/owner/session?build=x", 400),
        (true, "/owner/login?build=x", 400),
        (true, "/v1/enroll/mint?build=x", 400),
    ];
    for (cookie, uri, status) in cases {
        let mut request = hyper::Request::builder()
            .uri(uri)
            .header("host", &f.app.host);
        if cookie {
            request = request.header("cookie", format!("{OWNER_COOKIE}={id}"));
        }
        let reply = f
            .app
            .route(
                Context::PublicTls,
                f.addr,
                request.body(String::new()).unwrap(),
            )
            .await;
        check(
            reply.status().as_u16() == status && !reply.headers().contains_key("location"),
            &mut checks,
        )
        .unwrap();
        if uri.contains("%3Cscript%3E") {
            check(
                reply.body().contains("&lt;script&gt;") && !reply.body().contains("<script>"),
                &mut checks,
            )
            .unwrap();
        }
    }
    for (method, name, value, status) in [
        ("GET", "host", "evil.invalid", 403),
        ("GET", "origin", "https://evil.invalid", 403),
        ("GET", "forwarded", "for=127.0.0.1", 403),
        ("GET", "sec-fetch-dest", "iframe", 403),
        ("GET", "cookie", "__Host-ft_owner=invalid", 401),
        ("POST", "origin", "https://evil.invalid", 400),
    ] {
        let mut request = hyper::Request::builder()
            .method(method)
            .uri("/owner/upgrade?build=local");
        if name != "host" {
            request = request.header("host", &f.app.host);
        }
        if name != "cookie" {
            request = request.header("cookie", format!("{OWNER_COOKIE}={id}"));
        }
        let reply = f
            .app
            .route(
                Context::PublicTls,
                f.addr,
                request.header(name, value).body(String::new()).unwrap(),
            )
            .await;
        check(reply.status().as_u16() == status, &mut checks).unwrap();
    }
    let request = hyper::Request::builder()
        .uri("/owner/upgrade?build=local")
        .header("host", &f.app.setup_host)
        .body(String::new())
        .unwrap();
    check(
        f.app.route(Context::Setup, f.addr, request).await.status() == StatusCode::BAD_REQUEST,
        &mut checks,
    )
    .unwrap();
    f.stop().await;
    eprintln!("PASS protected upgrade GET contract: {checks} labelled auth/input/query/Host/Origin/frame/nonmutation checks; no browser verification");
}

#[path = "wss_read.rs"]
mod read_faults;

#[tokio::test]
async fn r2_revoke_closes_with_device_revoked_refuses_reconnect_and_reenroll() {
    use fintether_protocol::session_policy::WS_CLOSE_DEVICE_REVOKED;
    use futures::StreamExt;
    let f = Fixture::new().await;
    let result = async {
        let (mut ws, nonce) = f.authenticate(1, false).await?;
        f.app
            .pairing_store
            .lock()
            .revoke(&f.owner, &f.id, f.app.clock.now() * 1000)?;
        let mut saw_revoked_payload = false;
        let mut close_code = None;
        for _ in 0..4 {
            match tokio::time::timeout(Duration::from_secs(3), ws.next()).await {
                Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Close(frame)))) => {
                    close_code = frame.map(|c| u16::from(c.code));
                    break;
                }
                Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text)))) => {
                    let frame: OwnerFrame = serde_json::from_str(&text)?;
                    if fintether_protocol::owner_frame::SessionEnd::decode(&frame.envelope.payload)
                        == Some(fintether_protocol::owner_frame::SessionEnd::Revoked)
                    {
                        saw_revoked_payload = true;
                    }
                }
                Ok(Some(Ok(_))) => continue,
                _ => break,
            }
        }
        anyhow::ensure!(
            saw_revoked_payload || close_code == Some(WS_CLOSE_DEVICE_REVOKED),
            "revoke must signal device_revoked"
        );
        anyhow::ensure!(
            close_code == Some(WS_CLOSE_DEVICE_REVOKED),
            "WebSocket close must be WS_CLOSE_DEVICE_REVOKED, got {close_code:?}"
        );
        let _ = nonce;
        anyhow::ensure!(
            f.authenticate(2, false).await.is_err(),
            "reconnect after revoke must be refused"
        );
        let now = f.app.clock.now() * 1000;
        let code = f
            .app
            .pairing_store
            .lock()
            .mint(&f.owner, f.addr.ip(), now)?
            .one_time_code;
        let public_key = hex::encode(f.key.verifying_key().as_bytes());
        let payload = KeyProofPayload {
            purpose: KeyProofPurpose::Enroll,
            gateway_origin: f.app.origin.clone(),
            public_key_hex: public_key.clone(),
            binding: BTreeMap::from([("code_hash".into(), pairing_code_hash(&code).unwrap())]),
            iat: now,
        };
        let body = serde_json::to_value(PairEnrollRequest {
            daemon: Some(DaemonBuild::pairing_development()),
            one_time_code: code,
            public_key_hex: public_key,
            platform: PairPlatform::Desktop,
            display_name: None,
            device_key_proof: sign_key_proof(&f.key, &payload).unwrap(),
        })?;
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/enroll")
            .header(
                "host",
                url::Url::parse(&f.app.origin).unwrap()
                    [url::Position::BeforeHost..url::Position::AfterPort]
                    .to_string(),
            )
            .header("origin", f.app.origin.clone())
            .header("content-type", "application/json")
            .body(body.to_string())?;
        let _ = &mut request;
        let response = f.app.route(Context::PublicTls, f.addr, request).await;
        anyhow::ensure!(
            response.status() == StatusCode::FORBIDDEN,
            "key re-enroll after revoke must be 403, got {}",
            response.status()
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    f.stop().await;
    assert!(
        result.is_ok(),
        "R-2 revoke close/reconnect/re-enroll incomplete"
    );
}

#[tokio::test]
async fn standard_device_ws_101_keeps_connection_upgrade_and_hsts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let tls = Arc::new(crate::tls::ReloadableTls::load(&cert_path, &key_path).unwrap());
    let setup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = public.local_addr().unwrap();
    let app = Arc::new(
        OwnerApp::open(
            dir.path().join("private/owner.sqlite3"),
            &format!("https://localhost:{}", addr.port()),
            &format!("http://{}", setup.local_addr().unwrap()),
        )
        .unwrap(),
    );
    let password = hex::encode(rand::random::<[u8; 32]>());
    let owner = app.store.lock().provision(&password, &password).unwrap();
    app.state.lock().owner = Some(owner);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(transport::serve(app, setup, public, tls, rx));

    let request = format!(
        "GET /v1/standard-device/ws HTTP/1.1\r\n\
         Host: localhost:{}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        addr.port()
    );
    let mut stream = connector
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192, "response head too large");
        let byte = tokio::time::timeout(std::time::Duration::from_secs(10), stream.read_u8())
            .await
            .expect("timed out reading 101 response head")
            .expect("connection closed before response head ended");
        head.push(byte);
    }
    drop(stream);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();

    let head = String::from_utf8(head).unwrap();
    let mut lines = head.split("\r\n");
    assert_eq!(
        lines.next(),
        Some("HTTP/1.1 101 Switching Protocols"),
        "{head}"
    );
    let headers: Vec<(String, String)> = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':').expect("malformed response header");
            (name.trim().to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    let values = |name: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    };
    assert_eq!(values("connection"), vec!["Upgrade"], "{head}");
    assert_eq!(values("upgrade"), vec!["websocket"], "{head}");
    assert_eq!(values("sec-websocket-accept").len(), 1, "{head}");
    assert_eq!(
        values("strict-transport-security"),
        vec!["max-age=31536000"],
        "{head}"
    );
}

#[tokio::test]
async fn embedder_close_ends_the_live_socket_without_unpairing() {
    use fintether_protocol::WS_CLOSE_LIVE_SESSION_ENDED;
    use tokio_tungstenite::tungstenite::Message;
    let f = Fixture::new().await;
    let (mut ws, _nonce) = f.authenticate(1, false).await.unwrap();
    let mut signaled = false;
    for _ in 0..50 {
        if f.app
            .close_live_device_socket(&f.id, crate::operator_hooks::LiveSocketClose::Suspend)
        {
            signaled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(signaled, "live socket was not registered");
    let message = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match message {
        Message::Close(Some(frame)) => {
            assert_eq!(u16::from(frame.code), WS_CLOSE_LIVE_SESSION_ENDED);
            assert_eq!(frame.reason, "suspend");
        }
        other => panic!("expected a live-session close, got {other:?}"),
    }
    assert_eq!(f.app.pairing_store.lock().list(&f.owner).unwrap().len(), 1);
    let mut gone = false;
    for _ in 0..150 {
        if !f
            .app
            .close_live_device_socket(&f.id, crate::operator_hooks::LiveSocketClose::Suspend)
        {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "closed socket stayed registered");
    f.stop().await;
}
