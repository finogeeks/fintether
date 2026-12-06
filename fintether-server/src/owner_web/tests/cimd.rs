//! Real TLS; only cfg(test) injects local sockets/private roots. Every advertised
//! DNS address still passes the production SSRF vetting before connect.
use super::*;
use crate::oauth_cimd::{CimdError, CimdNetwork, CimdResolver};
use crate::pairing_store::ClientRegistration;
use async_trait::async_trait;
use std::{
    net::SocketAddr,
    sync::atomic::AtomicUsize,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, OwnedSemaphorePermit},
};
#[derive(Clone)]
pub(super) struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
    pub(super) delay: bool,
    chunked: bool,
}
fn document(id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"client_id":id,"client_name":"FinDesk <script>self claimed</script>","redirect_uris":["http://127.0.0.1:1/callback"],"first_party":true,"verified":true})).unwrap()
}
fn findesk_document(id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "client_id": id,
        "client_name": "FinDesk",
        "redirect_uris": ["http://127.0.0.1:23456/callback"],
        "first_party": true,
        "verified": true
    }))
    .unwrap()
}
struct Net {
    addr: SocketAddr,
    ips: Mutex<Vec<SocketAddr>>,
    dials: Mutex<Vec<SocketAddr>>,
    lookups: AtomicUsize,
}
#[async_trait]
impl CimdNetwork for Net {
    async fn resolve(
        &self,
        _host: String,
        _port: u16,
        permit: OwnedSemaphorePermit,
    ) -> Result<(Vec<SocketAddr>, OwnedSemaphorePermit), CimdError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Ok((self.ips.lock().clone(), permit))
    }
    async fn connect(&self, ip: SocketAddr) -> Result<TcpStream, CimdError> {
        self.dials.lock().push(ip);
        TcpStream::connect(self.addr)
            .await
            .map_err(|_| CimdError::Network)
    }
}
pub(super) struct Fixture {
    net: Arc<Net>,
    tls: Arc<rustls::ClientConfig>,
    pub(super) reply: Arc<Mutex<Reply>>,
    requests: Arc<Mutex<Vec<String>>>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    clock: Arc<AtomicI64>,
    base: Instant,
}
fn client_tls(cert: rustls::pki_types::CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}
impl Fixture {
    pub(super) async fn new(id: &str, name: &str) -> Self {
        let key = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        let tls = client_tls(key.cert.der().clone());
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.key_pair.serialize_der()).into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let net = Arc::new(Net {
            addr: listener.local_addr().unwrap(),
            ips: Mutex::new(vec!["93.184.216.34:443".parse().unwrap()]),
            dials: Mutex::new(vec![]),
            lookups: AtomicUsize::new(0),
        });
        let reply = Arc::new(Mutex::new(Reply {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: document(id),
            delay: false,
            chunked: false,
        }));
        let requests = Arc::new(Mutex::new(vec![]));
        let (stop, mut rx) = oneshot::channel();
        let r = reply.clone();
        let seen = requests.clone();
        let task = tokio::spawn(async move {
            let mut children = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                                    _=&mut rx=>{children.abort_all();while children.join_next().await.is_some(){}break;},
                                    _=children.join_next(),if !children.is_empty()=>{},
                                    accepted=listener.accept()=>{let Ok((stream,_))=accepted else{break};let acceptor=acceptor.clone();let r=r.clone();let seen=seen.clone();children.spawn(async move{
                                        let Ok(mut stream)=acceptor.accept(stream).await else{return};let mut request=vec![];
                                        loop {let mut b=[0;1024];let Ok(n)=stream.read(&mut b).await else{return};if n==0{return;}request.extend_from_slice(&b[..n]);if request.windows(4).any(|w|w==b"\r\n\r\n"){break;}
                if request.len()>16384{return;}}
                                        seen.lock().push(String::from_utf8(request).unwrap());let response={r.lock().clone()};if response.delay{tokio::time::sleep(Duration::from_secs(6)).await;}
                                        let mut head=format!("HTTP/1.1 {} Fixture\r\nConnection: close\r\n",response.status);for(k,v)in &response.headers {head.push_str(&format!("{k}: {v}\r\n"));}
                                        if response.chunked {head.push_str("Transfer-Encoding: chunked\r\n\r\n");}else{head.push_str(&format!("Content-Length: {}\r\n\r\n",response.body.len()));}
                                        if stream.write_all(head.as_bytes()).await.is_err(){return;}
                                        if response.chunked {for chunk in response.body.chunks(8192){if stream.write_all(format!("{:x}\r\n",chunk.len()).as_bytes()).await.is_err(){return;}
                if stream.write_all(chunk).await.is_err(){return;}
                if stream.write_all(b"\r\n").await.is_err(){return;}}let _=stream.write_all(b"0\r\n\r\n").await;}else{let _=stream.write_all(&response.body).await;}
                                        let _=stream.shutdown().await;
                                    });}
                                }
            }
        });
        Self {
            net,
            tls,
            reply,
            requests,
            stop,
            task,
            clock: Arc::new(AtomicI64::new(0)),
            base: Instant::now(),
        }
    }
    pub(super) fn resolver(&self) -> CimdResolver {
        let clock = self.clock.clone();
        let base = self.base;
        CimdResolver::for_test(
            self.net.clone(),
            self.tls.clone(),
            Arc::new(move || base + Duration::from_secs(clock.load(Ordering::SeqCst) as u64)),
        )
    }
    pub(super) async fn close(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
    }

    pub(super) fn set_body(&self, body: Vec<u8>) {
        self.reply.lock().body = body;
    }

    pub(super) fn set_delay(&self, delay: bool) {
        self.reply.lock().delay = delay;
    }
}
fn sorted_headers(response: &Response<String>) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    headers.sort();
    headers
}
#[tokio::test]
async fn cimd_fetch_pins_vetted_dns_socket_and_refuses_redirects() {
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let resolver = f.resolver();
    assert!(resolver.resolve(id).await.is_ok());
    assert_eq!(
        *f.net.dials.lock(),
        vec!["93.184.216.34:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(f.net.lookups.load(Ordering::SeqCst), 1);
    let request = f.requests.lock()[0].to_ascii_lowercase();
    assert!(request.contains("host: client.example"));
    assert!(
        !request.contains("authorization:")
            && !request.contains("cookie:")
            && !request.contains("proxy-authorization:")
    );
    for location in [
        "https://foreign.example/doc",
        "https://client.example/elsewhere",
        "http://client.example/doc",
    ] {
        {
            let mut r = f.reply.lock();
            r.status = 302;
            r.headers.push(("Location".into(), location.into()));
        }
        let before = f.net.dials.lock().len();
        assert!(resolver.resolve(id).await.is_err());
        assert_eq!(f.net.dials.lock().len(), before + 1);
    }
    for ips in [
        vec!["127.0.0.1:443"],
        vec!["169.254.169.254:443"],
        vec!["100.100.100.200:443"],
        vec!["[::ffff:127.0.0.1]:443"],
        vec!["93.184.216.34:443", "10.0.0.1:443"],
        vec!["93.184.216.34:443"; 17],
    ] {
        *f.net.ips.lock() = ips.into_iter().map(|s| s.parse().unwrap()).collect();
        let before = f.net.dials.lock().len();
        assert!(resolver.resolve(id).await.is_err());
        assert_eq!(f.net.dials.lock().len(), before);
    }
    f.close().await;
}
#[tokio::test]
async fn cimd_fetch_document_limits_identity_encoding_cache_and_no_stale_fallback() {
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let resolver = f.resolver();
    let original = f.reply.lock().clone();
    for body in [document("https://other.example/metadata.json"),br#"{"client_id":"a","client_id":"b","client_name":"x","redirect_uris":[]}"#.to_vec(),serde_json::to_vec(&serde_json::json!({"client_id":id,"client_name":"X","redirect_uris":["http://unsafe.example/callback"]})).unwrap(),serde_json::to_vec(&serde_json::json!({"client_id":id,"client_name":"X","redirect_uris":["http://127.0.0.1:1/callback"],"token_endpoint_auth_method":"private_key_jwt"})).unwrap()] {f.reply.lock().body=body;assert!(resolver.resolve(id).await.is_err());}
    for chunked in [false, true] {
        *f.reply.lock() = original.clone();
        {
            let mut r = f.reply.lock();
            r.body.resize(65537, b' ');
            r.chunked = chunked;
        }
        assert!(resolver.resolve(id).await.is_err());
    }
    *f.reply.lock() = original.clone();
    f.reply.lock().body.resize(65536, b' ');
    assert!(resolver.resolve(id).await.is_ok());
    *f.reply.lock() = original.clone();
    f.reply
        .lock()
        .headers
        .push(("Content-Encoding".into(), "gzip".into()));
    assert!(resolver.resolve(id).await.is_err());
    *f.reply.lock() = original.clone();
    f.reply.lock().headers = vec![("Content-Type".into(), "text/html".into())];
    assert!(resolver.resolve(id).await.is_err());
    *f.reply.lock() = original.clone();
    f.reply.lock().headers = vec![
        ("Content-Type".into(), "application/json".into()),
        ("Cache-Control".into(), "max-age=9999999".into()),
    ];
    assert!(resolver.resolve(id).await.is_ok());
    let dials = f.net.dials.lock().len();
    *f.net.ips.lock() = vec!["127.0.0.1:443".parse().unwrap()];
    f.clock.store(86399, Ordering::SeqCst);
    assert!(resolver.resolve(id).await.is_ok());
    assert_eq!(f.net.dials.lock().len(), dials);
    f.clock.store(86400, Ordering::SeqCst);
    assert!(resolver.resolve(id).await.is_err());
    assert_eq!(f.net.dials.lock().len(), dials);
    f.close().await;
}
#[tokio::test]
async fn cimd_fetch_deadline_and_certificate_name_fail_closed() {
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "wrong.example").await;
    assert!(f.resolver().resolve(id).await.is_err());
    f.close().await;
    let f = Fixture::new(id, "client.example").await;
    f.reply.lock().delay = true;
    let start = Instant::now();
    let resolver = Arc::new(f.resolver());
    let a = resolver.clone();
    let one = tokio::spawn(async move { a.resolve(id).await });
    let a = resolver.clone();
    let two = tokio::spawn(async move { a.resolve(id).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while f.requests.lock().len() != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(resolver.resolve(id).await.err(), Some(CimdError::Limited));
    assert_eq!(one.await.unwrap().err(), Some(CimdError::Timeout));
    assert_eq!(two.await.unwrap().err(), Some(CimdError::Timeout));
    assert!(start.elapsed() >= Duration::from_secs(5) && start.elapsed() < Duration::from_secs(6));
    f.close().await;
}
async fn tls_call(
    config: Arc<rustls::ClientConfig>,
    address: SocketAddr,
    request: Request<String>,
) -> Response<String> {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    let stream = TcpStream::connect(address).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(config)
        .connect("owner.example".try_into().unwrap(), stream)
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    let (parts, body) = request.into_parts();
    let mut r = Request::from_parts(parts, Full::new(Bytes::from(body)));
    r.headers_mut()
        .insert("connection", "close".parse().unwrap());
    let exchange = async {
        let r = sender.send_request(r).await.unwrap();
        let (p, b) = r.into_parts();
        Response::from_parts(
            p,
            String::from_utf8(b.collect().await.unwrap().to_bytes().to_vec()).unwrap(),
        )
    };
    tokio::pin!(exchange);
    tokio::select! {r=&mut exchange=>r,r=connection=>{r.unwrap();exchange.await}}
}
#[tokio::test]
async fn cimd_fetch_unknown_client_real_https_owner_consent_pkce_token_and_protected_boundary() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://client.example/metadata.json?format=json&secret_fixture=CIMD_QUERY_SENTINEL";
    let f = Fixture::new(id, "client.example").await;
    let (dir, mut app, clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    let device = super::pairing::grant_device(&app, 91);
    let (auth, csrf) = login(&app).await;
    let certificate = rcgen::generate_simple_self_signed(vec!["owner.example".into()]).unwrap();
    let config = client_tls(certificate.cert.der().clone());
    let cert = dir.path().join("owner.pem");
    let key = dir.path().join("owner.key");
    std::fs::write(&cert, certificate.cert.pem()).unwrap();
    std::fs::write(&key, certificate.key_pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let tls = Arc::new(crate::tls::ReloadableTls::load(&cert, &key).unwrap());
    let setup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = public.local_addr().unwrap();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let gateway = tokio::spawn(super::super::transport::serve(
        app.clone(),
        setup,
        public,
        tls,
        rx,
    ));
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("v".repeat(64)));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "native-cimd-state"),
    ] {
        query.append_pair(k, v);
    }
    let authorize_uri = format!("/oauth/authorize?{}", query.finish());
    let response = tls_call(
        config.clone(),
        address,
        req("GET", &authorize_uri, ORIGIN, &auth, &[]),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert!(
        response.body().contains("Unverified")
            && response.body().contains("client.example")
            && response
                .body()
                .contains("&lt;script&gt;self claimed&lt;/script&gt;")
            && !response.body().contains("<script>")
    );
    assert!(response.headers().get("location").is_none());
    let request_id = hidden(response.body(), "request_id");
    let fields = [
        ("csrf", csrf.as_str()),
        ("request_id", request_id.as_str()),
        ("device_id", device.device.device_id.as_str()),
        ("scope", "fs_read"),
        ("decision", "approve"),
    ];
    let response = tls_call(
        config.clone(),
        address,
        req("POST", "/oauth/consent", ORIGIN, &auth, &fields),
    )
    .await;
    assert_eq!(response.status(), 303);
    let callback = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    assert!(callback
        .query_pairs()
        .any(|(k, v)| k == "state" && v == "native-cimd-state"));
    let code = callback
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let verifier = "v".repeat(64);
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", id),
        ("resource", "https://owner.example:8844/mcp"),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("code", code.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    let response = tls_call(
        config.clone(),
        address,
        req("POST", "/oauth/token", ORIGIN, "", &fields),
    )
    .await;
    assert_eq!(response.status(), 200);
    let issued: serde_json::Value = serde_json::from_str(response.body()).unwrap();
    let mut request = req("GET", "/mcp", ORIGIN, "", &[]);
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", issued["access_token"].as_str().unwrap())
            .parse()
            .unwrap(),
    );
    let response = tls_call(config, address, request).await;
    assert_eq!(response.status(), 503);
    assert!(response.body().contains("mcp_not_implemented"));
    assert_eq!(f.net.lookups.load(Ordering::SeqCst), 1);
    stop.send(true).unwrap();
    gateway.await.unwrap().unwrap();
    drop(app);
    // A store/application reopen is not a whole-process restart. CIMD association
    // supports issued credentials but MUST NOT act as a stale metadata cache.
    let mut reopened =
        OwnerApp::open_with_clock(dir.path().join("auth/owner.sqlite3"), ORIGIN, SETUP, clock)
            .unwrap();
    reopened.cimd = Arc::new(f.resolver());
    let mut resource = req("GET", "/mcp", ORIGIN, "", &[]);
    resource.headers_mut().insert(
        "authorization",
        format!("Bearer {}", issued["access_token"].as_str().unwrap())
            .parse()
            .unwrap(),
    );
    assert_eq!(
        reopened
            .route(Context::PublicTls, peer(), resource)
            .await
            .status(),
        503
    );
    let (new_auth, _) = login(&reopened).await;
    *f.net.ips.lock() = vec!["127.0.0.1:443".parse().unwrap()];
    let dials = f.net.dials.lock().len();
    assert_eq!(
        reopened
            .route(
                Context::PublicTls,
                peer(),
                req("GET", &authorize_uri, ORIGIN, &new_auth, &[])
            )
            .await
            .status(),
        400
    );
    assert_eq!(f.net.dials.lock().len(), dials);
    *f.net.ips.lock() = vec!["169.254.169.254:443".parse().unwrap()];
    assert_eq!(
        reopened
            .route(
                Context::PublicTls,
                peer(),
                req("GET", &authorize_uri, ORIGIN, &new_auth, &[])
            )
            .await
            .status(),
        400
    );
    *f.net.ips.lock() = vec!["93.184.216.34:443".parse().unwrap()];
    {
        let mut reply = f.reply.lock();
        reply.status = 302;
        reply
            .headers
            .push(("Location".into(), "https://foreign.example/doc".into()));
    }
    assert_eq!(
        reopened
            .route(
                Context::PublicTls,
                peer(),
                req("GET", &authorize_uri, ORIGIN, &new_auth, &[])
            )
            .await
            .status(),
        400
    );
    {
        let mut reply = f.reply.lock();
        reply.status = 200;
        reply.body.resize(65537, b' ');
    }
    assert_eq!(
        reopened
            .route(
                Context::PublicTls,
                peer(),
                req("GET", &authorize_uri, ORIGIN, &new_auth, &[])
            )
            .await
            .status(),
        400
    );
    f.reply.lock().body = document("https://foreign.example/doc");
    assert_eq!(
        reopened
            .route(
                Context::PublicTls,
                peer(),
                req("GET", &authorize_uri, ORIGIN, &new_auth, &[])
            )
            .await
            .status(),
        400
    );
    drop(reopened);
    let audit_path = dir.path().join("auth/owner-audit.jsonl");
    assert!(audit_path.exists(), "required CIMD result audit is absent");
    assert!(fintether_audit::verify_chain(&audit_path).unwrap().ok);
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    let all_events: Vec<serde_json::Value> = audit
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let events: Vec<_> = all_events
        .iter()
        .filter(|e| e["kind"] == "cimd_fetch_result")
        .collect();
    assert_eq!(events.len(), 6);
    assert_eq!(events[0]["kind"], "cimd_fetch_result");
    assert_eq!(events[0]["payload"]["result"], "accepted");
    for event in &events[1..] {
        assert!(
            matches!(
                event["payload"]["result"].as_str(),
                Some("invalid_metadata") | Some("client_id_mismatch")
            ),
            "unexpected CIMD audit result {:?}",
            event["payload"]["result"]
        );
    }
    assert_eq!(
        events[0]["payload"]["client_id"],
        "https://client.example/metadata.json"
    );
    assert!(events[0]["payload"]["owner"].is_object());
    assert_ne!(
        events[0]["payload"]["request_id"],
        events[1]["payload"]["request_id"]
    );
    assert!(!audit.contains("CIMD_QUERY_SENTINEL") && !audit.contains("self claimed"));
    assert!(
        !audit.contains(issued["access_token"].as_str().unwrap())
            && !audit.contains(issued["refresh_token"].as_str().unwrap())
    );
    f.close().await;
    println!("PASS actual document TLS + gateway HTTPS unknown-client consent/S256/token/authorization503; test-only injected DNS/socket; NOT MCP tools or public Internet compatibility");
}

#[tokio::test]
async fn o5_cimd_private_link_local_redirect_oversize_and_client_id_mismatch_are_rejected_and_audited(
) {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let resolver = f.resolver();
    let original = f.reply.lock().clone();
    for ips in [vec!["10.1.2.3:443"], vec!["169.254.169.254:443"]] {
        *f.net.ips.lock() = ips.into_iter().map(|s| s.parse().unwrap()).collect();
        assert!(
            resolver.resolve(id).await.is_err(),
            "private or link-local IP must be rejected"
        );
    }
    *f.net.ips.lock() = vec!["93.184.216.34:443".parse().unwrap()];
    {
        let mut r = f.reply.lock();
        r.status = 302;
        r.headers
            .push(("Location".into(), "https://foreign.example/doc".into()));
    }
    assert!(
        resolver.resolve(id).await.is_err(),
        "cross-host redirect must be rejected"
    );
    *f.reply.lock() = original.clone();
    f.reply.lock().body.resize(65537, b' ');
    assert!(
        resolver.resolve(id).await.is_err(),
        "document over 64 KiB must be rejected"
    );
    *f.reply.lock() = original.clone();
    f.reply.lock().body = document("https://other.example/metadata.json");
    assert!(
        resolver.resolve(id).await.is_err(),
        "client_id not matching the URL must be rejected"
    );

    *f.reply.lock() = original;
    *f.net.ips.lock() = vec!["169.254.169.254:443".parse().unwrap()];
    let (dir, mut app, _clock) = make();
    std::sync::Arc::get_mut(&mut app).unwrap().cimd = std::sync::Arc::new(f.resolver());
    provision(&app).await;
    let (auth, _) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("v".repeat(64)));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "o5-state"),
    ] {
        query.append_pair(k, v);
    }
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/oauth/authorize?{}", query.finish()),
                ORIGIN,
                &auth,
                &[],
            ),
        )
        .await;
    assert_eq!(
        response.status(),
        400,
        "authorize with link-local CIMD must be rejected"
    );
    let audit = std::fs::read_to_string(dir.path().join("auth/owner-audit.jsonl")).unwrap();
    assert!(
        audit.contains("cimd_fetch_result"),
        "CIMD rejection must be audited"
    );
    f.close().await;
}

#[tokio::test]
async fn o6_cimd_consent_findesk_claim_shows_unverified_host_without_wildcard() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://findesk-spoof.example/metadata.json";
    let f = Fixture::new(id, "findesk-spoof.example").await;
    f.reply.lock().body = findesk_document(id);
    let (_dir, mut app, _clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    let _device = super::pairing::grant_device(&app, 126);
    let (auth, _) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("o6-verifier".repeat(43).as_bytes()));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "o6-state"),
    ] {
        query.append_pair(k, v);
    }
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/oauth/authorize?{}", query.finish()),
                ORIGIN,
                &auth,
                &[],
            ),
        )
        .await;
    assert_eq!(response.status(), 200, "consent page");
    let body = response.body();
    assert!(
        body.contains("findesk-spoof.example"),
        "must show client_id host prominently"
    );
    assert!(
        body.contains("Unverified"),
        "CIMD must be marked unverified"
    );
    assert!(
        body.contains("not first-party"),
        "must not render a first-party badge"
    );
    for badge_needle in [
        "class=\"badge",
        "class='badge",
        "first-party-badge",
        "verified-badge",
        "first_party",
        "FinDesk verified",
    ] {
        assert!(
            !body.contains(badge_needle),
            "first-party badge markup must be absent, found {badge_needle}"
        );
    }
    assert!(
        !body.contains("value=\"*\"")
            && !body.contains("value='*'")
            && !body.contains(">*</option>"),
        "wildcard scope must not be offered"
    );
    assert_eq!(response.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(response.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
    f.close().await;
}

#[tokio::test]
async fn authorize_cimd_errors_return_safe_html_without_reflection() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let (dir, mut app, _clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    let (auth, _) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("v".repeat(64).as_bytes()));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "err-state"),
    ] {
        query.append_pair(k, v);
    }
    let uri = format!("/oauth/authorize?{}", query.finish());

    *f.net.ips.lock() = vec![];
    let dns = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(dns.status(), 400);
    let dns_body = dns.body();
    assert!(dns_body.contains("Authorization refused"));
    assert!(!dns_body.contains("client.example"));

    *f.net.ips.lock() = vec!["127.0.0.1:443".parse().unwrap()];
    let private = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(private.status(), dns.status());
    assert_eq!(sorted_headers(&private), sorted_headers(&dns));
    assert_eq!(private.body(), dns_body);
    assert!(private.headers().get("location").is_none());

    *f.net.ips.lock() = vec!["93.184.216.34:443".parse().unwrap()];
    f.reply.lock().delay = true;
    let transient = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(transient.status(), 503);
    assert!(transient.body().contains("temporarily unavailable"));
    assert!(!transient.body().contains(id));

    f.reply.lock().delay = false;
    f.reply.lock().status = 503;
    let upstream_5xx = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(upstream_5xx.status(), 503);
    assert_eq!(upstream_5xx.body(), transient.body());

    f.reply.lock().status = 429;
    let upstream_429 = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(upstream_429.status(), 503);

    let audit = std::fs::read_to_string(dir.path().join("auth/owner-audit.jsonl")).unwrap();
    assert!(!audit.contains("err-state"));
    f.close().await;
}

#[tokio::test]
async fn cimd_client_id_mismatch_revokes_only_requested_client() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://client.example/metadata.json";
    let other = "https://other.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let (dir, mut app, _clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    app.pairing_store
        .lock()
        .register_oauth_client(
            &owner,
            ClientRegistration {
                client_id: other.to_string(),
                client_name: "Other".into(),
                redirect_uris: vec!["http://127.0.0.1:2/callback".into()],
            },
        )
        .unwrap();
    let device = super::pairing::grant_device(&app, 203);
    {
        use crate::pairing_store::ConsentDecision;
        let mut other_req = super::pairing::oauth_request();
        other_req.client_id = other.to_string();
        other_req.redirect_uri = "http://127.0.0.1:2/callback".into();
        let mut store = app.pairing_store.lock();
        let pending = store
            .begin_oauth(&owner, "other-oauth-session", other_req, 1000)
            .unwrap();
        store
            .consent_oauth(
                &owner,
                ConsentDecision {
                    session_id: "other-oauth-session".into(),
                    request_id: pending.request_id,
                    decision: "approve".into(),
                    device_id: device.device.device_id.clone(),
                    scope: vec!["fs_read".into()],
                },
                1000,
            )
            .unwrap();
    }
    let other_grant = app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .into_iter()
        .find(|g| g.client_id == other)
        .unwrap()
        .grant_id
        .clone();
    let (auth, csrf) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("v".repeat(64).as_bytes()));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "mismatch"),
    ] {
        query.append_pair(k, v);
    }
    let uri = format!("/oauth/authorize?{}", query.finish());
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    let request_id = hidden(page.body(), "request_id");
    let consent = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/consent",
                ORIGIN,
                &auth,
                &[
                    ("csrf", csrf.as_str()),
                    ("request_id", request_id.as_str()),
                    ("device_id", device.device.device_id.as_str()),
                    ("scope", "fs_read"),
                    ("decision", "approve"),
                ],
            ),
        )
        .await;
    assert_eq!(consent.status(), 303);
    let callback = url::Url::parse(consent.headers()["location"].to_str().unwrap()).unwrap();
    let unredeemed_code = callback
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();
    let verifier = "v".repeat(64);
    let token_fields = [
        ("grant_type", "authorization_code"),
        ("client_id", id),
        ("resource", "https://owner.example:8844/mcp"),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("code", unredeemed_code.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    let token = app
        .route(
            Context::PublicTls,
            peer(),
            req("POST", "/oauth/token", ORIGIN, "", &token_fields),
        )
        .await;
    assert_eq!(token.status(), 200);
    let issued: serde_json::Value = serde_json::from_str(token.body()).unwrap();
    let access = issued["access_token"].as_str().unwrap().to_string();
    let refresh = issued["refresh_token"].as_str().unwrap().to_string();
    assert!(app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .iter()
        .any(|g| g.client_id == id && g.revoked_at.is_none()));

    let page2 = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(page2.status(), 200);
    let request_id2 = hidden(page2.body(), "request_id");
    let consent2 = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/consent",
                ORIGIN,
                &auth,
                &[
                    ("csrf", csrf.as_str()),
                    ("request_id", request_id2.as_str()),
                    ("device_id", device.device.device_id.as_str()),
                    ("scope", "fs_read"),
                    ("decision", "approve"),
                ],
            ),
        )
        .await;
    assert_eq!(consent2.status(), 303);
    let unredeemed_code2 = url::Url::parse(consent2.headers()["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();

    let mut mcp = req("GET", "/mcp", ORIGIN, "", &[]);
    mcp.headers_mut()
        .insert("authorization", format!("Bearer {access}").parse().unwrap());
    assert_ne!(
        app.route(Context::PublicTls, peer(), mcp.clone())
            .await
            .status(),
        401,
        "issued access must work before mismatch"
    );

    f.reply.lock().body = document("https://foreign.example/doc");
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await
        .status(),
        400
    );
    assert!(
        !app.pairing_store
            .lock()
            .list_grants(&owner)
            .unwrap()
            .iter()
            .any(|g| g.client_id == id && g.revoked_at.is_none()),
        "mismatch must revoke existing grants for the requested client id"
    );
    assert!(
        app.pairing_store
            .lock()
            .list_grants(&owner)
            .unwrap()
            .iter()
            .any(|g| g.grant_id == other_grant && g.revoked_at.is_none()),
        "other client's grants must remain active"
    );
    assert_eq!(
        app.route(Context::PublicTls, peer(), mcp).await.status(),
        401,
        "/mcp must refuse revoked access token"
    );
    let bad_code_fields = [
        ("grant_type", "authorization_code"),
        ("client_id", id),
        ("resource", "https://owner.example:8844/mcp"),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("code", unredeemed_code2.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("POST", "/oauth/token", ORIGIN, "", &bad_code_fields),
        )
        .await
        .status(),
        400,
        "unredeemed authorization codes must be deleted on mismatch"
    );
    let refresh_fields = [
        ("grant_type", "refresh_token"),
        ("client_id", id),
        ("resource", "https://owner.example:8844/mcp"),
        ("refresh_token", refresh.as_str()),
    ];
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("POST", "/oauth/token", ORIGIN, "", &refresh_fields),
        )
        .await
        .status(),
        400,
        "refresh must fail after mismatch revocation"
    );
    assert!(
        app.pairing_store
            .lock()
            .has_registered_oauth_client(&owner, other)
            .unwrap(),
        "other pre-registered clients must remain registered"
    );
    let audit = std::fs::read_to_string(dir.path().join("auth/owner-audit.jsonl")).unwrap();
    assert!(audit.contains("cimd_client_id_mismatch"));
    assert!(audit.contains("\"pending_deleted\""));
    f.close().await;
}

#[tokio::test]
async fn cimd_client_id_mismatch_stale_pending_consent_cannot_approve() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let (_dir, mut app, _clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    let device = super::pairing::grant_device(&app, 206);
    let (auth, csrf) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("v".repeat(64).as_bytes()));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "stale-consent"),
    ] {
        query.append_pair(k, v);
    }
    let uri = format!("/oauth/authorize?{}", query.finish());
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    let request_id = hidden(page.body(), "request_id");
    f.reply.lock().body = document("https://foreign.example/doc");
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await
        .status(),
        400
    );
    let approve = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "POST",
                "/oauth/consent",
                ORIGIN,
                &auth,
                &[
                    ("csrf", csrf.as_str()),
                    ("request_id", request_id.as_str()),
                    ("device_id", device.device.device_id.as_str()),
                    ("scope", "fs_read"),
                    ("decision", "approve"),
                ],
            ),
        )
        .await;
    assert_eq!(
        approve.status(),
        403,
        "stale pending consent must not approve"
    );
    f.close().await;
}

#[tokio::test]
async fn cimd_non_mismatch_failures_do_not_revoke_grants() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let (_dir, mut app, _clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    let owner = app.state.lock().owner.clone().unwrap();
    let device = super::pairing::grant_device(&app, 207);
    let (auth, csrf) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("v".repeat(64).as_bytes()));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "no-revoke"),
    ] {
        query.append_pair(k, v);
    }
    let uri = format!("/oauth/authorize?{}", query.finish());
    let page = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(page.status(), 200);
    let request_id = hidden(page.body(), "request_id");
    app.route(
        Context::PublicTls,
        peer(),
        req(
            "POST",
            "/oauth/consent",
            ORIGIN,
            &auth,
            &[
                ("csrf", csrf.as_str()),
                ("request_id", request_id.as_str()),
                ("device_id", device.device.device_id.as_str()),
                ("scope", "fs_read"),
                ("decision", "approve"),
            ],
        ),
    )
    .await;
    let grant_id = app
        .pairing_store
        .lock()
        .list_grants(&owner)
        .unwrap()
        .into_iter()
        .find(|g| g.client_id == id)
        .unwrap()
        .grant_id
        .clone();

    *f.net.ips.lock() = vec![];
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await
        .status(),
        400
    );
    assert_active_grant(&app, &grant_id);

    *f.net.ips.lock() = vec!["93.184.216.34:443".parse().unwrap()];
    f.reply.lock().delay = true;
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await
        .status(),
        503
    );
    f.reply.lock().delay = false;
    assert_active_grant(&app, &grant_id);

    f.reply.lock().status = 404;
    f.reply.lock().body = b"not found".to_vec();
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await
        .status(),
        400
    );
    assert_active_grant(&app, &grant_id);

    f.reply.lock().status = 200;
    f.reply.lock().body = serde_json::to_vec(&serde_json::json!({
        "client_id": id,
        "client_name": "Bad Redirect",
        "redirect_uris": ["https://evil.example/callback"],
    }))
    .unwrap();
    assert_eq!(
        app.route(
            Context::PublicTls,
            peer(),
            req("GET", &uri, ORIGIN, &auth, &[]),
        )
        .await
        .status(),
        400
    );
    assert_active_grant(&app, &grant_id);
    f.close().await;
}

fn assert_active_grant(app: &OwnerApp, grant_id: &str) {
    let owner = app.state.lock().owner.clone().unwrap();
    assert!(
        app.pairing_store
            .lock()
            .list_grants(&owner)
            .unwrap()
            .iter()
            .any(|g| g.grant_id == grant_id && g.revoked_at.is_none()),
        "grant {grant_id} must stay active across non-mismatch CIMD failures"
    );
}

#[tokio::test]
async fn token_exchange_never_refetches_cimd_metadata() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://client.example/metadata.json";
    let f = Fixture::new(id, "client.example").await;
    let (_dir, mut app, _clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    super::pairing::grant_device(&app, 204);
    let (auth, _) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("v".repeat(64).as_bytes()));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "tok"),
    ] {
        query.append_pair(k, v);
    }
    let authorize_uri = format!("/oauth/authorize?{}", query.finish());
    let authorize = app
        .route(
            Context::PublicTls,
            peer(),
            req("GET", &authorize_uri, ORIGIN, &auth, &[]),
        )
        .await;
    assert_eq!(authorize.status(), 200);
    let lookups_after_authorize = f.net.lookups.load(Ordering::SeqCst);
    let verifier = "v".repeat(64);
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", id),
        ("resource", "https://owner.example:8844/mcp"),
        ("redirect_uri", "http://127.0.0.1:23456/callback"),
        ("code", "deadbeef"),
        ("code_verifier", verifier.as_str()),
    ];
    let token = app
        .route(
            Context::PublicTls,
            peer(),
            req("POST", "/oauth/token", ORIGIN, "", &fields),
        )
        .await;
    assert_eq!(token.status(), 400);
    assert_eq!(
        f.net.lookups.load(Ordering::SeqCst),
        lookups_after_authorize
    );
    f.close().await;
}

/// Derived from openai/codex `codex-rs/rmcp-client/src/oauth_client_registration.rs`.
#[tokio::test]
async fn codex_default_cimd_authorize_query_is_accepted() {
    use base64::Engine;
    use sha2::Digest;
    let id = "https://chatgpt.com/oauth/codex/client.json";
    let f = Fixture::new(id, "chatgpt.com").await;
    f.reply.lock().body = serde_json::to_vec(&serde_json::json!({
        "client_id": id,
        "client_name": "Codex",
        "redirect_uris": ["http://127.0.0.1:43123/callback"],
    }))
    .unwrap();
    let (_dir, mut app, _clock) = make();
    Arc::get_mut(&mut app).unwrap().cimd = Arc::new(f.resolver());
    provision(&app).await;
    super::pairing::grant_device(&app, 205);
    let (auth, _) = login(&app).await;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("codex-verifier".repeat(43).as_bytes()));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", id),
        ("redirect_uri", "http://127.0.0.1:43123/callback"),
        ("resource", "https://owner.example:8844/mcp"),
        ("scope", "fintether.device"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "codex-default"),
        ("unknown_mcp_param", "ignored"),
    ] {
        query.append_pair(k, v);
    }
    let response = app
        .route(
            Context::PublicTls,
            peer(),
            req(
                "GET",
                &format!("/oauth/authorize?{}", query.finish()),
                ORIGIN,
                &auth,
                &[],
            ),
        )
        .await;
    assert_eq!(response.status(), 200, "Codex-derived authorize query");
    assert!(response.body().contains("Authorize this client"));
    f.close().await;
}
