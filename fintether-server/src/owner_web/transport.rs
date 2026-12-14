use super::{response, Context, OwnerApp, BODY_LIMIT};
use crate::tls::ReloadableTls;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

async fn bind_listener(addr: SocketAddr, flag: &str) -> anyhow::Result<TcpListener> {
    TcpListener::bind(addr).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::AddrInUse {
            anyhow::anyhow!(
                "cannot listen on {addr}: address already in use; pass a different address with {flag} (defaults include 127.0.0.1:8788 for --http-bind and 127.0.0.1:8790 for --owner-setup-bind)"
            )
        } else {
            error.into()
        }
    })
}

/// Loopback by default; production Docker entrypoint may bind `0.0.0.0:8790` with
/// `FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND=1` so host `127.0.0.1:8790:8790` publish works.
pub fn ensure_owner_setup_bind(addr: SocketAddr) -> anyhow::Result<()> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    let container_ok = std::env::var("FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND")
        .ok()
        .is_some_and(|v| v == "1");
    if container_ok && addr.ip().is_unspecified() {
        return Ok(());
    }
    anyhow::bail!("owner setup must bind an explicit loopback address");
}

fn setup_origin_for_bind(requested: SocketAddr, bound: SocketAddr) -> String {
    if requested.ip().is_unspecified()
        && std::env::var("FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND")
            .ok()
            .is_some_and(|v| v == "1")
    {
        return format!("http://127.0.0.1:{}", bound.port());
    }
    format!("http://{bound}")
}

/// Run only the protected owner service. No legacy bearer/admin/device/MCP
/// listener is started. Both listeners and every connection belong to this run.
pub async fn run(
    data_dir: &Path,
    origin: &str,
    setup_bind: SocketAddr,
    public_bind: SocketAddr,
    tls: Arc<ReloadableTls>,
) -> anyhow::Result<()> {
    run_with_operator(data_dir, origin, setup_bind, public_bind, tls, None, None).await
}

/// Same owner listeners as [`run`], with a custom signer and optional extension hooks.
pub async fn run_with_operator(
    data_dir: &Path,
    origin: &str,
    setup_bind: SocketAddr,
    public_bind: SocketAddr,
    tls: Arc<ReloadableTls>,
    signer: Option<Arc<dyn crate::gateway_signer::GatewaySigner>>,
    hooks: Option<Arc<crate::operator_hooks::OperatorHooks>>,
) -> anyhow::Result<()> {
    ensure_owner_setup_bind(setup_bind)?;
    #[cfg(unix)]
    let _console_lock = crate::owner_recovery::lock(data_dir, origin)?;
    let setup = bind_listener(setup_bind, "--owner-setup-bind").await?;
    let public = bind_listener(public_bind, "--http-bind").await?;
    let setup_origin = setup_origin_for_bind(setup_bind, setup.local_addr()?);
    let owner_path = data_dir.join("owner.sqlite3");
    let app = Arc::new(match signer {
        Some(signer) => OwnerApp::open_with_signer(&owner_path, origin, &setup_origin, signer)?,
        None => OwnerApp::open(&owner_path, origin, &setup_origin)?,
    });
    if let Some(hooks) = hooks {
        app.install_operator_hooks(hooks);
    }
    let (_stop, rx) = watch::channel(false);
    tokio::select! {
        result=serve(app,setup,public,tls,rx)=>result,
        result=tokio::signal::ctrl_c()=>{result?;Ok(())},
    }
}
fn validate_setup_listener(listener: &TcpListener) -> anyhow::Result<()> {
    ensure_owner_setup_bind(listener.local_addr()?)?;
    Ok(())
}
pub(super) async fn serve(
    app: Arc<OwnerApp>,
    setup: TcpListener,
    public: TcpListener,
    tls: Arc<ReloadableTls>,
    mut stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    validate_setup_listener(&setup)?;
    let operator = attach_operator(&app).await?;
    let connections = Arc::new(Semaphore::new(32));
    let operator_jobs = Arc::new(Semaphore::new(crate::operator_hooks::HOOK_TASK_LIMIT));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            changed=stop.changed()=>{
                if changed.is_err() || *stop.borrow() {
                    #[cfg(test)]
                    tasks.shutdown().await;
                    return Ok(());
                }
            },
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=setup.accept()=>{
                let (stream,peer)=accepted?;
                if let Ok(permit)=connections.clone().try_acquire_owned(){
                    let app=app.clone();tasks.spawn(async move{let _permit=permit;let _=tokio::time::timeout(Duration::from_secs(120),serve_io(stream,app,Context::Setup,peer)).await;});
                }
            }
            accepted=public.accept()=>{
                let (stream,peer)=accepted?;
                if let Ok(permit)=connections.clone().try_acquire_owned(){
                    let app=app.clone();let tls=tls.clone();tasks.spawn(async move{
                        let _permit=permit;
                        // Never rely on a proxy header or insecure legacy flag.
                        if let Ok(Ok(stream))=tokio::time::timeout(Duration::from_secs(5),tls.accept(stream)).await {
                            serve_io(stream,app,Context::PublicTls,peer).await;
                        }
                    });
                }
            }
            accepted = async {
                match operator.as_ref() {
                    Some((_, listener)) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let (stream, peer) = accepted?;
                if let (Some((plane, _)), Ok(permit)) = (operator.as_ref(), connections.clone().try_acquire_owned()) {
                    let handler = plane.handler();
                    let jobs = operator_jobs.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        super::operator_plane::serve_connection(stream, handler, jobs, peer).await;
                    });
                }
            }
        }
    }
}

async fn attach_operator(
    app: &Arc<OwnerApp>,
) -> anyhow::Result<Option<(crate::operator_hooks::OperatorPlane, TcpListener)>> {
    let hooks = app.hooks.lock().clone();
    let Some(hooks) = hooks else {
        return Ok(None);
    };
    let gateway: Arc<dyn crate::operator_hooks::AttachedGateway> = app.clone();
    hooks.attach_gateway(&gateway);
    let Some(plane) = hooks.operator_plane.clone() else {
        return Ok(None);
    };
    let listener = TcpListener::bind(plane.bind_addr()).await?;
    Ok(Some((plane, listener)))
}
/// Whole-connection deadline for one served connection. When it passes, the
/// in-flight request handling is dropped.
pub(super) const CONNECTION_DEADLINE: Duration = Duration::from_secs(15);

pub(super) async fn serve_io<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: T,
    app: Arc<OwnerApp>,
    context: Context,
    peer: SocketAddr,
) {
    let (upgrade_tx, upgrade_rx) =
        tokio::sync::oneshot::channel::<(bool, hyper::upgrade::OnUpgrade)>();
    let upgrade_tx = Arc::new(parking_lot::Mutex::new(Some(upgrade_tx)));
    let long = Arc::new(AtomicBool::new(false));
    let long_for_conn = long.clone();
    let session_app = app.clone();
    let service = service_fn(move |mut req: Request<Incoming>| {
        let app = app.clone();
        let upgrade_tx = upgrade_tx.clone();
        let long = long_for_conn.clone();
        async move {
            if context == Context::PublicTls && req.uri().path() == "/v1/device/ws" {
                let mut result = match super::device_ws::upgrade(&app, &req) {
                    Ok(reply) => {
                        if let Some(tx) = upgrade_tx.lock().take() {
                            let _ = tx.send((false, hyper::upgrade::on(&mut req)));
                            reply
                        } else {
                            response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Upgrade refused.",
                                "text/plain",
                            )
                        }
                    }
                    Err(status) => response(status, "Upgrade refused.", "text/plain"),
                };
                if result.status() != StatusCode::SWITCHING_PROTOCOLS {
                    result
                        .headers_mut()
                        .insert("connection", "close".parse().unwrap());
                }
                result.headers_mut().insert(
                    "strict-transport-security",
                    "max-age=31536000".parse().unwrap(),
                );
                #[cfg(test)]
                eprintln!(
                    "WSS_BOUNDARY upgrade_response_status={}",
                    result.status().as_u16()
                );
                return Ok::<_, Infallible>(pack(result));
            }
            if context == Context::PublicTls && req.uri().path() == "/v1/standard-device/ws" {
                let mut result = match super::device_ws::upgrade(&app, &req) {
                    Ok(reply) => {
                        if let Some(tx) = upgrade_tx.lock().take() {
                            let _ = tx.send((true, hyper::upgrade::on(&mut req)));
                            reply
                        } else {
                            response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Upgrade refused.",
                                "text/plain",
                            )
                        }
                    }
                    Err(status) => response(status, "Upgrade refused.", "text/plain"),
                };
                if result.status() != StatusCode::SWITCHING_PROTOCOLS {
                    result
                        .headers_mut()
                        .insert("connection", "close".parse().unwrap());
                }
                result.headers_mut().insert(
                    "strict-transport-security",
                    "max-age=31536000".parse().unwrap(),
                );
                return Ok(pack(result));
            }
            let limit = if req.uri().path() == "/mcp"
                || super::standard_access::is_post_path(req.uri().path())
            {
                65_536
            } else {
                BODY_LIMIT
            };
            let (parts, body) = req.into_parts();
            let collected =
                tokio::time::timeout(Duration::from_secs(5), Limited::new(body, limit).collect())
                    .await;
            let mut result: Response<String> = match collected {
                Err(_) => response(
                    StatusCode::REQUEST_TIMEOUT,
                    "Request timed out.",
                    "text/plain",
                ),
                Ok(Err(_)) => {
                    response(StatusCode::PAYLOAD_TOO_LARGE, "Body refused.", "text/plain")
                }
                Ok(Ok(body)) => match String::from_utf8(body.to_bytes().to_vec()) {
                    Err(_) => response(StatusCode::BAD_REQUEST, "Invalid UTF-8.", "text/plain"),
                    Ok(body) => {
                        if context == Context::PublicTls && parts.uri.path() == "/mcp" {
                            if let Some(token) = parts
                                .headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.strip_prefix("Bearer "))
                            {
                                match app.open_mcp_events(&body, token) {
                                    Ok(Some(rx)) => {
                                        long.store(true, Ordering::Relaxed);
                                        return Ok(sse_response(rx));
                                    }
                                    Ok(None) => {}
                                    Err(status) => {
                                        return Ok(pack(response(
                                            status,
                                            "Request refused.",
                                            "text/plain",
                                        )));
                                    }
                                }
                            }
                        }
                        app.route(context, peer, Request::from_parts(parts, body))
                            .await
                    }
                },
            };
            if context == Context::PublicTls {
                result.headers_mut().insert(
                    "strict-transport-security",
                    "max-age=31536000".parse().unwrap(),
                );
            }
            // Ordinary HTTP still closes immediately. Hyper's global
            // keep_alive(false) rewrites Connection: Upgrade on HTTP101.
            result
                .headers_mut()
                .insert("connection", "close".parse().unwrap());
            Ok(pack(result))
        }
    });
    let http = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_headers(32)
        .max_buf_size(8192)
        .keep_alive(true)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    // Drop the connection future before waiting on an upgrade. A normal
    // request never sends one; leaving the future alive would hold the sender
    // and the connection permit forever. An upgrade is already in the oneshot.
    let finished = {
        tokio::pin!(http);
        let started = Instant::now();
        loop {
            let slice = if long.load(Ordering::Relaxed) {
                Duration::from_secs(30)
            } else {
                CONNECTION_DEADLINE
            };
            tokio::select! {
                biased;
                res = &mut http => break Some(res),
                _ = tokio::time::sleep(slice) => {
                    let extend = long.load(Ordering::Relaxed)
                        && started.elapsed() < Duration::from_secs(24 * 3600 + 60);
                    if !extend {
                        break None;
                    }
                }
            }
        }
    };
    if !matches!(finished, Some(Ok(()))) {
        return;
    }
    if let Ok((standard, upgrade)) = upgrade_rx.await {
        if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(5), upgrade).await {
            let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                TokioIo::new(stream),
                tokio_tungstenite::tungstenite::protocol::Role::Server,
                Some(ws_config(standard)),
            )
            .await;
            if standard {
                super::standard_access::session(session_app, ws).await;
            } else {
                super::device_ws::session(session_app, ws).await;
            }
        }
    }
}

/// Device sessions on the Standard path carry streamed output frames, so
/// they get a larger message limit than the legacy device socket.
pub(super) fn ws_config(
    standard: bool,
) -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    let limit = if standard {
        super::standard_access::WS_MESSAGE_LIMIT
    } else {
        16384
    };
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
        write_buffer_size: 8192,
        max_write_buffer_size: limit * 2,
        max_message_size: Some(limit),
        max_frame_size: Some(limit),
        ..Default::default()
    }
}

pub(super) fn pack(
    resp: Response<String>,
) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    let (parts, body) = resp.into_parts();
    Response::from_parts(parts, Full::new(Bytes::from(body)).boxed())
}

fn sse_response(
    rx: tokio::sync::mpsc::UnboundedReceiver<String>,
) -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|line| (Ok::<_, Infallible>(Frame::data(Bytes::from(line))), rx))
    });
    let body = StreamBody::new(stream).boxed();
    Response::builder()
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    async fn exchange<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        mut stream: T,
        request: &str,
    ) -> String {
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read_to_end(&mut bytes),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(bytes).unwrap()
    }
    #[tokio::test]
    async fn bind_refuses_taken_port_with_flag_hint() {
        let _held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken = _held.local_addr().unwrap();
        let err = super::bind_listener(taken, "--http-bind")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains(&taken.to_string()), "{err}");
        assert!(err.contains("--http-bind"), "{err}");
        assert!(err.contains("8788"), "{err}");
    }

    #[tokio::test]
    async fn actual_loopback_and_tls_are_distinct_failclosed_listeners() {
        let dir = tempfile::TempDir::new().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        let tls = Arc::new(crate::tls::ReloadableTls::load(&cert_path, &key_path).unwrap());
        let setup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let setup_addr = setup.local_addr().unwrap();
        let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let public_addr = public.local_addr().unwrap();
        let app = Arc::new(
            OwnerApp::open(
                dir.path().join("auth/owner.sqlite3"),
                &format!("https://localhost:{}", public_addr.port()),
                &format!("http://{setup_addr}"),
            )
            .unwrap(),
        );
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(serve(app, setup, public, tls, rx));
        let request =
            format!("GET /setup HTTP/1.1\r\nHost: {setup_addr}\r\nConnection: close\r\n\r\n");
        let reply = exchange(TcpStream::connect(setup_addr).await.unwrap(), &request).await;
        assert!(reply.starts_with("HTTP/1.1 200"));
        assert!(reply.contains("name=\"challenge\""));
        assert!(!reply.contains("set-cookie:"));
        let spoof=format!("GET /setup HTTP/1.1\r\nHost: {setup_addr}\r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assert!(
            exchange(TcpStream::connect(setup_addr).await.unwrap(), &spoof)
                .await
                .starts_with("HTTP/1.1 403")
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let stream = connector
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(public_addr).await.unwrap(),
            )
            .await
            .unwrap();
        let reply = exchange(
            stream,
            &format!(
                "GET /setup HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
                public_addr.port()
            ),
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 404"));
        assert!(reply.contains("strict-transport-security:"));
        // More requests than the accept slot count. A finished response must
        // release its slot or later handshakes are dropped.
        for _ in 0..40 {
            let reply = exchange(
                TcpStream::connect(setup_addr).await.unwrap(),
                &format!("GET /setup HTTP/1.1\r\nHost: {setup_addr}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        }
        let wildcard = TcpListener::bind("0.0.0.0:0").await.unwrap();
        assert!(validate_setup_listener(&wildcard).is_err());
        stop.send(true).unwrap();
        task.await.unwrap().unwrap();
    }
}
