//! CIMD HTTPS client. No proxies, redirects, ambient auth or hostname reconnect.
//! DNS blocking jobs retain admission even if their async caller times out.
use crate::pairing_store::{validate_oauth_redirect, ClientRegistration};
use async_trait::async_trait;
use http_body_util::{BodyExt, Empty};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
};
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CimdError {
    Invalid,
    Network,
    Limited,
    Timeout,
    ClientIdMismatch,
}
type Result<T> = std::result::Result<T, CimdError>;
#[async_trait]
pub(crate) trait CimdNetwork: Send + Sync {
    async fn resolve(
        &self,
        host: String,
        port: u16,
        permit: OwnedSemaphorePermit,
    ) -> Result<(Vec<SocketAddr>, OwnedSemaphorePermit)>;
    async fn connect(&self, address: SocketAddr) -> Result<TcpStream>;
}
struct DirectNetwork;
#[async_trait]
impl CimdNetwork for DirectNetwork {
    async fn resolve(
        &self,
        host: String,
        port: u16,
        permit: OwnedSemaphorePermit,
    ) -> Result<(Vec<SocketAddr>, OwnedSemaphorePermit)> {
        tokio::task::spawn_blocking(move || {
            let addresses = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|_| CimdError::Invalid)?
                .take(17)
                .collect();
            Ok((addresses, permit))
        })
        .await
        .map_err(|_| CimdError::Invalid)?
    }
    async fn connect(&self, address: SocketAddr) -> Result<TcpStream> {
        TcpStream::connect(address)
            .await
            .map_err(|_| CimdError::Network)
    }
}
#[derive(Clone)]
pub(crate) struct ValidatedCimd {
    registration: ClientRegistration,
    cache_hit: bool,
}
impl ValidatedCimd {
    pub(crate) fn cache_hit(&self) -> bool {
        self.cache_hit
    }
    pub(crate) fn registration(&self) -> ClientRegistration {
        self.registration.clone()
    }
}
struct Cached {
    client: ValidatedCimd,
    expires: Instant,
}
pub(crate) struct CimdResolver {
    network: Arc<dyn CimdNetwork>,
    tls: Arc<rustls::ClientConfig>,
    jobs: Arc<Semaphore>,
    cache: Mutex<HashMap<String, Cached>>,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
}
impl CimdResolver {
    pub(crate) fn new() -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("fixed TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Self {
            network: Arc::new(DirectNetwork),
            tls: Arc::new(tls),
            jobs: Arc::new(Semaphore::new(2)),
            cache: Mutex::new(HashMap::new()),
            clock: Arc::new(Instant::now),
        }
    }
    #[cfg(test)]
    pub(crate) fn for_test(
        network: Arc<dyn CimdNetwork>,
        tls: Arc<rustls::ClientConfig>,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            network,
            tls,
            jobs: Arc::new(Semaphore::new(2)),
            cache: Mutex::new(HashMap::new()),
            clock,
        }
    }
    pub(crate) async fn resolve(&self, id: &str) -> Result<ValidatedCimd> {
        let url = client_url(id)?;
        {
            let now = (self.clock)();
            let mut cache = self.cache.lock();
            cache.retain(|_, v| v.expires > now);
            if let Some(c) = cache.get(id) {
                let mut client = c.client.clone();
                client.cache_hit = true;
                return Ok(client);
            }
        }
        let permit = self
            .jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| CimdError::Limited)?;
        let (client, ttl) =
            tokio::time::timeout(Duration::from_secs(5), self.fetch(id, &url, permit))
                .await
                .map_err(|_| CimdError::Timeout)??;
        if ttl > 0 {
            let now = (self.clock)();
            let mut cache = self.cache.lock();
            cache.retain(|_, v| v.expires > now);
            if cache.len() >= 128 {
                if let Some(key) = cache.keys().next().cloned() {
                    cache.remove(&key);
                }
            }
            cache.insert(
                id.into(),
                Cached {
                    client: client.clone(),
                    expires: now + Duration::from_secs(ttl),
                },
            );
        }
        Ok(client)
    }
    async fn fetch(
        &self,
        id: &str,
        url: &url::Url,
        permit: OwnedSemaphorePermit,
    ) -> Result<(ValidatedCimd, u64)> {
        let host = url
            .host_str()
            .ok_or(CimdError::Invalid)?
            .trim_matches(['[', ']'])
            .to_string();
        let port = url.port_or_known_default().ok_or(CimdError::Invalid)?;
        let (addresses, _permit) = self.network.resolve(host.clone(), port, permit).await?;
        if addresses.is_empty()
            || addresses.len() > 16
            || addresses
                .iter()
                .any(|a| !public_ip(a.ip()) || a.port() != port)
        {
            return Err(CimdError::Invalid);
        }
        let mut socket = None;
        for addr in &addresses {
            match self.network.connect(*addr).await {
                Ok(s) => {
                    socket = Some(s);
                    break;
                }
                Err(CimdError::Network) => {}
                Err(e) => return Err(e),
            }
        }
        let socket = socket.ok_or(CimdError::Network)?;
        let server_name =
            rustls::pki_types::ServerName::try_from(host).map_err(|_| CimdError::Invalid)?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(server_name, socket)
            .await
            .map_err(|_| CimdError::Network)?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(16 * 1024)
            .handshake::<_, Empty<Bytes>>(TokioIo::new(tls))
            .await
            .map_err(|_| CimdError::Network)?;
        let raw = id.split_once("://").ok_or(CimdError::Invalid)?.1;
        let offset = raw.find('/').ok_or(CimdError::Invalid)?;
        let path = &raw[offset..];
        let request = Request::builder()
            .method("GET")
            .uri(path)
            .header(
                "host",
                &url[url::Position::BeforeHost..url::Position::AfterPort],
            )
            .header("accept", "application/json")
            .header("connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(|_| CimdError::Invalid)?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| CimdError::Network)?;
            // Direct HTTP200 only. Rejecting ALL redirects also follows the
            // current CIMD draft; never forward anything to a different host.
            let status = response.status();
            if status == 429 || status.is_server_error() {
                return Err(CimdError::Network);
            }
            if status != 200 {
                return Err(CimdError::Invalid);
            }
            let headers = response.headers();
            let ct = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !(ct == "application/json"
                || (ct.starts_with("application/") && ct.ends_with("+json")))
                || headers.get_all("content-type").iter().count() != 1
                || headers
                    .get("content-encoding")
                    .is_some_and(|v| v != "identity")
                || headers.get("content-length").is_some_and(|v| {
                    v.to_str()
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok())
                        .is_none_or(|v| v > 65536)
                })
            {
                return Err(CimdError::Invalid);
            }
            let ttl = cache_ttl(
                headers,
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| CimdError::Network)?
                    .as_secs() as i64,
            );
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|_| CimdError::Network)?;
                if let Ok(data) = frame.into_data() {
                    if bytes.len() + data.len() > 65536 {
                        return Err(CimdError::Invalid);
                    }
                    bytes.extend_from_slice(&data);
                }
            }
            let client = validate_document(id, &bytes)?;
            Ok((client, ttl))
        };
        tokio::pin!(exchange);
        tokio::select! {r=&mut exchange=>r,r=connection=>{r.map_err(|_|CimdError::Network)?;exchange.await}}
    }
}
#[derive(serde::Deserialize)]
struct Document {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default)]
    response_types: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}
fn validate_document(id: &str, bytes: &[u8]) -> Result<ValidatedCimd> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| CimdError::Invalid)?;
    let obj = value.as_object().ok_or(CimdError::Invalid)?;
    if obj.contains_key("client_secret") || obj.contains_key("client_secret_expires_at") {
        return Err(CimdError::Invalid);
    }
    let cid = obj
        .get("client_id")
        .and_then(|v| v.as_str())
        .ok_or(CimdError::Invalid)?;
    if cid != id {
        return Err(CimdError::ClientIdMismatch);
    }
    let d: Document = serde_json::from_value(value).map_err(|_| CimdError::Invalid)?;
    if d.client_name.is_empty()
        || d.client_name.len() > 256
        || d.client_name.chars().any(char::is_control)
        || d.redirect_uris.is_empty()
        || d.token_endpoint_auth_method.is_some_and(|m| m != "none")
        || (!d.grant_types.is_empty() && !d.grant_types.iter().any(|g| g == "authorization_code"))
        || (!d.response_types.is_empty() && !d.response_types.iter().any(|r| r == "code"))
    {
        return Err(CimdError::Invalid);
    }
    for r in &d.redirect_uris {
        validate_oauth_redirect(r).map_err(|_| CimdError::Invalid)?;
    }
    Ok(ValidatedCimd {
        cache_hit: false,
        registration: ClientRegistration {
            client_id: d.client_id,
            client_name: d.client_name,
            redirect_uris: d.redirect_uris,
        },
    })
}
pub(crate) fn looks_like_cimd_client_id(id: &str) -> bool {
    client_url(id).is_ok()
}

fn client_url(id: &str) -> Result<url::Url> {
    if id.len() > 2048
        || !id.is_ascii()
        || !id.bytes().all(|c| c.is_ascii_graphic())
        || id.contains('\\')
    {
        return Err(CimdError::Invalid);
    }
    let (_, raw) = id.split_once("://").ok_or(CimdError::Invalid)?;
    let authority = raw
        .split(['/', '?', '#'])
        .next()
        .ok_or(CimdError::Invalid)?;
    let path = raw
        .find('/')
        .map(|n| raw[n..].split(['?', '#']).next().unwrap_or(""))
        .ok_or(CimdError::Invalid)?;
    if authority.contains('@')
        || path.split('/').any(|s| {
            matches!(
                s.to_ascii_lowercase().replace("%2e", ".").as_str(),
                "." | ".."
            )
        })
    {
        return Err(CimdError::Invalid);
    }
    let mut i = 0;
    let b = id.as_bytes();
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return Err(CimdError::Invalid);
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    let u = url::Url::parse(id).map_err(|_| CimdError::Invalid)?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || u.path() == "/"
        || u.fragment().is_some()
        || u.port_or_known_default() != Some(443)
    {
        return Err(CimdError::Invalid);
    }
    Ok(u)
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let n = u32::from(ip);
            ![
                (0x00000000, 8),
                (0x0a000000, 8),
                (0x64400000, 10),
                (0x7f000000, 8),
                (0xa9fe0000, 16),
                (0xac100000, 12),
                (0xc0000000, 24),
                (0xc0000200, 24),
                (0xc0586300, 24),
                (0xc0a80000, 16),
                (0xc6120000, 15),
                (0xc6336400, 24),
                (0xcb007100, 24),
                (0xe0000000, 3),
            ]
            .iter()
            .any(|(base, bits)| n >> (32 - bits) == base >> (32 - bits))
        }
        IpAddr::V6(ip) => {
            let n = u128::from(ip);
            n >> 125 == 1
                && n >> 105 != 0x100080
                && n >> 96 != 0x20010db8
                && n >> 112 != 0x2002
                && n >> 108 != 0x3fff0
        }
    }
}
fn cache_ttl(headers: &hyper::HeaderMap, now: i64) -> u64 {
    let mut maxage = None;
    for h in headers.get_all("cache-control") {
        let Ok(s) = h.to_str() else { return 0 };
        for part in s.split(',') {
            let part = part.trim().to_ascii_lowercase();
            if matches!(part.as_str(), "no-store" | "no-cache" | "private")
                || part.starts_with("no-cache=")
                || part.starts_with("private=")
            {
                return 0;
            }
            if let Some(v) = part.strip_prefix("max-age=") {
                if maxage.is_some() {
                    return 0;
                }
                let Ok(n) = v.trim_matches('"').parse::<u64>() else {
                    return 0;
                };
                maxage = Some(n);
            }
        }
    }
    if headers.get("vary").is_some_and(|v| v == "*") {
        return 0;
    }
    let age = headers
        .get("age")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let ttl = maxage.unwrap_or_else(|| {
        headers
            .get("expires")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| chrono::DateTime::parse_from_rfc2822(v).ok())
            .map(|d| d.timestamp().saturating_sub(now).max(0) as u64)
            .unwrap_or(0)
    });
    ttl.saturating_sub(age).min(86400)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_address_policy_covers_special_and_transition_ranges() {
        for s in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::a00:1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "2001::1",
            "3fff::1",
        ] {
            assert!(!public_ip(s.parse().unwrap()), "nonpublic address admitted");
        }
        for s in [
            "8.8.8.8",
            "93.184.216.34",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(public_ip(s.parse().unwrap()));
        }
    }
    #[test]
    fn document_grant_types_response_types_and_secrets() {
        let id = "https://client.example/metadata.json";
        for body in [
            serde_json::json!({"client_id":id,"client_name":"X","redirect_uris":["http://127.0.0.1:1/callback"],"grant_types":["authorization_code","refresh_token"]}),
            serde_json::json!({"client_id":id,"client_name":"X","redirect_uris":["http://127.0.0.1:1/callback"]}),
        ] {
            let bytes = serde_json::to_vec(&body).unwrap();
            assert!(validate_document(id, &bytes).is_ok());
        }
        for body in [
            serde_json::json!({"client_id":id,"client_name":"X","redirect_uris":["http://127.0.0.1:1/callback"],"grant_types":["refresh_token"]}),
            serde_json::json!({"client_id":id,"client_name":"X","redirect_uris":["http://127.0.0.1:1/callback"],"response_types":["token"]}),
            serde_json::json!({"client_id":id,"client_name":"X","redirect_uris":["http://127.0.0.1:1/callback"],"client_secret":"x"}),
        ] {
            let bytes = serde_json::to_vec(&body).unwrap();
            assert!(validate_document(id, &bytes).is_err());
        }
        let bytes = serde_json::to_vec(&serde_json::json!({"client_id":"https://other.example/x","client_name":"X","redirect_uris":["http://127.0.0.1:1/callback"]})).unwrap();
        assert_eq!(
            validate_document(id, &bytes).err(),
            Some(CimdError::ClientIdMismatch)
        );
    }
    #[test]
    fn document_accepts_many_loopback_redirect_uris() {
        let id = "https://client.example/metadata.json";
        let redirects: Vec<String> = (0..10)
            .map(|i| {
                if i % 2 == 0 {
                    format!("http://127.0.0.1:{}/oauth/callback", 53000 + i)
                } else {
                    format!("http://localhost:{}/oauth/callback", 53000 + i)
                }
            })
            .collect();
        let body = serde_json::json!({
            "client_id": id,
            "client_name": "Multi-port agent",
            "redirect_uris": redirects,
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        let validated =
            validate_document(id, &bytes).expect("ten loopback redirects should validate");
        assert_eq!(validated.registration.redirect_uris.len(), 10);
    }
    #[tokio::test]
    async fn production_resolver_dns_failure_maps_to_invalid() {
        let resolver = CimdResolver::new();
        assert_eq!(
            resolver
                .resolve("https://0.invalid/metadata.json")
                .await
                .err(),
            Some(CimdError::Invalid)
        );
    }
    #[test]
    fn looks_like_cimd_client_id_matches_https_metadata_urls() {
        assert!(looks_like_cimd_client_id(
            "https://client.example/metadata.json"
        ));
        assert!(!looks_like_cimd_client_id("agent_abc"));
        assert!(!looks_like_cimd_client_id("not-a-url"));
    }
    #[test]
    fn client_url_host_literals_and_non_443_ports_are_refused() {
        assert!(client_url("https://client.example/metadata.json").is_ok());
        assert!(client_url("https://client.example:8443/metadata.json").is_err());
        for id in [
            "https://127.0.0.1/metadata.json",
            "https://[::1]/metadata.json",
            "https://[::ffff:127.0.0.1]/metadata.json",
        ] {
            let url = client_url(id).expect("client_url should parse IP literal hosts");
            let host = url.host().expect("host");
            let ip = match host {
                url::Host::Ipv4(v4) => IpAddr::V4(v4),
                url::Host::Ipv6(v6) => IpAddr::V6(v6),
                url::Host::Domain(_) => panic!("expected IP literal in {id}"),
            };
            assert!(!public_ip(ip), "public_ip must refuse {ip} from {id}");
        }
        for id in [
            "https://2130706433/metadata.json",
            "https://0x7f000001/metadata.json",
            "https://0177.0.0.1/metadata.json",
            "https://client.example./metadata.json",
        ] {
            let url = client_url(id).expect("client_url should accept non-IP host labels");
            assert!(url.host_str().is_some(), "missing host in {id}");
        }
        assert!(!public_ip("127.0.0.1".parse().unwrap()));
        assert!(!public_ip(IpAddr::V4(std::net::Ipv4Addr::from(
            2130706433u32
        ))));
        assert!(!public_ip("127.1.0.0".parse().unwrap()));
        assert!(!public_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!public_ip("::1".parse().unwrap()));
        assert!(!public_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            0o177, 0, 0, 1
        ))));
    }
    #[test]
    fn uri_identity_and_cache_rules_are_exact_and_bounded() {
        for s in [
            "http://client.example/doc",
            "https://client.example/",
            "https://@client.example/doc",
            "https://client.example/a/../doc",
            "https://client.example/%2e%2e/doc",
            "https://client.example/doc#fragment",
            "https://client.example/doc%",
            "https://client.example/do\n c",
        ] {
            assert!(client_url(s).is_err());
        }
        assert!(client_url("https://client.example/doc?format=json").is_ok());
        for (cc, expected) in [
            ("max-age=99999999", 86400),
            ("max-age=30", 30),
            ("no-store,max-age=20", 0),
            ("no-cache,max-age=20", 0),
            ("no-cache=\"client_id\",max-age=20", 0),
            ("private=\"client_name\",max-age=20", 0),
            ("max-age=3,max-age=100", 0),
            ("max-age=broken", 0),
        ] {
            let mut h = hyper::HeaderMap::new();
            h.insert("cache-control", cc.parse().unwrap());
            assert_eq!(cache_ttl(&h, 0), expected);
        }
    }
}
