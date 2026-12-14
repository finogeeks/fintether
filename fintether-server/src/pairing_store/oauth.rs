//! Durable OAuth public-client authorization; all secrets are random handles,
//! domain-hashed at rest. This is NOT a JWT/ID-token/owner credential verifier.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
const HOUR: i64 = 3_600_000;
const WEEK: i64 = 604_800_000;
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientRegistration {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeRequest {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub resource: String,
    pub scope: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
}
pub struct ConsentDecision {
    pub session_id: String,
    pub request_id: String,
    pub decision: String,
    pub device_id: String,
    pub scope: Vec<String>,
}
pub enum TokenRequest {
    Code {
        client_id: String,
        redirect_uri: String,
        resource: String,
        code: String,
        verifier: String,
    },
    Refresh {
        client_id: String,
        resource: String,
        refresh_token: String,
    },
}
pub struct ConsentPage {
    pub request_id: String,
    pub client: ClientRegistration,
    pub unverified: bool,
    /// Redirect URI already validated for this pending request.
    pub redirect_uri: String,
}
#[derive(Deserialize, Serialize)]
struct Pending {
    owner: Principal,
    session_hash: String,
    request: AuthorizeRequest,
    #[serde(default)]
    cimd_snapshot: Option<ClientRegistration>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TokenRole {
    McpAgent,
}
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct DefaultTokenBinding {
    pub device_id: String,
    pub public_key_hex: String,
    pub gateway_signing_key_id: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    #[serde(default)]
    default_binding: Option<DefaultTokenBinding>,
    role: TokenRole,
    iss: String,
    aud: String,
    owner: Principal,
    client_id: String,
    grant_id: String,
    device_ids: Vec<String>,
    scope: Vec<String>,
    exp: i64,
}
/// Validated for one immediate HTTP request, never a bearer/owner capability.
/// Construction stays private to the durable token+family+grant transaction.
pub(crate) struct McpAuthorization {
    claims: Claims,
    device: PairedDevice,
}
impl McpAuthorization {
    pub(crate) fn authorizes_environment(&self, c: &fintether_protocol::environment::Call) -> bool {
        c.binding.owner == self.claims.owner
            && c.binding.device_id == self.device.device_id
            && c.binding.client_id == self.claims.client_id
            && c.binding.grant_id == self.claims.grant_id
            && c.operation.valid()
            && self.claims.scope.iter().any(|s| s == c.operation.scope())
    }
    pub(crate) fn authorizes_file(&self, c: &fintether_protocol::owner_read::ReadCall) -> bool {
        c.device_id == self.device.device_id
            && c.client_id == self.claims.client_id
            && c.grant_id == self.claims.grant_id
            && (c.valid_file_operation() || c.valid_declared_operation())
            && self.claims.scope.iter().any(|v| v == &c.tool)
    }

    pub(crate) fn owner(&self) -> &Principal {
        &self.claims.owner
    }
    pub(crate) fn client_id(&self) -> &str {
        &self.claims.client_id
    }
    pub(crate) fn grant_id(&self) -> &str {
        &self.claims.grant_id
    }
    pub(crate) fn device(&self) -> &PairedDevice {
        &self.device
    }
    pub(crate) fn scopes(&self) -> &[String] {
        &self.claims.scope
    }
    /// Access-token expiry in Unix seconds. The grant can still be revoked earlier.
    pub(crate) fn token_exp(&self) -> i64 {
        self.claims.exp
    }
}
#[derive(Deserialize, Serialize)]
struct Code {
    request: AuthorizeRequest,
    claims: Claims,
}
#[derive(Serialize)]
pub struct TokenPair {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub refresh_token: String,
    pub scope: &'static str,
}
pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("CREATE TABLE IF NOT EXISTS oauth_clients(client_id TEXT PRIMARY KEY,owner TEXT NOT NULL,metadata TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS oauth_cimd_clients(owner TEXT NOT NULL,client_id TEXT NOT NULL,metadata TEXT NOT NULL,PRIMARY KEY(owner,client_id));
    CREATE TABLE IF NOT EXISTS oauth_pending(id_hash TEXT PRIMARY KEY,payload TEXT NOT NULL,expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS oauth_codes(code_hash TEXT PRIMARY KEY,payload TEXT NOT NULL,expires INTEGER NOT NULL,family TEXT);
    CREATE TABLE IF NOT EXISTS oauth_families(id TEXT PRIMARY KEY,grant_id TEXT NOT NULL,client_id TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS oauth_access(token_hash TEXT PRIMARY KEY,family TEXT NOT NULL,claims TEXT NOT NULL,expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS oauth_refresh(token_hash TEXT PRIMARY KEY,family TEXT NOT NULL,claims TEXT NOT NULL,used INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS oauth_events(sequence INTEGER PRIMARY KEY,kind TEXT NOT NULL,grant_id TEXT NOT NULL,at INTEGER NOT NULL);")?;
    Ok(())
}
fn hash(kind: &str, raw: &str) -> String {
    hex::encode(Sha256::digest(
        format!("fintether.oauth.{kind}.v1|{raw}").as_bytes(),
    ))
}
fn secret() -> String {
    let mut b = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}
fn encode<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|_| PairingError::Storage)
}
fn decode<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|_| PairingError::Storage)
}
fn registered_client(c: &Connection, owner: &Principal, id: &str) -> Result<ClientRegistration> {
    let data: Option<String> = c
        .query_row(
            "SELECT metadata FROM oauth_clients WHERE client_id=?1 AND owner=?2",
            params![id, owner_json(owner)?],
            |r| r.get(0),
        )
        .optional()?;
    decode(&data.ok_or(PairingError::Denied)?)
}
fn client(c: &Connection, owner: &Principal, id: &str) -> Result<ClientRegistration> {
    match registered_client(c, owner, id) {
        Ok(c) => Ok(c),
        Err(PairingError::Denied) => {
            let data: Option<String> = c
                .query_row(
                    "SELECT metadata FROM oauth_cimd_clients WHERE owner=?1 AND client_id=?2",
                    params![owner_json(owner)?, id],
                    |r| r.get(0),
                )
                .optional()?;
            decode(&data.ok_or(PairingError::Denied)?)
        }
        Err(e) => Err(e),
    }
}
pub(crate) fn validate_redirect(s: &str) -> Result<()> {
    redirect_url(s).map(|_| ())
}
fn redirect_url(s: &str) -> Result<url::Url> {
    let u = url::Url::parse(s).map_err(|_| PairingError::Invalid)?;
    let loopback = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        _ => false,
    };
    if s.len() > 2048
        || !s.is_ascii()
        || !s.bytes().all(|b| b.is_ascii_graphic())
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || !(u.scheme() == "https" || (u.scheme() == "http" && loopback && u.as_str() == s))
        || u.query_pairs()
            .any(|(k, _)| matches!(k.as_ref(), "code" | "state" | "iss" | "error"))
    {
        return Err(PairingError::Invalid);
    }
    Ok(u)
}
fn matches_redirect(registered: &str, requested: &str) -> bool {
    let (Ok(mut a), Ok(mut b)) = (redirect_url(registered), redirect_url(requested)) else {
        return false;
    };
    if a.scheme() == "https" {
        return registered == requested;
    }
    if a.set_port(None).is_err() || b.set_port(None).is_err() {
        return false;
    }
    a.as_str() == b.as_str()
}
fn valid_request(
    c: &Connection,
    owner: &Principal,
    origin: &str,
    r: &AuthorizeRequest,
) -> Result<ClientRegistration> {
    let registration = registered_client(c, owner, &r.client_id)?;
    validate_request(origin, r, &registration)?;
    Ok(registration)
}
fn validate_request(
    origin: &str,
    r: &AuthorizeRequest,
    registration: &ClientRegistration,
) -> Result<()> {
    if r.response_type != "code"
        || r.scope != "fintether.device"
        || r.resource != format!("{origin}/mcp")
        || r.code_challenge_method != "S256"
        || r.code_challenge.len() != 43
        || URL_SAFE_NO_PAD
            .decode(&r.code_challenge)
            .map_or(true, |v| v.len() != 32)
        || r.state.is_empty()
        || r.state.len() > 256
        || !r.state.bytes().all(|b| b.is_ascii_graphic())
        || !registration
            .redirect_uris
            .iter()
            .any(|u| matches_redirect(u, &r.redirect_uri))
    {
        return Err(PairingError::Invalid);
    }
    Ok(())
}
fn live(c: &Connection, owner: &Principal, origin: &str, claims: &Claims, now: i64) -> Result<()> {
    if &claims.owner != owner || claims.iss != origin || claims.aud != format!("{origin}/mcp") {
        return Err(PairingError::Denied);
    }
    let grant = grants::read(c, &claims.grant_id, owner)?;
    if grant.revoked_at.is_some()
        || grant.expired_at(now)
        || grant.client_id != claims.client_id
        || grant.device_ids != claims.device_ids
        || grant.scope != claims.scope
        || claims.device_ids.len() != 1
    {
        return Err(PairingError::Denied);
    }
    if grant.grant_kind == "current_device_default" && claims.default_binding.is_none() {
        return Err(PairingError::Denied);
    }
    if let Some(binding) = &claims.default_binding {
        let device = read_device(c, &binding.device_id)?.ok_or(PairingError::Denied)?;
        let valid:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM device_defaults WHERE owner=?1 AND client_id=?2 AND device_id=?3 AND grant_id=?4 AND disabled=0)",params![owner_json(owner)?,claims.client_id,binding.device_id,claims.grant_id],|r|r.get(0))?;
        if !valid
            || claims.device_ids != [binding.device_id.clone()]
            || device.public_key_hex != binding.public_key_hex
            || grant.grant_kind != "current_device_default"
        {
            return Err(PairingError::Denied);
        }
    }
    grants::owned_device(c, owner, &claims.device_ids[0])?;
    client(c, owner, &claims.client_id)?;
    Ok(())
}
fn issue(tx: &Transaction<'_>, family: &str, mut claims: Claims, now: i64) -> Result<TokenPair> {
    let access = secret();
    let refresh = secret();
    claims.exp = (now + HOUR) / 1000;
    tx.execute(
        "INSERT INTO oauth_access VALUES(?1,?2,?3,?4)",
        params![
            hash("access", &access),
            family,
            encode(&claims)?,
            now + HOUR
        ],
    )?;
    tx.execute(
        "INSERT INTO oauth_refresh VALUES(?1,?2,?3,0)",
        params![hash("refresh", &refresh), family, encode(&claims)?],
    )?;
    Ok(TokenPair {
        access_token: access,
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: refresh,
        scope: "fintether.device",
    })
}
fn revoke_family(tx: &Transaction<'_>, family: &str, now: i64, kind: &str) -> Result<()> {
    tx.execute("UPDATE oauth_families SET revoked=1 WHERE grant_id=(SELECT grant_id FROM oauth_families WHERE id=?1)",[family])?;
    tx.execute("INSERT INTO oauth_events(kind,grant_id,at) SELECT ?3,grant_id,?2 FROM oauth_families WHERE id=?1",params![family,now,kind])?;
    Ok(())
}
impl PairingStore {
    /// Explicit operator pre-registration, never DCR or first-party status.
    pub fn register_oauth_client(
        &mut self,
        owner: &Principal,
        registration: ClientRegistration,
    ) -> Result<()> {
        let u = url::Url::parse(&registration.client_id).map_err(|_| PairingError::Invalid)?;
        if u.scheme() != "https"
            || u.path() == "/"
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || registration.client_id.len() > 2048
            || registration.client_name.is_empty()
            || registration.client_name.len() > 64
            || !registration.client_name.chars().all(|c| !c.is_control())
            || registration.redirect_uris.is_empty()
            || registration.redirect_uris.len() > 8
        {
            return Err(PairingError::Invalid);
        }
        for redirect in &registration.redirect_uris {
            redirect_url(redirect)?;
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let data = encode(&registration)?;
        let prior: Option<(String, String)> = tx
            .query_row(
                "SELECT owner,metadata FROM oauth_clients WHERE client_id=?1",
                [&registration.client_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((p, m)) = prior {
            if p != owner_json(owner)? || m != data {
                return Err(PairingError::Conflict);
            }
            return Ok(());
        }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM oauth_clients", [], |r| r.get(0))?;
        if count >= 100 {
            return Err(PairingError::Limited);
        }
        tx.execute(
            "INSERT INTO oauth_clients VALUES(?1,?2,?3)",
            params![registration.client_id, owner_json(owner)?, data],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn default_code_binding(
        &self,
        request: &TokenRequest,
    ) -> Result<Option<DefaultTokenBinding>> {
        let row: Option<String> = match request {
            TokenRequest::Code { code, .. } => self
                .connection
                .query_row(
                    "SELECT payload FROM oauth_codes WHERE code_hash=?1",
                    [hash("code", code)],
                    |r| r.get(0),
                )
                .optional()?,
            TokenRequest::Refresh { refresh_token, .. } => self
                .connection
                .query_row(
                    "SELECT claims FROM oauth_refresh WHERE token_hash=?1",
                    [hash("refresh", refresh_token)],
                    |r| r.get(0),
                )
                .optional()?,
        };
        row.map(|v| match request {
            TokenRequest::Code { .. } => decode::<Code>(&v).map(|c| c.claims.default_binding),
            TokenRequest::Refresh { .. } => decode::<Claims>(&v).map(|c| c.default_binding),
        })
        .transpose()
        .map(Option::flatten)
    }
    pub(crate) fn default_access_binding(
        &self,
        access: &str,
    ) -> Result<Option<DefaultTokenBinding>> {
        let data: Option<String> = self
            .connection
            .query_row(
                "SELECT claims FROM oauth_access WHERE token_hash=?1",
                [hash("access", access)],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|v| decode::<Claims>(&v).map(|c| c.default_binding))
            .transpose()
            .map(Option::flatten)
    }
    /// Called only after a single-use proof receipt from the same fresh owner
    /// session and associated owner app; does not create/select/widen a grant.
    pub(crate) fn broker_default_code(
        &mut self,
        owner: &Principal,
        request: AuthorizeRequest,
        id: &str,
        a: &DefaultAdmission,
        now: i64,
    ) -> Result<String> {
        validate_time(now)?;
        let origin = self.origin.clone();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        valid_request(&tx, owner, &origin, &request)?;
        let redirect = redirect_url(&request.redirect_uri)?;
        if redirect.scheme() != "http"
            || !matches!(redirect.host_str(), Some("127.0.0.1" | "[::1]" | "::1"))
        {
            return Err(PairingError::Denied);
        }
        let grant = grants::read(&tx, id, owner)?;
        let device = read_device(&tx, &a.device_id)?.ok_or(PairingError::Denied)?;
        let binding = DefaultTokenBinding {
            device_id: a.device_id.clone(),
            public_key_hex: a.public_key_hex.clone(),
            gateway_signing_key_id: a.gateway_signing_key_id.clone(),
        };
        let claims = Claims {
            default_binding: Some(binding),
            role: TokenRole::McpAgent,
            iss: origin.clone(),
            aud: format!("{origin}/mcp"),
            owner: owner.clone(),
            client_id: request.client_id.clone(),
            grant_id: grant.grant_id.clone(),
            device_ids: grant.device_ids,
            scope: grant.scope,
            exp: 0,
        };
        live(&tx, owner, &origin, &claims, now)?;
        if &a.owner != owner
            || claims.device_ids != [a.device_id.clone()]
            || device.connection_count
                != i64::try_from(a.connection_count).map_err(|_| PairingError::Denied)?
        {
            return Err(PairingError::Denied);
        }
        let build: String = tx.query_row(
            "SELECT build FROM pairing_session_builds WHERE device_id=?1",
            [&a.device_id],
            |r| r.get(0),
        )?;
        if build != encode(&a.build)? {
            return Err(PairingError::Denied);
        }
        tx.execute("DELETE FROM oauth_codes WHERE expires<=?1", [now])?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM oauth_codes", [], |r| r.get(0))?;
        if count >= 256 {
            return Err(PairingError::Limited);
        }
        let code = secret();
        tx.execute(
            "INSERT INTO oauth_codes VALUES(?1,?2,?3,NULL)",
            params![
                hash("code", &code),
                encode(&Code {
                    request: request.clone(),
                    claims
                })?,
                now + 60_000
            ],
        )?;
        tx.execute(
            "INSERT INTO oauth_events(kind,grant_id,at) VALUES('default_broker_code_issued',?1,?2)",
            params![id, now],
        )?;
        let mut target = url::form_urlencoded::Serializer::new(String::new());
        target
            .append_pair("code", &code)
            .append_pair("state", &request.state)
            .append_pair("iss", &origin);
        tx.commit()?;
        Ok(format!("{}?{}", request.redirect_uri, target.finish()))
    }
    pub fn begin_oauth(
        &mut self,
        owner: &Principal,
        session: &str,
        request: AuthorizeRequest,
        now: i64,
    ) -> Result<ConsentPage> {
        let registration = valid_request(&self.connection, owner, &self.origin, &request)?;
        self.begin_resolved(owner, session, request, now, registration, false)
    }
    pub(crate) fn has_registered_oauth_client(&self, owner: &Principal, id: &str) -> Result<bool> {
        match registered_client(&self.connection, owner, id) {
            Ok(_) => Ok(true),
            Err(PairingError::Denied) => Ok(false),
            Err(e) => Err(e),
        }
    }
    pub(crate) fn begin_cimd_oauth(
        &mut self,
        owner: &Principal,
        session: &str,
        request: AuthorizeRequest,
        now: i64,
        validated: crate::oauth_cimd::ValidatedCimd,
    ) -> Result<ConsentPage> {
        let registration = validated.registration();
        if request.client_id != registration.client_id {
            return Err(PairingError::Invalid);
        }
        validate_request(&self.origin, &request, &registration)?;
        self.begin_resolved(owner, session, request, now, registration, true)
    }
    fn begin_resolved(
        &mut self,
        owner: &Principal,
        session: &str,
        request: AuthorizeRequest,
        now: i64,
        registration: ClientRegistration,
        unverified: bool,
    ) -> Result<ConsentPage> {
        validate_time(now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if unverified {
            let count: i64 =
                tx.query_row("SELECT COUNT(*) FROM oauth_cimd_clients", [], |r| r.get(0))?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM oauth_cimd_clients WHERE owner=?1 AND client_id=?2)",
                params![owner_json(owner)?, registration.client_id],
                |r| r.get(0),
            )?;
            if count >= 1000 && !exists {
                return Err(PairingError::Limited);
            }
            tx.execute("INSERT INTO oauth_cimd_clients VALUES(?1,?2,?3) ON CONFLICT(owner,client_id) DO UPDATE SET metadata=excluded.metadata",params![owner_json(owner)?,registration.client_id,encode(&registration)?])?;
        }
        tx.execute("DELETE FROM oauth_pending WHERE expires<=?1", [now])?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM oauth_pending", [], |r| r.get(0))?;
        if count >= 256 {
            return Err(PairingError::Limited);
        }
        let id = secret();
        let redirect_uri = request.redirect_uri.clone();
        let pending = Pending {
            owner: owner.clone(),
            session_hash: hash("session", session),
            request,
            cimd_snapshot: if unverified {
                Some(registration.clone())
            } else {
                None
            },
        };
        tx.execute(
            "INSERT INTO oauth_pending VALUES(?1,?2,?3)",
            params![hash("pending", &id), encode(&pending)?, now + 300_000],
        )?;
        tx.commit()?;
        Ok(ConsentPage {
            request_id: id,
            client: registration,
            unverified,
            redirect_uri,
        })
    }
    pub fn consent_oauth(
        &mut self,
        owner: &Principal,
        d: ConsentDecision,
        now: i64,
    ) -> Result<String> {
        validate_time(now)?;
        let origin = self.origin.clone();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT payload,expires FROM oauth_pending WHERE id_hash=?1",
                [hash("pending", &d.request_id)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (data, expires) = row.ok_or(PairingError::Denied)?;
        let pending: Pending = decode(&data)?;
        if expires <= now
            || &pending.owner != owner
            || pending.session_hash != hash("session", &d.session_id)
        {
            return Err(PairingError::Denied);
        }
        if let Some(snapshot) = &pending.cimd_snapshot {
            validate_request(&origin, &pending.request, snapshot)?;
        } else {
            valid_request(&tx, owner, &origin, &pending.request)?;
        }

        // Preserve the registered URI's literal spelling; URL reserialization
        // normalizes dot segments, escapes, host case and default ports.
        let mut target = url::form_urlencoded::Serializer::new(String::new());
        if d.decision == "deny" {
            target.append_pair("error", "access_denied");
        } else if d.decision == "approve" {
            let grant = grants::create_in_transaction(
                &tx,
                owner,
                &mut CreateGrant {
                    client_id: pending.request.client_id.clone(),
                    device_ids: vec![d.device_id],
                    scope: d.scope,
                },
                None,
                now,
            )?;
            let claims = Claims {
                default_binding: None,
                role: TokenRole::McpAgent,
                iss: origin.clone(),
                aud: format!("{origin}/mcp"),
                owner: owner.clone(),
                client_id: grant.client_id,
                grant_id: grant.grant_id,
                device_ids: grant.device_ids,
                scope: grant.scope,
                exp: 0,
            };
            tx.execute("DELETE FROM oauth_codes WHERE expires<=?1", [now])?;
            let count: i64 = tx.query_row("SELECT COUNT(*) FROM oauth_codes", [], |r| r.get(0))?;
            if count >= 256 {
                return Err(PairingError::Limited);
            }
            let code = secret();
            let payload = Code {
                request: pending.request.clone(),
                claims,
            };
            tx.execute(
                "INSERT INTO oauth_codes VALUES(?1,?2,?3,NULL)",
                params![hash("code", &code), encode(&payload)?, now + 60_000],
            )?;
            target.append_pair("code", &code);
        } else {
            return Err(PairingError::Invalid);
        }
        target
            .append_pair("state", &pending.request.state)
            .append_pair("iss", &origin);
        tx.execute(
            "DELETE FROM oauth_pending WHERE id_hash=?1",
            [hash("pending", &d.request_id)],
        )?;
        tx.commit()?;
        Ok(format!(
            "{}{}{}",
            pending.request.redirect_uri,
            if pending.request.redirect_uri.contains('?') {
                "&"
            } else {
                "?"
            },
            target.finish()
        ))
    }
    pub fn token_oauth(
        &mut self,
        owner: &Principal,
        request: TokenRequest,
        now: i64,
    ) -> Result<TokenPair> {
        validate_time(now)?;
        let origin = self.origin.clone();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        match request {
            TokenRequest::Code {
                client_id,
                redirect_uri,
                resource,
                code,
                verifier,
            } => {
                if verifier.len() < 43
                    || verifier.len() > 128
                    || !verifier
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                {
                    return Err(PairingError::Denied);
                }
                let row: Option<(String, i64, Option<String>)> = tx
                    .query_row(
                        "SELECT payload,expires,family FROM oauth_codes WHERE code_hash=?1",
                        [hash("code", &code)],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let (data, expires, family) = row.ok_or(PairingError::Denied)?;
                let code_data: Code = decode(&data)?;
                let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                use subtle::ConstantTimeEq;
                if expires <= now
                    || client_id != code_data.request.client_id
                    || redirect_uri != code_data.request.redirect_uri
                    || resource != code_data.request.resource
                    || !bool::from(
                        challenge
                            .as_bytes()
                            .ct_eq(code_data.request.code_challenge.as_bytes()),
                    )
                {
                    return Err(PairingError::Denied);
                }
                live(&tx, owner, &origin, &code_data.claims, now)?;
                if let Some(f) = family {
                    revoke_family(&tx, &f, now, "code_reuse_detected")?;
                    tx.commit()?;
                    return Err(PairingError::Denied);
                }
                // Retain used refresh handles until their family is wholly expired,
                // otherwise replay detection would become a silent lookup miss.
                tx.execute("DELETE FROM oauth_access WHERE expires<=?1", [now])?;
                tx.execute("DELETE FROM oauth_refresh WHERE family IN(SELECT id FROM oauth_families WHERE expires+3600000<=?1)",[now])?;
                tx.execute(
                    "DELETE FROM oauth_families WHERE expires+3600000<=?1",
                    [now],
                )?;
                let count: i64 =
                    tx.query_row("SELECT COUNT(*) FROM oauth_families", [], |r| r.get(0))?;
                if count >= 256 {
                    return Err(PairingError::Limited);
                }
                let family = secret();
                tx.execute(
                    "INSERT INTO oauth_families VALUES(?1,?2,?3,?4,0)",
                    params![family, code_data.claims.grant_id, client_id, now + WEEK],
                )?;
                let pair = issue(&tx, &family, code_data.claims, now)?;
                tx.execute(
                    "UPDATE oauth_codes SET family=?2 WHERE code_hash=?1",
                    params![hash("code", &code), family],
                )?;
                tx.commit()?;
                Ok(pair)
            }
            TokenRequest::Refresh {
                client_id,
                resource,
                refresh_token,
            } => {
                let row:Option<(String,String,bool,i64,bool)>=tx.query_row("SELECT r.family,r.claims,r.used,f.expires,f.revoked FROM oauth_refresh r JOIN oauth_families f ON f.id=r.family WHERE r.token_hash=?1",[hash("refresh",&refresh_token)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
                let (family, data, used, expires, revoked) = row.ok_or(PairingError::Denied)?;
                let claims: Claims = decode(&data)?;
                if claims.client_id != client_id
                    || claims.aud != resource
                    || expires <= now
                    || revoked
                {
                    return Err(PairingError::Denied);
                }
                live(&tx, owner, &origin, &claims, now)?;
                if used {
                    revoke_family(&tx, &family, now, "refresh_reuse_detected")?;
                    tx.commit()?;
                    self.refresh_reuse = Some(super::RefreshReuseAudit {
                        owner: owner.clone(),
                        grant_id: claims.grant_id.clone(),
                        client_id: claims.client_id.clone(),
                    });
                    return Err(PairingError::Denied);
                }
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM oauth_refresh WHERE family=?1",
                    [&family],
                    |r| r.get(0),
                )?;
                if count >= 2048 {
                    return Err(PairingError::Limited);
                }
                tx.execute(
                    "UPDATE oauth_refresh SET used=1 WHERE token_hash=?1",
                    [hash("refresh", &refresh_token)],
                )?;
                let pair = issue(&tx, &family, claims, now)?;
                tx.commit()?;
                Ok(pair)
            }
        }
    }
    pub fn revoke_cimd_client_mismatch(
        &mut self,
        owner: &Principal,
        client_id: &str,
        now: i64,
    ) -> Result<(usize, usize, usize, usize, usize)> {
        validate_time(now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner_json = owner_json(owner)?;
        let grant_ids: Vec<String> = tx
            .prepare(
                "SELECT grant_id FROM agent_grants WHERE owner=?1 AND client_id=?2 AND revoked IS NULL",
            )?
            .query_map(params![owner_json, client_id], |r| r.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let grants = grant_ids.len();
        for id in &grant_ids {
            tx.execute(
                "UPDATE agent_grants SET revoked=?2 WHERE grant_id=?1",
                params![id, now],
            )?;
            tx.execute(
                "INSERT INTO agent_grant_events(kind,grant_id,at) VALUES('grant_revoked',?1,?2)",
                params![id, now],
            )?;
            super::defaults::disable(&tx, id, now)?;
            super::approvals::cancel_grant(&tx, id, now)?;
        }
        let families: usize = tx.execute(
            "UPDATE oauth_families SET revoked=1 WHERE client_id=?1 AND grant_id IN (SELECT grant_id FROM agent_grants WHERE owner=?2 AND client_id=?1)",
            params![client_id, owner_json],
        )?;
        let mut codes = 0usize;
        let rows: Vec<(String, String)> = tx
            .prepare("SELECT code_hash,payload FROM oauth_codes WHERE family IS NULL")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (hash, payload) in rows {
            let Ok(code): Result<Code> = decode(&payload) else {
                continue;
            };
            if code.request.client_id == client_id && code.claims.owner == *owner {
                tx.execute("DELETE FROM oauth_codes WHERE code_hash=?1", [hash])?;
                codes += 1;
            }
        }
        let mut pending = 0usize;
        let pending_rows: Vec<(String, String)> = tx
            .prepare("SELECT id_hash,payload FROM oauth_pending")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id_hash, payload) in pending_rows {
            let Ok(row): Result<Pending> = decode(&payload) else {
                continue;
            };
            if row.owner == *owner && row.request.client_id == client_id {
                tx.execute("DELETE FROM oauth_pending WHERE id_hash=?1", [id_hash])?;
                pending += 1;
            }
        }
        let cimd_clients = tx.execute(
            "DELETE FROM oauth_cimd_clients WHERE owner=?1 AND client_id=?2",
            params![owner_json, client_id],
        )?;
        tx.commit()?;
        Ok((grants, families, codes, pending, cimd_clients))
    }
    pub(crate) fn authorize_mcp(
        &mut self,
        owner: &Principal,
        access: &str,
        now: i64,
    ) -> Result<McpAuthorization> {
        validate_time(now)?;
        if access.len() != 64 || !access.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(PairingError::Denied);
        }
        let tx = self.connection.transaction()?;
        let row:Option<(String,i64,bool)>=tx.query_row("SELECT a.claims,a.expires,f.revoked FROM oauth_access a JOIN oauth_families f ON f.id=a.family WHERE a.token_hash=?1",[hash("access",access)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let (data, expires, revoked) = row.ok_or(PairingError::Denied)?;
        let claims: Claims = decode(&data)?;
        if expires <= now || claims.exp <= now / 1000 || revoked {
            return Err(PairingError::Denied);
        }
        live(&tx, owner, &self.origin, &claims, now)?;
        let device = read_device(&tx, &claims.device_ids[0])?.ok_or(PairingError::Denied)?;
        Ok(McpAuthorization { claims, device })
    }

    /// Read-only MCP access inspection for connection diagnostics (I02).
    pub fn inspect_mcp_access(&self, access: &str, now_ms: i64) -> McpAccessState {
        if access.len() != 64 || !access.bytes().all(|c| c.is_ascii_hexdigit()) {
            return McpAccessState::AccessUnknown;
        }
        let row: Option<(String, i64, bool)> = self
            .connection
            .query_row(
                "SELECT a.claims,a.expires,f.revoked FROM oauth_access a JOIN oauth_families f ON f.id=a.family WHERE a.token_hash=?1",
                [hash("access", access)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((data, expires, family_revoked)) = row else {
            return McpAccessState::AccessUnknown;
        };
        if family_revoked {
            return McpAccessState::FamilyRevoked;
        }
        let claims: Claims = match decode(&data) {
            Ok(c) => c,
            Err(_) => return McpAccessState::AccessUnknown,
        };
        if expires <= now_ms || claims.exp.saturating_mul(1000) <= now_ms {
            return McpAccessState::AccessExpired;
        }
        if claims.iss != self.origin || claims.aud != format!("{}/mcp", self.origin) {
            return McpAccessState::ResourceMismatch;
        }
        let grant = match grants::read(&self.connection, &claims.grant_id, &claims.owner) {
            Ok(g) => g,
            Err(_) => return McpAccessState::GrantRevoked,
        };
        if grant.revoked_at.is_some() || grant.expired_at(now_ms) {
            return McpAccessState::GrantRevoked;
        }
        if grant.client_id != claims.client_id
            || grant.device_ids != claims.device_ids
            || grant.scope != claims.scope
        {
            return McpAccessState::PolicyDenied;
        }
        if live(
            &self.connection,
            &claims.owner,
            &self.origin,
            &claims,
            now_ms,
        )
        .is_err()
        {
            return McpAccessState::PolicyDenied;
        }
        McpAccessState::Valid {
            grant_id: claims.grant_id,
            device_id: claims.device_ids.first().cloned().unwrap_or_default(),
            client_id: claims.client_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAccessState {
    Valid {
        grant_id: String,
        device_id: String,
        client_id: String,
    },
    AccessExpired,
    AccessUnknown,
    GrantRevoked,
    FamilyRevoked,
    ResourceMismatch,
    PolicyDenied,
}

#[cfg(test)]
mod inspect_mcp_tests {
    use super::*;
    fn store() -> PairingStore {
        let temp = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        PairingStore::open(temp.path().join("owner.sqlite3"), "https://gateway.example").unwrap()
    }

    #[test]
    fn inspect_unknown_access_token() {
        let store = store();
        assert_eq!(
            store.inspect_mcp_access(&"a".repeat(64), 1_000_000),
            McpAccessState::AccessUnknown
        );
    }
}

#[cfg(test)]
mod environment_authorization_tests {
    use super::*;
    use fintether_protocol::environment::{Binding, Call, Operation};
    #[test]
    fn environment_authority_requires_new_scope_and_exact_owner_client_grant_device() {
        let owner = Principal {
            tenant_id: "tenant".into(),
            issuer: "local".into(),
            subject: "owner".into(),
        };
        let claims = Claims {
            default_binding: None,
            role: TokenRole::McpAgent,
            iss: "https://gateway.example".into(),
            aud: "https://gateway.example/mcp".into(),
            owner: owner.clone(),
            client_id: "https://client.example/app.json".into(),
            grant_id: "grant".into(),
            device_ids: vec!["device".into()],
            scope: vec!["fs_write".into(), "fs_read".into()],
            exp: 100,
        };
        let device = PairedDevice {
            device_id: "device".into(),
            public_key_hex: "11".repeat(32),
            owner: owner.clone(),
            platform: "linux".into(),
            display_name: "test".into(),
            enrolled_at: 0,
            connection_count: 1,
        };
        let mut auth = McpAuthorization { claims, device };
        let c = Call {
            request_id: uuid::Uuid::new_v4().to_string(),
            binding: Binding {
                owner,
                device_id: "device".into(),
                client_id: auth.claims.client_id.clone(),
                grant_id: "grant".into(),
            },
            operation: Operation::CreateWorkspace {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
            },
            expires_at: 1000,
        };
        assert!(!auth.authorizes_environment(&c));
        auth.claims.scope = vec!["environment_read".into(), "environment_prepare".into()];
        assert!(!auth.authorizes_environment(&c));
        auth.claims.scope = vec![fintether_protocol::environment::PREPARE_SCOPE.into()];
        assert!(auth.authorizes_environment(&c));
        for part in ["owner", "client", "grant", "device"] {
            let mut wrong = c.clone();
            match part {
                "owner" => wrong.binding.owner.subject = "foreign".into(),
                "client" => wrong.binding.client_id = "https://foreign.example/app.json".into(),
                "grant" => wrong.binding.grant_id = "foreign".into(),
                _ => wrong.binding.device_id = "foreign".into(),
            };
            assert!(!auth.authorizes_environment(&wrong));
        }
        let mut read = c;
        read.operation = Operation::Discover {};
        assert!(!auth.authorizes_environment(&read));
        read.operation = Operation::Workspace {
            request: fintether_protocol::workspace::Operation::Inspect {
                workspace_id: "a".repeat(64),
            },
        };
        assert!(!auth.authorizes_environment(&read));
        auth.claims.scope = vec![fintether_protocol::workspace::READ_SCOPE.into()];
        assert!(auth.authorizes_environment(&read));
        read.operation = Operation::Workspace {
            request: fintether_protocol::workspace::Operation::Publish {
                workspace_id: "a".repeat(64),
                base_revision: None,
                files: vec![fintether_protocol::workspace::File {
                    path: "main.js".into(),
                    sha256: "b".repeat(64),
                    size: 1,
                }],
            },
        };
        assert!(!auth.authorizes_environment(&read));
        auth.claims.scope = vec![fintether_protocol::workspace::WRITE_SCOPE.into()];
        assert!(auth.authorizes_environment(&read));
    }

    #[test]
    fn oauth_redirect_allows_loopback_localhost_and_ip_literal_http() {
        for ok in [
            "https://client.example/callback",
            "http://127.0.0.1:23456/callback",
            "http://[::1]:9/path",
            "http://localhost:8765/oauth/callback",
        ] {
            assert!(validate_redirect(ok).is_ok(), "expected ok: {ok}");
        }
        for bad in [
            "http://localhost.evil/callback",
            "http://127.0.0.1.evil/callback",
            "cursor://callback",
            "http://192.168.0.1/cb",
        ] {
            assert!(validate_redirect(bad).is_err(), "expected err: {bad}");
        }
    }
}
