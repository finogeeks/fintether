//! Directory of agents and the devices bound to them.
//! The allow-list itself stays on the device.

use super::{PairingError, PairingStore, Result};
use base64::Engine;
use fintether_protocol::pairing::pairing_code_hash;
use rand::RngCore;
use rusqlite::{params, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};

pub const BINDING_TTL_MS: i64 = 600_000;
pub const ACCESS_TTL_MS: i64 = 3_600_000;
pub const REFRESH_TTL_MS: i64 = 30 * 24 * 3_600_000;
pub const CODE_TTL_MS: i64 = 120_000;
pub const PENDING_TTL_MS: i64 = 120_000;

/// Stale sign-in rows are kept this long past expiry, then purged.
const SIGNIN_KEEP_MS: i64 = 3_600_000;
const MAX_PENDING_SIGNINS: i64 = 32;
const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StandardClientKind {
    Dcr,
    Cimd,
}

impl StandardClientKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dcr => "dcr",
            Self::Cimd => "cimd",
        }
    }

    fn parse_db(s: &str) -> Option<Self> {
        match s {
            "dcr" => Some(Self::Dcr),
            "cimd" => Some(Self::Cimd),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct StandardClient {
    pub client_id: String,
    pub name: String,
    pub redirects: Vec<String>,
    pub kind: StandardClientKind,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct StandardDevice {
    pub device_id: String,
    pub client_id: String,
    pub display_name: String,
    pub public_key: String,
    pub enrolled_ms: i64,
    pub last_seen_ms: i64,
    pub tools_json: String,
}

/// What the authorization page shows for one agent sign-in request.
pub enum SigninState {
    /// Waiting for an owner to enter `code` on a device.
    Pending { code: String },
    /// Approved on a device; redirect the agent with this authorization code.
    Approved { auth_code: String },
    /// Cancelled on the device, or expired.
    Denied,
    /// The authorization code was already issued.
    Done,
}

/// Whether a code entered on a device was minted by a signed-in agent or
/// shown on its sign-in page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BindKind {
    Bind,
    SignIn,
}

impl BindKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bind => "bind",
            Self::SignIn => "sign_in",
        }
    }
}

pub struct BeginBind {
    pub enrollment_id: String,
    pub client_id: String,
    pub client_name: String,
    pub kind: BindKind,
    pub confirm_by: i64,
}

pub struct SigninClaim {
    pub claim_id: String,
    pub client_id: String,
    pub client_name: String,
    pub devices: usize,
}

#[derive(Clone)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
}

pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS standard_agents(
            client_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            redirects TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'dcr',
            created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS standard_auth_codes(
            code_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            challenge TEXT NOT NULL,
            expires INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS standard_access(
            token_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            expires INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS standard_refresh(
            token_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            expires INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS standard_binding_codes(
            code_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            expires INTEGER NOT NULL,
            consumed INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS standard_bind_pending(
            enrollment_id TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            public_key TEXT NOT NULL,
            display_name TEXT NOT NULL,
            expires INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS standard_signins(
            request_key TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL UNIQUE,
            code TEXT,
            client_id TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            challenge TEXT NOT NULL,
            expires INTEGER NOT NULL,
            status TEXT NOT NULL,
            claim_id TEXT);
         CREATE TABLE IF NOT EXISTS standard_devices(
            device_id TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            public_key TEXT NOT NULL,
            display_name TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            enrolled_ms INTEGER NOT NULL,
            last_seen_ms INTEGER NOT NULL,
            tools_json TEXT NOT NULL);",
    )?;
    migrate_standard_agents_kind(tx)?;
    Ok(())
}

fn migrate_standard_agents_kind(tx: &Transaction<'_>) -> Result<()> {
    let mut has_kind = false;
    let mut stmt = tx.prepare("PRAGMA table_info(standard_agents)")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(1)? == "kind" {
            has_kind = true;
            break;
        }
    }
    if !has_kind {
        tx.execute(
            "ALTER TABLE standard_agents ADD COLUMN kind TEXT NOT NULL DEFAULT 'dcr'",
            [],
        )?;
    }
    Ok(())
}

fn hash_token(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn binding_code() -> String {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    let mut out = String::new();
    for (i, byte) in raw.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[(byte % 32) as usize] as char);
    }
    out
}

pub fn pkce_s256(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

impl PairingStore {
    pub(crate) fn standard_register(
        &mut self,
        name: &str,
        redirects: &[String],
        now_ms: i64,
    ) -> Result<StandardClient> {
        let client_id = format!("agent_{}", &random_token()[..32]);
        let encoded = serde_json::to_string(redirects).map_err(|_| PairingError::Storage)?;
        self.connection.execute(
            "INSERT INTO standard_agents(client_id,name,redirects,kind,created) VALUES(?1,?2,?3,'dcr',?4)",
            params![client_id, name, encoded, now_ms],
        )?;
        Ok(StandardClient {
            client_id,
            name: name.to_string(),
            redirects: redirects.to_vec(),
            kind: StandardClientKind::Dcr,
        })
    }

    pub(crate) fn standard_upsert_cimd(
        &mut self,
        client_id: &str,
        name: &str,
        redirects: &[String],
        now_ms: i64,
    ) -> Result<StandardClient> {
        let encoded = serde_json::to_string(redirects).map_err(|_| PairingError::Storage)?;
        self.connection.execute(
            "INSERT INTO standard_agents(client_id,name,redirects,kind,created) VALUES(?1,?2,?3,'cimd',?4)
             ON CONFLICT(client_id) DO UPDATE SET name=excluded.name,redirects=excluded.redirects,kind='cimd'",
            params![client_id, name, encoded, now_ms],
        )?;
        Ok(StandardClient {
            client_id: client_id.to_string(),
            name: name.to_string(),
            redirects: redirects.to_vec(),
            kind: StandardClientKind::Cimd,
        })
    }

    pub(crate) fn standard_client(&mut self, client_id: &str) -> Result<Option<StandardClient>> {
        let row = self
            .connection
            .query_row(
                "SELECT name,redirects,kind FROM standard_agents WHERE client_id=?1",
                [client_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.and_then(|(name, redirects, kind)| {
            let redirects: Vec<String> = serde_json::from_str(&redirects).ok()?;
            let kind = StandardClientKind::parse_db(&kind).unwrap_or(StandardClientKind::Dcr);
            Some(StandardClient {
                client_id: client_id.to_string(),
                name,
                redirects,
                kind,
            })
        }))
    }

    /// Finds or opens the sign-in for one authorization request. No token is
    /// issued until an owner approves the sign-in on a device.
    pub(crate) fn standard_signin_page(
        &mut self,
        client_id: &str,
        redirect_uri: &str,
        challenge: &str,
        state: &str,
        now_ms: i64,
    ) -> Result<SigninState> {
        let key = hash_token(&format!(
            "{client_id}\n{redirect_uri}\n{challenge}\n{state}"
        ));
        let row: Option<(Option<String>, i64, String)> = self
            .connection
            .query_row(
                "SELECT code,expires,status FROM standard_signins WHERE request_key=?1",
                [&key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((code, expires, status)) = row else {
            self.connection.execute(
                "DELETE FROM standard_signins WHERE expires<?1",
                [now_ms.saturating_sub(SIGNIN_KEEP_MS)],
            )?;
            let live: i64 = self.connection.query_row(
                "SELECT COUNT(*) FROM standard_signins WHERE client_id=?1 AND status='pending' AND expires>=?2",
                params![client_id, now_ms],
                |r| r.get(0),
            )?;
            if live >= MAX_PENDING_SIGNINS {
                return Err(PairingError::Limited);
            }
            let code = binding_code();
            let hashed = pairing_code_hash(&code).map_err(|_| PairingError::Invalid)?;
            self.connection.execute(
                "INSERT INTO standard_signins(request_key,code_hash,code,client_id,redirect_uri,challenge,expires,status)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,'pending')",
                params![key, hashed, code, client_id, redirect_uri, challenge, now_ms.saturating_add(BINDING_TTL_MS)],
            )?;
            return Ok(SigninState::Pending { code });
        };
        match status.as_str() {
            "approved" => {
                let changed = self.connection.execute(
                    "UPDATE standard_signins SET status='done' WHERE request_key=?1 AND status='approved'",
                    [&key],
                )?;
                if changed != 1 {
                    return Ok(SigninState::Done);
                }
                let auth_code =
                    self.standard_issue_auth_code(client_id, redirect_uri, challenge, now_ms)?;
                Ok(SigninState::Approved { auth_code })
            }
            "done" => Ok(SigninState::Done),
            "denied" => Ok(SigninState::Denied),
            _ if expires < now_ms => Ok(SigninState::Denied),
            "pending" => Ok(SigninState::Pending {
                code: code.unwrap_or_default(),
            }),
            _ => Ok(SigninState::Pending {
                code: String::new(),
            }),
        }
    }

    fn standard_device_count(&mut self, client_id: &str) -> Result<usize> {
        let n: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM standard_devices WHERE client_id=?1",
            [client_id],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    fn standard_client_name(&mut self, client_id: &str) -> Result<String> {
        Ok(self
            .standard_client(client_id)?
            .map(|c| c.name)
            .unwrap_or_default())
    }

    /// Claims a pending sign-in by its code. Returns `None` when the code is
    /// not a live sign-in code.
    fn standard_claim_signin(
        &mut self,
        code_hash: &str,
        claim_id: &str,
        now_ms: i64,
    ) -> Result<Option<String>> {
        let client: Option<String> = self
            .connection
            .query_row(
                "SELECT client_id FROM standard_signins WHERE code_hash=?1 AND status='pending' AND expires>=?2",
                params![code_hash, now_ms],
                |r| r.get(0),
            )
            .optional()?;
        let Some(client_id) = client else {
            return Ok(None);
        };
        let changed = self.connection.execute(
            "UPDATE standard_signins SET status='claimed',claim_id=?1,code=NULL WHERE code_hash=?2 AND status='pending'",
            params![claim_id, code_hash],
        )?;
        Ok((changed == 1).then_some(client_id))
    }

    /// Step one of approving a sign-in from a device already bound to that
    /// agent. Gives a new session access to every device of the agent.
    pub(crate) fn standard_signin_inspect(
        &mut self,
        device_token: &str,
        code: &str,
        now_ms: i64,
    ) -> Result<SigninClaim> {
        let device = self
            .standard_device_for_token(device_token, now_ms)?
            .ok_or(PairingError::Invalid)?;
        let hashed = pairing_code_hash(code).map_err(|_| PairingError::Invalid)?;
        let owner: Option<String> = self
            .connection
            .query_row(
                "SELECT client_id FROM standard_signins WHERE code_hash=?1",
                [&hashed],
                |r| r.get(0),
            )
            .optional()?;
        if owner.as_deref() != Some(device.client_id.as_str()) {
            return Err(PairingError::Invalid);
        }
        let claim_id = random_token();
        let Some(client_id) = self.standard_claim_signin(&hashed, &claim_id, now_ms)? else {
            return Err(PairingError::Expired);
        };
        Ok(SigninClaim {
            claim_id,
            client_name: self.standard_client_name(&client_id)?,
            devices: self.standard_device_count(&client_id)?,
            client_id,
        })
    }

    /// Step two: approve or deny a claimed sign-in from the same agent's device.
    pub(crate) fn standard_signin_decide(
        &mut self,
        device_token: &str,
        claim_id: &str,
        approve: bool,
        now_ms: i64,
    ) -> Result<()> {
        let device = self
            .standard_device_for_token(device_token, now_ms)?
            .ok_or(PairingError::Invalid)?;
        let changed = self.connection.execute(
            "UPDATE standard_signins SET status=?1,claim_id=NULL
             WHERE claim_id=?2 AND client_id=?3 AND status='claimed' AND expires>=?4",
            params![
                if approve { "approved" } else { "denied" },
                claim_id,
                device.client_id,
                now_ms
            ],
        )?;
        if changed != 1 {
            return Err(PairingError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn standard_issue_auth_code(
        &mut self,
        client_id: &str,
        redirect_uri: &str,
        challenge: &str,
        now_ms: i64,
    ) -> Result<String> {
        let code = random_token();
        self.connection.execute(
            "INSERT INTO standard_auth_codes(code_hash,client_id,redirect_uri,challenge,expires) VALUES(?1,?2,?3,?4,?5)",
            params![hash_token(&code), client_id, redirect_uri, challenge, now_ms.saturating_add(CODE_TTL_MS)],
        )?;
        Ok(code)
    }

    pub(crate) fn standard_exchange_code(
        &mut self,
        client_id: &str,
        redirect_uri: &str,
        code: &str,
        verifier: &str,
        now_ms: i64,
    ) -> Result<TokenPair> {
        let challenge = pkce_s256(verifier);
        let row: Option<(String, String, String, i64)> = self
            .connection
            .query_row(
                "SELECT client_id,redirect_uri,challenge,expires FROM standard_auth_codes WHERE code_hash=?1",
                [hash_token(code)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((owner, redirect, stored, expires)) = row else {
            return Err(PairingError::Invalid);
        };
        self.connection.execute(
            "DELETE FROM standard_auth_codes WHERE code_hash=?1",
            [hash_token(code)],
        )?;
        if owner != client_id || redirect != redirect_uri || stored != challenge || expires < now_ms
        {
            return Err(PairingError::Invalid);
        }
        self.issue_tokens(client_id, now_ms)
    }

    pub(crate) fn standard_refresh(
        &mut self,
        client_id: &str,
        refresh_token: &str,
        now_ms: i64,
    ) -> Result<TokenPair> {
        let hashed = hash_token(refresh_token);
        let row: Option<(String, i64, i64)> = self
            .connection
            .query_row(
                "SELECT client_id,expires,used FROM standard_refresh WHERE token_hash=?1",
                [&hashed],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((owner, expires, used)) = row else {
            return Err(PairingError::Invalid);
        };
        if used != 0 {
            self.connection
                .execute("DELETE FROM standard_access WHERE client_id=?1", [&owner])?;
            self.connection
                .execute("DELETE FROM standard_refresh WHERE client_id=?1", [&owner])?;
            return Err(PairingError::Invalid);
        }
        self.connection.execute(
            "DELETE FROM standard_refresh WHERE token_hash=?1",
            [&hashed],
        )?;
        if owner != client_id || expires < now_ms {
            return Err(PairingError::Invalid);
        }
        self.issue_tokens(client_id, now_ms)
    }

    fn issue_tokens(&mut self, client_id: &str, now_ms: i64) -> Result<TokenPair> {
        let access = random_token();
        let refresh = random_token();
        self.connection.execute(
            "INSERT INTO standard_access(token_hash,client_id,expires) VALUES(?1,?2,?3)",
            params![
                hash_token(&access),
                client_id,
                now_ms.saturating_add(ACCESS_TTL_MS)
            ],
        )?;
        self.connection.execute(
            "INSERT INTO standard_refresh(token_hash,client_id,expires,used) VALUES(?1,?2,?3,0)",
            params![
                hash_token(&refresh),
                client_id,
                now_ms.saturating_add(REFRESH_TTL_MS)
            ],
        )?;
        Ok(TokenPair {
            access_token: access,
            refresh_token: refresh,
            expires_in: ACCESS_TTL_MS / 1000,
        })
    }

    pub(crate) fn standard_client_for_access(
        &mut self,
        token: &str,
        now_ms: i64,
    ) -> Result<Option<String>> {
        let row: Option<(String, i64)> = self
            .connection
            .query_row(
                "SELECT client_id,expires FROM standard_access WHERE token_hash=?1",
                [hash_token(token)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(
            |(id, expires)| {
                if expires < now_ms {
                    None
                } else {
                    Some(id)
                }
            },
        ))
    }

    pub(crate) fn standard_mint_binding(&mut self, client_id: &str, now_ms: i64) -> Result<String> {
        let code = binding_code();
        let hashed = pairing_code_hash(&code).map_err(|_| PairingError::Invalid)?;
        self.connection.execute(
            "INSERT INTO standard_binding_codes(code_hash,client_id,expires,consumed) VALUES(?1,?2,?3,0)",
            params![hashed, client_id, now_ms.saturating_add(BINDING_TTL_MS)],
        )?;
        Ok(code)
    }

    /// Consumes the code. A second attempt fails. The code is either a
    /// binding code from a signed-in agent or the code on an agent's sign-in
    /// page. A sign-in code is refused here once the agent has a device:
    /// that sign-in must be approved on one of its devices instead.
    pub(crate) fn standard_begin_bind(
        &mut self,
        code: &str,
        public_key: &str,
        display_name: &str,
        now_ms: i64,
    ) -> Result<BeginBind> {
        let hashed = pairing_code_hash(code).map_err(|_| PairingError::Invalid)?;
        let enrollment_id = random_token();
        let row: Option<(String, i64, i64)> = self
            .connection
            .query_row(
                "SELECT client_id,expires,consumed FROM standard_binding_codes WHERE code_hash=?1",
                [&hashed],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (client_id, kind) = match row {
            Some((client_id, expires, consumed)) => {
                if consumed != 0 || expires < now_ms {
                    return Err(PairingError::Expired);
                }
                let changed = self.connection.execute(
                    "UPDATE standard_binding_codes SET consumed=1 WHERE code_hash=?1 AND consumed=0",
                    [&hashed],
                )?;
                if changed != 1 {
                    return Err(PairingError::Invalid);
                }
                (client_id, BindKind::Bind)
            }
            None => {
                let owner: Option<String> = self
                    .connection
                    .query_row(
                        "SELECT client_id FROM standard_signins WHERE code_hash=?1",
                        [&hashed],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(owner) = owner else {
                    return Err(PairingError::Invalid);
                };
                if self.standard_device_count(&owner)? > 0 {
                    return Err(PairingError::Conflict);
                }
                let Some(client_id) =
                    self.standard_claim_signin(&hashed, &enrollment_id, now_ms)?
                else {
                    return Err(PairingError::Expired);
                };
                (client_id, BindKind::SignIn)
            }
        };
        let confirm_by = now_ms.saturating_add(PENDING_TTL_MS);
        self.connection.execute(
            "INSERT INTO standard_bind_pending(enrollment_id,client_id,public_key,display_name,expires) VALUES(?1,?2,?3,?4,?5)",
            params![enrollment_id, client_id, public_key, display_name, confirm_by],
        )?;
        Ok(BeginBind {
            enrollment_id,
            client_name: self.standard_client_name(&client_id)?,
            client_id,
            kind,
            confirm_by,
        })
    }

    pub(crate) fn standard_pending_client(
        &mut self,
        enrollment_id: &str,
        public_key: &str,
        now_ms: i64,
    ) -> Result<String> {
        let row: Option<(String, String, i64)> = self
            .connection
            .query_row(
                "SELECT client_id,public_key,expires FROM standard_bind_pending WHERE enrollment_id=?1",
                [enrollment_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((client_id, key, expires)) = row else {
            return Err(PairingError::Invalid);
        };
        if key != public_key || expires < now_ms {
            return Err(PairingError::Expired);
        }
        Ok(client_id)
    }

    pub(crate) fn standard_confirm_bind(
        &mut self,
        enrollment_id: &str,
        public_key: &str,
        device_id: &str,
        now_ms: i64,
    ) -> Result<(String, String, String)> {
        let client_id = self.standard_pending_client(enrollment_id, public_key, now_ms)?;
        let display: String = self.connection.query_row(
            "SELECT display_name FROM standard_bind_pending WHERE enrollment_id=?1",
            [enrollment_id],
            |r| r.get(0),
        )?;
        let signin = self
            .connection
            .query_row(
                "SELECT 1 FROM standard_signins WHERE claim_id=?1 AND status='claimed'",
                [enrollment_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if signin && self.standard_device_count(&client_id)? > 0 {
            return Err(PairingError::Conflict);
        }
        let tx = self.connection.transaction()?;
        tx.execute(
            "DELETE FROM standard_bind_pending WHERE enrollment_id=?1",
            [enrollment_id],
        )?;
        let token = random_token();
        tx.execute(
            "INSERT INTO standard_devices(device_id,client_id,public_key,display_name,token_hash,enrolled_ms,last_seen_ms,tools_json)
             VALUES(?1,?2,?3,?4,?5,?6,?6,'[]')",
            params![device_id, client_id, public_key, display, hash_token(&token), now_ms],
        )?;
        tx.execute(
            "UPDATE standard_signins SET status='approved',claim_id=NULL WHERE claim_id=?1 AND status='claimed'",
            [enrollment_id],
        )?;
        tx.commit()?;
        Ok((client_id, display, token))
    }

    pub(crate) fn standard_cancel_bind(&mut self, enrollment_id: &str) -> Result<()> {
        self.connection.execute(
            "DELETE FROM standard_bind_pending WHERE enrollment_id=?1",
            [enrollment_id],
        )?;
        self.connection.execute(
            "UPDATE standard_signins SET status='denied',claim_id=NULL WHERE claim_id=?1 AND status='claimed'",
            [enrollment_id],
        )?;
        Ok(())
    }

    pub(crate) fn standard_devices(&mut self, client_id: &str) -> Result<Vec<StandardDevice>> {
        let mut stmt = self.connection.prepare(
            "SELECT device_id,client_id,display_name,public_key,enrolled_ms,last_seen_ms,tools_json
             FROM standard_devices WHERE client_id=?1 ORDER BY device_id",
        )?;
        let rows = stmt.query_map([client_id], |r| {
            Ok(StandardDevice {
                device_id: r.get(0)?,
                client_id: r.get(1)?,
                display_name: r.get(2)?,
                public_key: r.get(3)?,
                enrolled_ms: r.get(4)?,
                last_seen_ms: r.get(5)?,
                tools_json: r.get(6)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(PairingError::from)
    }

    pub(crate) fn standard_device_for(
        &mut self,
        client_id: &str,
        device_id: &str,
    ) -> Result<Option<StandardDevice>> {
        Ok(self
            .standard_devices(client_id)?
            .into_iter()
            .find(|d| d.device_id == device_id))
    }

    pub(crate) fn standard_device_for_token(
        &mut self,
        token: &str,
        now_ms: i64,
    ) -> Result<Option<StandardDevice>> {
        let row = self
            .connection
            .query_row(
                "SELECT device_id,client_id,display_name,public_key,enrolled_ms,last_seen_ms,tools_json
                 FROM standard_devices WHERE token_hash=?1",
                [hash_token(token)],
                |r| {
                    Ok(StandardDevice {
                        device_id: r.get(0)?,
                        client_id: r.get(1)?,
                        display_name: r.get(2)?,
                        public_key: r.get(3)?,
                        enrolled_ms: r.get(4)?,
                        last_seen_ms: r.get(5)?,
                        tools_json: r.get(6)?,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            self.connection.execute(
                "UPDATE standard_devices SET last_seen_ms=?1 WHERE token_hash=?2",
                params![now_ms, hash_token(token)],
            )?;
        }
        Ok(row)
    }

    pub(crate) fn standard_set_tools(
        &mut self,
        device_id: &str,
        tools_json: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.connection.execute(
            "UPDATE standard_devices SET tools_json=?1,last_seen_ms=?2 WHERE device_id=?3",
            params![tools_json, now_ms, device_id],
        )?;
        Ok(())
    }

    pub(crate) fn standard_set_display_name(
        &mut self,
        device_id: &str,
        display_name: &str,
        now_ms: i64,
    ) -> Result<()> {
        use fintether_protocol::device_name::validate_display_name;
        let name = validate_display_name(display_name).map_err(|_| PairingError::Invalid)?;
        let updated = self.connection.execute(
            "UPDATE standard_devices SET display_name=?1,last_seen_ms=?2 WHERE device_id=?3",
            params![name, now_ms, device_id],
        )?;
        if updated == 0 {
            return Err(PairingError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn standard_revoke(&mut self, client_id: &str, device_id: &str) -> Result<bool> {
        let n = self.connection.execute(
            "DELETE FROM standard_devices WHERE client_id=?1 AND device_id=?2",
            params![client_id, device_id],
        )?;
        Ok(n == 1)
    }
}
