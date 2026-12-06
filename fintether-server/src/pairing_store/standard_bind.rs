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

const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Clone)]
pub struct StandardClient {
    pub client_id: String,
    pub name: String,
    pub redirects: Vec<String>,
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
            "INSERT INTO standard_agents(client_id,name,redirects,created) VALUES(?1,?2,?3,?4)",
            params![client_id, name, encoded, now_ms],
        )?;
        Ok(StandardClient {
            client_id,
            name: name.to_string(),
            redirects: redirects.to_vec(),
        })
    }

    pub(crate) fn standard_client(&mut self, client_id: &str) -> Result<Option<StandardClient>> {
        let row = self
            .connection
            .query_row(
                "SELECT name,redirects FROM standard_agents WHERE client_id=?1",
                [client_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(name, redirects)| {
            let redirects: Vec<String> = serde_json::from_str(&redirects).ok()?;
            Some(StandardClient {
                client_id: client_id.to_string(),
                name,
                redirects,
            })
        }))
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

    /// Consumes the code. A second attempt fails.
    pub(crate) fn standard_begin_bind(
        &mut self,
        code: &str,
        public_key: &str,
        display_name: &str,
        now_ms: i64,
    ) -> Result<(String, String, i64)> {
        let hashed = pairing_code_hash(code).map_err(|_| PairingError::Invalid)?;
        let row: Option<(String, i64, i64)> = self
            .connection
            .query_row(
                "SELECT client_id,expires,consumed FROM standard_binding_codes WHERE code_hash=?1",
                [&hashed],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((client_id, expires, consumed)) = row else {
            return Err(PairingError::Invalid);
        };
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
        let enrollment_id = random_token();
        let confirm_by = now_ms.saturating_add(PENDING_TTL_MS);
        self.connection.execute(
            "INSERT INTO standard_bind_pending(enrollment_id,client_id,public_key,display_name,expires) VALUES(?1,?2,?3,?4,?5)",
            params![enrollment_id, client_id, public_key, display_name, confirm_by],
        )?;
        Ok((enrollment_id, client_id, confirm_by))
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
        self.connection.execute(
            "DELETE FROM standard_bind_pending WHERE enrollment_id=?1",
            [enrollment_id],
        )?;
        let token = random_token();
        self.connection.execute(
            "INSERT INTO standard_devices(device_id,client_id,public_key,display_name,token_hash,enrolled_ms,last_seen_ms,tools_json)
             VALUES(?1,?2,?3,?4,?5,?6,?6,'[]')",
            params![device_id, client_id, public_key, display, hash_token(&token), now_ms],
        )?;
        Ok((client_id, display, token))
    }

    pub(crate) fn standard_cancel_bind(&mut self, enrollment_id: &str) -> Result<()> {
        self.connection.execute(
            "DELETE FROM standard_bind_pending WHERE enrollment_id=?1",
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

    pub(crate) fn standard_revoke(&mut self, client_id: &str, device_id: &str) -> Result<bool> {
        let n = self.connection.execute(
            "DELETE FROM standard_devices WHERE client_id=?1 AND device_id=?2",
            params![client_id, device_id],
        )?;
        Ok(n == 1)
    }
}
