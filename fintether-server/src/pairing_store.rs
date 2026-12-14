//! Blocking durable Standard pairing state. HTTP callers must first authenticate
//! owner actions, enforce freshness/CSRF, and use bounded blocking admission.
//! All state shares the private owner SQLite DB for future atomic recovery.
mod approvals;
mod mcp_requests;
mod standard_bind;
pub(crate) use mcp_requests::McpRequestClaim;
pub(crate) use standard_bind::SigninState;
pub(crate) use standard_bind::{StandardClient, StandardClientKind};
mod defaults;
mod direct;
mod grants;
pub(crate) use approvals::ApprovalKeys;
pub use approvals::ApprovalRecord;
pub(crate) use defaults::DefaultAdmission;
mod oauth;
pub use grants::{AgentGrant, CreateGrant, OwnerSignatureInput};
pub(crate) use oauth::validate_redirect as validate_oauth_redirect;
pub use oauth::McpAccessState;
pub(crate) use oauth::McpAuthorization;
pub use oauth::{AuthorizeRequest, ClientRegistration, ConsentDecision, TokenRequest};

use crate::local_owner::{open_private_database, LocalOwnerStore};
use ed25519_dalek::VerifyingKey;
use fintether_protocol::{
    pairing::{
        pairing_code_hash, verify_key_proof, KeyProofPurpose, PairConfirmRequest, PairEnrollRequest,
    },
    Principal,
};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::IpAddr, path::Path};
use thiserror::Error;

const CODE_TTL: i64 = 900_000;
const PENDING_TTL: i64 = 120_000;
const GLOBAL_FAILURE_LIMIT: i64 = 100;
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PairingError {
    #[error("invalid pairing request")]
    Invalid,
    #[error("approval not found")]
    NotFound,
    #[error("device key is denylisted")]
    Denied,
    #[error("device key cannot be bound in this context")]
    Conflict,
    #[error("pending pairing has expired")]
    Expired,
    #[error("pairing limit reached")]
    Limited,
    #[error("default grant disabled")]
    DefaultDisabled,
    #[error("pairing storage unavailable")]
    Storage,
}
impl From<rusqlite::Error> for PairingError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
type Result<T> = std::result::Result<T, PairingError>;
#[derive(Serialize)]
pub struct MintedCode {
    pub code_id: String,
    pub one_time_code: String,
    pub expires_at: i64,
}
#[derive(Serialize)]
pub struct OwnerDisplay {
    pub issuer_display: String,
    pub account_hint: String,
}
#[derive(Serialize)]
pub struct PendingEnrollment {
    pub enrollment_id: String,
    pub owner_display: OwnerDisplay,
    pub confirm_by: i64,
}
#[derive(Serialize)]
pub struct PairedDevice {
    pub device_id: String,
    pub public_key_hex: String,
    pub owner: Principal,
    pub platform: String,
    pub display_name: String,
    pub enrolled_at: i64,
    pub connection_count: i64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCredentialState {
    Enrolled { enrolled_at_ms: i64 },
    LeaseExpired { enrolled_at_ms: i64 },
    Unpaired,
    Revoked,
    CredentialMismatch,
    UnknownDevice,
}

pub struct ConfirmedDevice {
    pub device: PairedDevice,
    pub device_token: String,
}
#[derive(Serialize)]
pub struct PairingNotification {
    pub kind: String,
    pub device_id: String,
    pub at: i64,
}
/// Trusted server time and declaration, consumed only after nonce/key proof.
pub struct SessionAdmission<'a> {
    pub connection_count: u64,
    pub build: &'a fintether_protocol::daemon_version::DaemonBuild,
    pub now_unix_ms: i64,
}
const DEVICE_TOKEN_TTL_MS: i64 = 3_600_000;
fn token_expiry(now: i64) -> Result<i64> {
    if !(0..=9_007_199_254_740_991 - DEVICE_TOKEN_TTL_MS).contains(&now) {
        return Err(PairingError::Storage);
    }
    Ok(now + DEVICE_TOKEN_TTL_MS)
}
pub struct PairingStore {
    connection: Connection,
    origin: String,
    expired_pairings: Vec<ExpiredPairing>,
    refresh_reuse: Option<RefreshReuseAudit>,
    declined_pairing: Option<ExpiredPairing>,
    confirm_expired: Option<ExpiredPairing>,
    device_removed: Option<DeviceRemovalAudit>,
}
/// Pending enrollment dropped because its TTL elapsed. No pairing code is stored.
#[derive(Clone)]
pub struct ExpiredPairing {
    pub enrollment_id: String,
    pub owner: Principal,
    pub public_key_hex: String,
}
/// Refresh-token reuse already revoked the family. No token material is stored.
#[derive(Clone)]
pub struct RefreshReuseAudit {
    pub owner: Principal,
    pub grant_id: String,
    pub client_id: String,
}
/// Device unpair/revoke snapshot for fail-closed owner audit.
pub struct DeviceRemovalAudit {
    pub revoke: bool,
    pub device_id: String,
    pub owner: Principal,
    pub public_key_hex: String,
    pub grants: Vec<AgentGrant>,
}

impl PairingStore {
    pub fn open(path: impl AsRef<Path>, origin: &str) -> Result<Self> {
        let path = path.as_ref();
        // Reuse the credential store's application/schema/origin checks and
        // nofollow/private permission boundary, not a looser SQLite opener.
        drop(LocalOwnerStore::open(path, origin).map_err(|_| PairingError::Storage)?);
        let origin = url::Url::parse(origin)
            .map_err(|_| PairingError::Storage)?
            .origin()
            .ascii_serialization();
        let mut connection = open_private_database(path).map_err(|_| PairingError::Storage)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS pairing_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL,origin TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_codes(code_id TEXT PRIMARY KEY,code_hash TEXT UNIQUE NOT NULL,owner TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_pending(enrollment_id TEXT PRIMARY KEY,public_key TEXT UNIQUE NOT NULL,owner TEXT NOT NULL,platform TEXT NOT NULL,display_name TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_devices(device_id TEXT PRIMARY KEY,public_key TEXT UNIQUE NOT NULL,owner TEXT NOT NULL,platform TEXT NOT NULL,display_name TEXT NOT NULL,enrolled INTEGER NOT NULL,connection_count INTEGER NOT NULL DEFAULT 0,token_hash TEXT UNIQUE NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_revoked(public_key TEXT PRIMARY KEY,revoked INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_limits(kind TEXT NOT NULL,subject TEXT NOT NULL,at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS pairing_limit_lookup ON pairing_limits(kind,subject,at);
            CREATE TABLE IF NOT EXISTS pairing_session_builds(device_id TEXT PRIMARY KEY,build TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_token_leases(device_id TEXT PRIMARY KEY,expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_terminal(device_id TEXT PRIMARY KEY,public_key TEXT NOT NULL,owner TEXT NOT NULL,token_hash TEXT NOT NULL,reason TEXT NOT NULL,at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS pairing_events(sequence INTEGER PRIMARY KEY,kind TEXT NOT NULL,owner TEXT,device_id TEXT,at INTEGER NOT NULL);")?;
        tx.execute(
            "INSERT OR IGNORE INTO pairing_meta(singleton,version,origin) VALUES(1,1,?1)",
            [&origin],
        )?;
        let (version, pinned): (i64, String) = tx.query_row(
            "SELECT version,origin FROM pairing_meta WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if version != 1 || pinned != origin {
            return Err(PairingError::Storage);
        }
        // Additive migration preserves original issuance time, never grants a
        // fresh lease merely because the gateway restarts/upgrades.
        tx.execute("INSERT OR IGNORE INTO pairing_token_leases SELECT device_id,enrolled+3600000 FROM pairing_devices", [])?;
        grants::initialize(&tx)?;
        defaults::initialize(&tx)?;
        oauth::initialize(&tx)?;
        approvals::initialize(&tx)?;
        mcp_requests::initialize(&tx)?;
        standard_bind::initialize(&tx)?;
        tx.commit()?;
        Ok(Self {
            connection,
            origin,
            expired_pairings: Vec::new(),
            refresh_reuse: None,
            declined_pairing: None,
            confirm_expired: None,
            device_removed: None,
        })
    }
    pub fn drain_expired_pairings(&mut self) -> Vec<ExpiredPairing> {
        std::mem::take(&mut self.expired_pairings)
    }
    pub fn take_refresh_reuse(&mut self) -> Option<RefreshReuseAudit> {
        self.refresh_reuse.take()
    }
    pub fn take_declined_pairing(&mut self) -> Option<ExpiredPairing> {
        self.declined_pairing.take()
    }
    pub fn take_confirm_expired(&mut self) -> Option<ExpiredPairing> {
        self.confirm_expired.take()
    }
    pub fn take_device_removed(&mut self) -> Option<DeviceRemovalAudit> {
        self.device_removed.take()
    }
    /// Read-only lookup. The opaque token is a handle, never key possession.
    pub fn session_device(
        &self,
        id: &str,
        key: &str,
        token: &str,
        owner: &Principal,
    ) -> Result<PairedDevice> {
        lookup_session(&self.connection, id, key, token, owner)
    }

    /// Read-only device credential inspection for connection diagnostics (I02).
    pub fn inspect_device_credential(
        &self,
        device_id: &str,
        public_key: &str,
        token: &str,
        owner: &Principal,
        now_ms: i64,
    ) -> DeviceCredentialState {
        use subtle::ConstantTimeEq;
        if token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
            return DeviceCredentialState::CredentialMismatch;
        }
        if let Ok(Some(device)) = read_device(&self.connection, device_id) {
            if device.public_key_hex != public_key || device.owner != *owner {
                return DeviceCredentialState::CredentialMismatch;
            }
            if lookup_session(&self.connection, device_id, public_key, token, owner).is_err() {
                return DeviceCredentialState::CredentialMismatch;
            }
            let lease: Option<i64> = self
                .connection
                .query_row(
                    "SELECT expires FROM pairing_token_leases WHERE device_id=?1",
                    [device_id],
                    |r| r.get(0),
                )
                .ok();
            if lease.is_some_and(|e| e < now_ms) {
                return DeviceCredentialState::LeaseExpired {
                    enrolled_at_ms: device.enrolled_at,
                };
            }
            return DeviceCredentialState::Enrolled {
                enrolled_at_ms: device.enrolled_at,
            };
        }
        let row: Option<(String, String, String, String)> = self
            .connection
            .query_row(
                "SELECT public_key,owner,token_hash,reason FROM pairing_terminal WHERE device_id=?1",
                [device_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((pk, pinned, hash, reason)) = row else {
            return DeviceCredentialState::UnknownDevice;
        };
        let supplied = hex::encode(Sha256::digest(token.as_bytes()));
        let owner_ok = owner_json(owner).ok().is_some_and(|o| o == pinned)
            && bool::from(hash.as_bytes().ct_eq(supplied.as_bytes()))
            && public_key == pk;
        if !owner_ok {
            return DeviceCredentialState::CredentialMismatch;
        }
        match reason.as_str() {
            "device_unpaired" => DeviceCredentialState::Unpaired,
            "device_revoked" => DeviceCredentialState::Revoked,
            _ => DeviceCredentialState::CredentialMismatch,
        }
    }
    /// Credential lookup for notification ONLY; a terminal tombstone never
    /// admits a session or renews counters/leases. Fresh key proof must follow.
    pub fn session_end(
        &self,
        id: &str,
        key: &str,
        token: &str,
        owner: &Principal,
    ) -> Result<Option<fintether_protocol::owner_frame::SessionEnd>> {
        use fintether_protocol::owner_frame::SessionEnd;
        use subtle::ConstantTimeEq;
        if read_device(&self.connection, id)?.is_some() {
            lookup_session(&self.connection, id, key, token, owner)?;
            return Ok(None);
        }
        let row: Option<(String,String,String,String)> = self.connection.query_row("SELECT public_key,owner,token_hash,reason FROM pairing_terminal WHERE device_id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        let (public, pinned, hash, reason) = row.ok_or(PairingError::Denied)?;
        let supplied = hex::encode(Sha256::digest(token.as_bytes()));
        if token.len() != 64
            || public != key
            || pinned != owner_json(owner)?
            || !bool::from(hash.as_bytes().ct_eq(supplied.as_bytes()))
        {
            return Err(PairingError::Denied);
        }
        Ok(Some(match reason.as_str() {
            "device_unpaired" => SessionEnd::Unpaired,
            "device_revoked" => SessionEnd::Revoked,
            _ => return Err(PairingError::Storage),
        }))
    }
    /// Called only after nonce-bound device proof. Durable monotonic counters
    /// reject reused/stale counts even after gateway restart; no pre-proof writes.
    pub fn admit_session(
        &mut self,
        id: &str,
        key: &str,
        token: &str,
        owner: &Principal,
        admission: SessionAdmission<'_>,
    ) -> Result<()> {
        let SessionAdmission {
            connection_count: count,
            build,
            now_unix_ms,
        } = admission;
        let expires = token_expiry(now_unix_ms)?;
        fintether_protocol::daemon_version::DaemonPolicy::standard()
            .admit(build)
            .map_err(|_| PairingError::Denied)?;

        let count = i64::try_from(count).map_err(|_| PairingError::Denied)?;
        if count <= 0 {
            return Err(PairingError::Denied);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        lookup_session(&tx, id, key, token, owner)?;
        let prior: Option<String> = tx
            .query_row(
                "SELECT build FROM pairing_session_builds WHERE device_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(prior) = prior {
            let prior: fintether_protocol::daemon_version::DaemonBuild =
                serde_json::from_str(&prior).map_err(|_| PairingError::Storage)?;
            fintether_protocol::daemon_version::DaemonPolicy::new(
                &prior.daemon_security_version,
                vec![build.daemon_security_version.clone()],
                vec![],
            )
            .and_then(|p| p.admit(build))
            .map_err(|_| PairingError::Denied)?;
        }
        if tx.execute("UPDATE pairing_devices SET connection_count=?1 WHERE device_id=?2 AND connection_count<?1",params![count,id])?!=1{return Err(PairingError::Conflict);}
        tx.execute("INSERT INTO pairing_session_builds VALUES(?1,?2) ON CONFLICT(device_id) DO UPDATE SET build=excluded.build",params![id,serde_json::to_string(build).map_err(|_|PairingError::Storage)?])?;
        if tx.execute(
            "UPDATE pairing_token_leases SET expires=?1 WHERE device_id=?2",
            params![expires, id],
        )? != 1
        {
            return Err(PairingError::Storage);
        }
        tx.commit()?;
        Ok(())
    }
    pub fn mint(&mut self, owner: &Principal, source: IpAddr, now: i64) -> Result<MintedCode> {
        validate_time(now)?;
        let owner = owner_json(owner)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = cleanup(&tx, now)?;
        let outstanding: i64 = tx.query_row(
            "SELECT COUNT(*) FROM pairing_codes WHERE owner=?1",
            [&owner],
            |r| r.get(0),
        )?;
        if outstanding >= 5
            || count(&tx, "mint-owner", &owner, now - 3_600_000)? >= 10
            || count(&tx, "mint-source", &source.to_string(), now - 3_600_000)? >= 30
        {
            return Err(PairingError::Limited);
        }
        let mut random = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut random[6..]);
        let value = u128::from_be_bytes(random);
        let alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let plain: String = (0..16)
            .rev()
            .map(|i| alphabet[((value >> (i * 5)) & 31) as usize] as char)
            .collect();
        let one_time_code = plain
            .as_bytes()
            .chunks(4)
            .map(|chunk| std::str::from_utf8(chunk).expect("ASCII code"))
            .collect::<Vec<_>>()
            .join("-");
        let result = MintedCode {
            code_id: ulid::Ulid::new().to_string(),
            one_time_code,
            expires_at: now.saturating_add(CODE_TTL),
        };
        let hash = pairing_code_hash(&plain).map_err(|_| PairingError::Storage)?;
        tx.execute(
            "INSERT INTO pairing_codes VALUES(?1,?2,?3,?4,?5)",
            params![result.code_id, hash, owner, now, result.expires_at],
        )?;
        record_limit(&tx, "mint-owner", &owner, now)?;
        record_limit(&tx, "mint-source", &source.to_string(), now)?;
        tx.commit()?;
        self.expired_pairings.extend(expired);
        Ok(result)
    }
    pub fn redeem(
        &mut self,
        request: &PairEnrollRequest,
        source: IpAddr,
        now: i64,
    ) -> Result<PendingEnrollment> {
        validate_time(now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = cleanup(&tx, now)?;
        if count(&tx, "redeem-source", &source.to_string(), now - 900_000)? >= 5
            || count(&tx, "redeem-global", "global", now - 900_000)? >= GLOBAL_FAILURE_LIMIT
        {
            return Err(PairingError::Limited);
        }
        let result = redeem_inner(&tx, &self.origin, request, now);
        match &result {
            Err(PairingError::Invalid | PairingError::Denied | PairingError::Conflict) => {
                record_limit(&tx, "redeem-source", &source.to_string(), now)?;
                record_limit(&tx, "redeem-global", "global", now)?;
                if count(&tx, "redeem-global", "global", now - 900_000)? == GLOBAL_FAILURE_LIMIT {
                    tx.execute("INSERT INTO pairing_events(kind,at) VALUES('global_failed_redeem_budget',?1)",[now])?;
                }
            }
            Err(_) => return result,
            Ok(_) => {}
        }
        tx.commit()?;
        self.expired_pairings.extend(expired);
        result
    }
    pub fn confirm(&mut self, request: &PairConfirmRequest, now: i64) -> Result<ConfirmedDevice> {
        validate_time(now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending = pending(&tx, request, now, &self.origin)?;
        if now < pending.created || now >= pending.expires {
            let owner: Principal =
                serde_json::from_str(&pending.owner).map_err(|_| PairingError::Storage)?;
            tx.execute(
                "DELETE FROM pairing_pending WHERE enrollment_id=?1",
                [&request.enrollment_id],
            )?;
            tx.commit()?;
            self.confirm_expired = Some(ExpiredPairing {
                enrollment_id: request.enrollment_id.clone(),
                owner,
                public_key_hex: pending.key,
            });
            return Err(PairingError::Expired);
        }
        check_key_binding(&tx, &pending.key, &pending.owner)?;
        let key: [u8; 32] = hex::decode(&pending.key)
            .map_err(|_| PairingError::Storage)?
            .try_into()
            .map_err(|_| PairingError::Storage)?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| PairingError::Storage)?;
        let device_id = fintether_protocol::device_id_from_public(&key);
        let mut random = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let device_token = hex::encode(random);
        let token_hash = hex::encode(Sha256::digest(device_token.as_bytes()));
        tx.execute("INSERT INTO pairing_devices(device_id,public_key,owner,platform,display_name,enrolled,connection_count,token_hash) VALUES(?1,?2,?3,?4,?5,?6,0,?7)
            ON CONFLICT(public_key) DO UPDATE SET token_hash=excluded.token_hash,connection_count=0",params![device_id,pending.key,pending.owner,pending.platform,pending.name,now,token_hash])?;
        tx.execute(
            "DELETE FROM pairing_terminal WHERE device_id=?1",
            [&device_id],
        )?;
        tx.execute("INSERT INTO pairing_token_leases VALUES(?1,?2) ON CONFLICT(device_id) DO UPDATE SET expires=excluded.expires", params![device_id,token_expiry(now)?])?;
        tx.execute(
            "DELETE FROM pairing_pending WHERE enrollment_id=?1",
            [&request.enrollment_id],
        )?;
        tx.execute(
            "INSERT INTO pairing_events(kind,owner,device_id,at) VALUES('device_paired',?1,?2,?3)",
            params![pending.owner, device_id, now],
        )?;
        let device = read_device(&tx, &device_id)?.ok_or(PairingError::Storage)?;
        tx.commit()?;
        Ok(ConfirmedDevice {
            device,
            device_token,
        })
    }
    pub fn cancel(&mut self, request: &PairConfirmRequest, now: i64) -> Result<()> {
        validate_time(now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending = pending(&tx, request, now, &self.origin)?;
        let owner: Principal =
            serde_json::from_str(&pending.owner).map_err(|_| PairingError::Storage)?;
        tx.execute(
            "DELETE FROM pairing_pending WHERE enrollment_id=?1",
            [&request.enrollment_id],
        )?;
        tx.commit()?;
        self.declined_pairing = Some(ExpiredPairing {
            enrollment_id: request.enrollment_id.clone(),
            owner,
            public_key_hex: pending.key,
        });
        Ok(())
    }
    pub fn list(&self, owner: &Principal) -> Result<Vec<PairedDevice>> {
        let mut query = self.connection.prepare(
            "SELECT device_id FROM pairing_devices WHERE owner=?1 ORDER BY enrolled,device_id",
        )?;
        let ids = query
            .query_map([owner_json(owner)?], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| read_device(&self.connection, &id)?.ok_or(PairingError::Storage))
            .collect()
    }
    pub fn notifications(&self, owner: &Principal) -> Result<Vec<PairingNotification>> {
        let mut query=self.connection.prepare("SELECT kind,device_id,at FROM pairing_events WHERE owner=?1 ORDER BY sequence DESC LIMIT 100")?;
        let notifications = query
            .query_map([owner_json(owner)?], |r| {
                Ok(PairingNotification {
                    kind: r.get(0)?,
                    device_id: r.get(1)?,
                    at: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(notifications)
    }
    pub fn global_alert_count(&self) -> Result<i64> {
        Ok(self.connection.query_row(
            "SELECT COUNT(*) FROM pairing_events WHERE kind='global_failed_redeem_budget'",
            [],
            |r| r.get(0),
        )?)
    }
    pub fn unpair(&mut self, owner: &Principal, device_id: &str, now: i64) -> Result<()> {
        self.remove(owner, device_id, now, false)
    }
    pub fn revoke(&mut self, owner: &Principal, device_id: &str, now: i64) -> Result<()> {
        self.remove(owner, device_id, now, true)
    }
    fn remove(&mut self, owner: &Principal, device_id: &str, now: i64, revoke: bool) -> Result<()> {
        validate_time(now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let device = read_device(&tx, device_id)?
            .filter(|d| &d.owner == owner)
            .ok_or(PairingError::Invalid)?;
        let grant_ids: Vec<String> = {
            let mut q = tx.prepare(
                "SELECT grant_id FROM agent_grants WHERE device_id=?1 AND revoked IS NULL",
            )?;
            let ids = q
                .query_map([device_id], |r| r.get(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            ids
        };
        let grants = grant_ids
            .into_iter()
            .map(|id| grants::read(&tx, &id, owner))
            .collect::<Result<Vec<_>>>()?;
        if revoke {
            tx.execute(
                "INSERT OR IGNORE INTO pairing_revoked VALUES(?1,?2)",
                params![device.public_key_hex, now],
            )?;
        }
        grants::revoke_device(&tx, device_id, now)?;
        tx.execute("INSERT INTO pairing_terminal SELECT device_id,public_key,owner,token_hash,?2,?3 FROM pairing_devices WHERE device_id=?1 ON CONFLICT(device_id) DO UPDATE SET public_key=excluded.public_key,owner=excluded.owner,token_hash=excluded.token_hash,reason=excluded.reason,at=excluded.at", params![device_id,if revoke {"device_revoked"} else {"device_unpaired"},now])?;
        tx.execute(
            "DELETE FROM pairing_devices WHERE device_id=?1",
            [device_id],
        )?;
        tx.execute(
            "DELETE FROM pairing_token_leases WHERE device_id=?1",
            [device_id],
        )?;
        tx.execute(
            "DELETE FROM pairing_session_builds WHERE device_id=?1",
            [device_id],
        )?;
        tx.execute(
            "DELETE FROM pairing_pending WHERE public_key=?1",
            [&device.public_key_hex],
        )?;
        tx.execute(
            "INSERT INTO pairing_events(kind,owner,device_id,at) VALUES(?1,?2,?3,?4)",
            params![
                if revoke {
                    "device_revoked"
                } else {
                    "device_unpaired"
                },
                owner_json(owner)?,
                device_id,
                now
            ],
        )?;
        tx.commit()?;
        self.device_removed = Some(DeviceRemovalAudit {
            revoke,
            device_id: device.device_id,
            owner: owner.clone(),
            public_key_hex: device.public_key_hex,
            grants,
        });
        Ok(())
    }
}
fn owner_json(owner: &Principal) -> Result<String> {
    serde_json::to_string(owner).map_err(|_| PairingError::Storage)
}
fn cleanup(tx: &Transaction<'_>, now: i64) -> Result<Vec<ExpiredPairing>> {
    let future: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pairing_limits WHERE at>?1)",
        [now],
        |r| r.get(0),
    )?;
    if future {
        return Err(PairingError::Limited);
    }
    let expired = {
        let mut q = tx.prepare(
            "SELECT enrollment_id,owner,public_key FROM pairing_pending WHERE expires<=?1 OR created>?1",
        )?;
        let rows = q
            .query_map([now], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter()
            .filter_map(|(enrollment_id, owner, public_key_hex)| {
                let owner: Principal = serde_json::from_str(&owner).ok()?;
                Some(ExpiredPairing {
                    enrollment_id,
                    owner,
                    public_key_hex,
                })
            })
            .collect::<Vec<_>>()
    };
    tx.execute(
        "DELETE FROM pairing_codes WHERE expires<=?1 OR created>?1",
        [now],
    )?;
    tx.execute(
        "DELETE FROM pairing_pending WHERE expires<=?1 OR created>?1",
        [now],
    )?;
    tx.execute(
        "DELETE FROM pairing_limits WHERE at<=?1",
        [now.saturating_sub(3_600_000)],
    )?;
    Ok(expired)
}
fn count(tx: &Transaction<'_>, kind: &str, subject: &str, since: i64) -> Result<i64> {
    Ok(tx.query_row(
        "SELECT COUNT(*) FROM pairing_limits WHERE kind=?1 AND subject=?2 AND at>?3",
        params![kind, subject, since],
        |r| r.get(0),
    )?)
}
fn record_limit(tx: &Transaction<'_>, kind: &str, subject: &str, now: i64) -> Result<()> {
    let total: i64 = tx.query_row("SELECT COUNT(*) FROM pairing_limits", [], |r| r.get(0))?;
    if total >= 4096 {
        return Err(PairingError::Limited);
    }
    tx.execute(
        "INSERT INTO pairing_limits VALUES(?1,?2,?3)",
        params![kind, subject, now],
    )?;
    Ok(())
}
fn check_key_binding(tx: &Connection, key: &str, owner: &str) -> Result<()> {
    let revoked: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pairing_revoked WHERE public_key=?1)",
        [key],
        |r| r.get(0),
    )?;
    if revoked {
        return Err(PairingError::Denied);
    }
    let existing: Option<String> = tx
        .query_row(
            "SELECT owner FROM pairing_devices WHERE public_key=?1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    if existing.is_some_and(|p| p != owner) {
        return Err(PairingError::Conflict);
    }
    Ok(())
}
fn redeem_inner(
    tx: &Transaction<'_>,
    origin: &str,
    request: &PairEnrollRequest,
    now: i64,
) -> Result<PendingEnrollment> {
    let hash = pairing_code_hash(&request.one_time_code).map_err(|_| PairingError::Invalid)?;
    verify_key_proof(
        &request.device_key_proof,
        KeyProofPurpose::Enroll,
        origin,
        &request.public_key_hex,
        &BTreeMap::from([("code_hash".into(), hash.clone())]),
        now,
    )
    .map_err(|_| PairingError::Invalid)?;
    let name = request.display_name.as_deref().unwrap_or("My device");
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err(PairingError::Invalid);
    }
    let owner: Option<String> = tx
        .query_row(
            "SELECT owner FROM pairing_codes WHERE code_hash=?1",
            [&hash],
            |r| r.get(0),
        )
        .optional()?;
    let owner = owner.ok_or(PairingError::Invalid)?;
    check_key_binding(tx, &request.public_key_hex, &owner)?;
    let existing: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pairing_pending WHERE public_key=?1)",
        [&request.public_key_hex],
        |r| r.get(0),
    )?;
    if existing {
        return Err(PairingError::Conflict);
    }
    let total: i64 = tx.query_row("SELECT COUNT(*) FROM pairing_pending", [], |r| r.get(0))?;
    if total >= 32 {
        return Err(PairingError::Limited);
    }
    let principal: Principal = serde_json::from_str(&owner).map_err(|_| PairingError::Storage)?;
    let enrollment_id = ulid::Ulid::new().to_string();
    let expires = now.saturating_add(PENDING_TTL);
    let platform = match request.platform {
        fintether_protocol::pairing::PairPlatform::Desktop => "desktop",
        fintether_protocol::pairing::PairPlatform::Server => "server",
        fintether_protocol::pairing::PairPlatform::App => "app",
    };
    tx.execute(
        "INSERT INTO pairing_pending VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            enrollment_id,
            request.public_key_hex,
            owner,
            platform,
            name,
            now,
            expires
        ],
    )?;
    tx.execute("DELETE FROM pairing_codes WHERE code_hash=?1", [hash])?;
    // Display-only partial hint; the immutable Principal is returned on confirm.
    let issuer_display = url::Url::parse(&principal.issuer)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "Gateway owner".into());
    let account_hint = principal
        .subject
        .chars()
        .take(2)
        .chain("•••".chars())
        .collect();
    Ok(PendingEnrollment {
        enrollment_id,
        owner_display: OwnerDisplay {
            issuer_display,
            account_hint,
        },
        confirm_by: expires,
    })
}
struct Pending {
    key: String,
    owner: String,
    platform: String,
    name: String,
    created: i64,
    expires: i64,
}
fn pending(
    tx: &Transaction<'_>,
    request: &PairConfirmRequest,
    now: i64,
    origin: &str,
) -> Result<Pending> {
    if request.enrollment_id.len() != 26 || ulid::Ulid::from_string(&request.enrollment_id).is_err()
    {
        return Err(PairingError::Invalid);
    }
    let pending:Option<Pending>=tx.query_row("SELECT public_key,owner,platform,display_name,created,expires FROM pairing_pending WHERE enrollment_id=?1",[&request.enrollment_id],|r|Ok(Pending{key:r.get(0)?,owner:r.get(1)?,platform:r.get(2)?,name:r.get(3)?,created:r.get(4)?,expires:r.get(5)?})).optional()?;
    let pending = pending.ok_or(PairingError::Invalid)?;
    verify_key_proof(
        &request.device_key_proof,
        KeyProofPurpose::EnrollConfirm,
        origin,
        &pending.key,
        &BTreeMap::from([("enrollment_id".into(), request.enrollment_id.clone())]),
        now,
    )
    .map_err(|_| PairingError::Invalid)?;
    Ok(pending)
}
fn read_device(connection: &Connection, id: &str) -> Result<Option<PairedDevice>> {
    let row:Option<(String,String,String,String,String,i64,i64)>=connection.query_row("SELECT device_id,public_key,owner,platform,display_name,enrolled,connection_count FROM pairing_devices WHERE device_id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
    row.map(
        |(
            device_id,
            public_key_hex,
            owner,
            platform,
            display_name,
            enrolled_at,
            connection_count,
        )| {
            Ok(PairedDevice {
                device_id,
                public_key_hex,
                owner: serde_json::from_str(&owner).map_err(|_| PairingError::Storage)?,
                platform,
                display_name,
                enrolled_at,
                connection_count,
            })
        },
    )
    .transpose()
}

fn validate_time(now: i64) -> Result<()> {
    // Unix milliseconds must remain nonnegative and exactly representable by
    // RFC8785/I-JSON, including the returned code expiry. No clock input panic.
    if !(0..=9_007_199_254_740_991 - CODE_TTL).contains(&now) {
        return Err(PairingError::Storage);
    }
    Ok(())
}

fn lookup_session(
    connection: &Connection,
    id: &str,
    key: &str,
    token: &str,
    owner: &Principal,
) -> Result<PairedDevice> {
    use subtle::ConstantTimeEq;
    if token.len() != 64 {
        return Err(PairingError::Denied);
    }
    let device = read_device(connection, id)?.ok_or(PairingError::Denied)?;
    check_key_binding(
        connection,
        key,
        &serde_json::to_string(owner).map_err(|_| PairingError::Storage)?,
    )?;
    if device.public_key_hex != key || &device.owner != owner {
        return Err(PairingError::Denied);
    }
    let hash: String = connection.query_row(
        "SELECT token_hash FROM pairing_devices WHERE device_id=?1",
        [id],
        |r| r.get(0),
    )?;
    let supplied = hex::encode(Sha256::digest(token.as_bytes()));
    if !bool::from(hash.as_bytes().ct_eq(supplied.as_bytes())) {
        return Err(PairingError::Denied);
    }
    Ok(device)
}

pub(crate) use oauth::DefaultTokenBinding;
