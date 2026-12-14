//! Explicit owner grant intent, not OAuth credentials or device policy.
//! Current owner UI deliberately supports one device per explicit grant. No
//! bootstrap/default grant, wildcard, first-party assertion or implicit widening.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGrant {
    pub client_id: String,
    pub device_ids: Vec<String>,
    pub scope: Vec<String>,
}
#[derive(Debug, Serialize)]
pub struct AgentGrant {
    pub grant_id: String,
    pub owner: Principal,
    pub client_id: String,
    pub device_ids: Vec<String>,
    pub scope: Vec<String>,
    pub grant_kind: &'static str,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    /// Set only when the owner page signed this grant. Unsigned grants do not expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
}

impl AgentGrant {
    /// An unsigned grant does not expire. A signed grant expires at `expires_at`.
    pub fn expired_at(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|expires| now > expires)
    }
}

/// Owner signature fields for one explicit grant. The device key check uses the
/// same canonical bytes as an approval. The gateway checks shape, expiry, and
/// that `args_digest` is this grant; it does not hold the owner's private key.
pub struct OwnerSignatureInput {
    pub request_id: String,
    pub args_digest: String,
    pub expires_at: i64,
    pub nonce: String,
    pub grant_signature: String,
    pub signer_id: String,
}
pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("CREATE TABLE IF NOT EXISTS agent_grants(grant_id TEXT PRIMARY KEY,owner TEXT NOT NULL,client_id TEXT NOT NULL,device_id TEXT NOT NULL,scope TEXT NOT NULL,created INTEGER NOT NULL,revoked INTEGER);
        CREATE INDEX IF NOT EXISTS agent_grants_owner ON agent_grants(owner,created);
        CREATE TABLE IF NOT EXISTS agent_grant_events(sequence INTEGER PRIMARY KEY,kind TEXT NOT NULL,grant_id TEXT NOT NULL,at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS owner_signed_grants(grant_id TEXT PRIMARY KEY,request_id TEXT NOT NULL,args_digest TEXT NOT NULL,nonce TEXT NOT NULL,expires_at INTEGER NOT NULL,grant_signature TEXT NOT NULL,signer_id TEXT NOT NULL);")?;
    Ok(())
}
fn validate(request: &mut CreateGrant) -> Result<()> {
    let client = url::Url::parse(&request.client_id).map_err(|_| PairingError::Invalid)?;
    if request.client_id.len() > 2048
        || client.scheme() != "https"
        || client.host_str().is_none()
        || !client.username().is_empty()
        || client.password().is_some()
        || client.fragment().is_some()
        || client.path() == "/"
        || request.device_ids.len() != 1
        || request.device_ids[0].len() > 128
        || request.scope.is_empty()
        || request.scope.len() > 32
    {
        return Err(PairingError::Invalid);
    }
    for tool in &request.scope {
        if tool.is_empty()
            || tool.len() > 64
            || !tool.as_bytes()[0].is_ascii_alphabetic()
            || (!matches!(
                tool.as_str(),
                fintether_protocol::environment::READ_SCOPE
                    | fintether_protocol::environment::PREPARE_SCOPE
                    | fintether_protocol::workspace::READ_SCOPE
                    | fintether_protocol::workspace::WRITE_SCOPE
                    | fintether_protocol::workspace::EXECUTE_SCOPE
            ) && !tool
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)))
        {
            return Err(PairingError::Invalid);
        }
    }
    request.scope.sort();
    if request.scope.windows(2).any(|w| w[0] == w[1]) {
        return Err(PairingError::Invalid);
    }
    Ok(())
}
pub(super) fn read(connection: &Connection, id: &str, owner: &Principal) -> Result<AgentGrant> {
    let (client_id, device_id, scope, created_at, revoked_at): (String,String,String,i64,Option<i64>) = connection.query_row(
        "SELECT client_id,device_id,scope,created,revoked FROM agent_grants WHERE grant_id=?1 AND owner=?2",
        params![id,owner_json(owner)?], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))
        .optional()?.ok_or(PairingError::Denied)?;
    let is_default: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM default_grant_ids WHERE grant_id=?1)",
        [id],
        |r| r.get(0),
    )?;
    let signed: Option<(i64, String, String)> = connection
        .query_row(
            "SELECT expires_at,grant_signature,signer_id FROM owner_signed_grants WHERE grant_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(AgentGrant {
        grant_id: id.into(),
        owner: owner.clone(),
        client_id,
        device_ids: vec![device_id],
        scope: serde_json::from_str(&scope).map_err(|_| PairingError::Storage)?,
        grant_kind: if is_default {
            "current_device_default"
        } else {
            "explicit"
        },
        created_at,
        revoked_at,
        expires_at: signed.as_ref().map(|row| row.0),
        grant_signature: signed.as_ref().map(|row| row.1.clone()),
        signer_id: signed.as_ref().map(|row| row.2.clone()),
    })
}
pub(super) fn owned_device(connection: &Connection, owner: &Principal, id: &str) -> Result<()> {
    let d = read_device(connection, id)?
        .filter(|d| &d.owner == owner)
        .ok_or(PairingError::Denied)?;
    let denied: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pairing_revoked WHERE public_key=?1)",
        [d.public_key_hex],
        |r| r.get(0),
    )?;
    if denied {
        return Err(PairingError::Denied);
    }
    Ok(())
}
impl PairingStore {
    /// Caller must first establish a fresh owner session and explicit consent.
    /// Identity metadata / redirect validation still belong to future OAuth.
    pub fn create_grant(
        &mut self,
        owner: &Principal,
        mut request: CreateGrant,
        now: i64,
    ) -> Result<AgentGrant> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = create_in_transaction(&tx, owner, &mut request, None, now)?;
        tx.commit()?;
        Ok(result)
    }
    /// Same as [`Self::create_grant`]. `signed` is required to be well formed
    /// for this grant body and to expire within 24 hours.
    pub fn create_grant_with_owner_signature(
        &mut self,
        owner: &Principal,
        mut request: CreateGrant,
        signed: Option<OwnerSignatureInput>,
        now: i64,
    ) -> Result<AgentGrant> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = create_in_transaction(&tx, owner, &mut request, signed.as_ref(), now)?;
        tx.commit()?;
        Ok(result)
    }
    pub fn list_grants(&self, owner: &Principal) -> Result<Vec<AgentGrant>> {
        let mut q = self.connection.prepare(
            "SELECT grant_id FROM agent_grants WHERE owner=?1 ORDER BY created,grant_id LIMIT 1000",
        )?;
        let ids = q
            .query_map([owner_json(owner)?], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| read(&self.connection, &id, owner))
            .collect()
    }
    /// A future resource caller must ALSO authenticate the MCP audience/role,
    /// validate credential lifetime and intersect with the device's live policy.
    /// This check alone is NOT an OAuth verifier or execution authorization.
    /// Current grant tool scope for MCP response enrichment (re-read at delivery time).
    pub(crate) fn live_grant_scopes(
        &self,
        owner: &Principal,
        grant_id: &str,
    ) -> Option<Vec<String>> {
        let grant = read(&self.connection, grant_id, owner).ok()?;
        (grant.revoked_at.is_none()).then_some(grant.scope)
    }

    #[cfg(test)]
    pub(crate) fn replace_grant_scope_for_test(
        &mut self,
        owner: &Principal,
        grant_id: &str,
        scope: Vec<String>,
    ) -> Result<()> {
        let encoded = serde_json::to_string(&scope).map_err(|_| PairingError::Storage)?;
        let n = self.connection.execute(
            "UPDATE agent_grants SET scope=?1 WHERE grant_id=?2 AND owner=?3",
            params![encoded, grant_id, owner_json(owner)?],
        )?;
        if n == 0 {
            return Err(PairingError::Denied);
        }
        Ok(())
    }

    pub fn check_grant(
        &self,
        owner: &Principal,
        client_id: &str,
        id: &str,
        device_id: &str,
        tool: &str,
    ) -> Result<AgentGrant> {
        let grant = read(&self.connection, id, owner)?;
        if grant.revoked_at.is_some()
            || grant.client_id != client_id
            || grant.device_ids != [device_id]
            || !grant.scope.iter().any(|t| t == tool)
        {
            return Err(PairingError::Denied);
        }
        owned_device(&self.connection, owner, device_id)?;
        Ok(grant)
    }
    pub fn revoke_grant(&mut self, owner: &Principal, id: &str, now: i64) -> Result<AgentGrant> {
        validate_time(now)?;
        if ulid::Ulid::from_string(id).is_err() {
            return Err(PairingError::Invalid);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let grant = read(&tx, id, owner)?;
        if grant.revoked_at.is_none() {
            tx.execute(
                "UPDATE agent_grants SET revoked=?2 WHERE grant_id=?1",
                params![id, now],
            )?;
            tx.execute(
                "INSERT INTO agent_grant_events(kind,grant_id,at) VALUES('grant_revoked',?1,?2)",
                params![id, now],
            )?;
        }
        super::defaults::disable(&tx, id, now)?;
        super::approvals::cancel_grant(&tx, id, now)?;
        let result = read(&tx, id, owner)?;
        tx.commit()?;
        Ok(result)
    }
}
pub(super) fn revoke_device(tx: &Transaction<'_>, id: &str, now: i64) -> Result<()> {
    let ids = tx
        .prepare("SELECT grant_id FROM agent_grants WHERE device_id=?1")?
        .query_map([id], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // Enrollment teardown is one durable authority transition, including real
    // token families and explicit default tombstones, not just grant lookup denial.
    tx.execute("UPDATE oauth_families SET revoked=1 WHERE grant_id IN (SELECT grant_id FROM agent_grants WHERE device_id=?1)", [id])?;
    for grant in ids {
        super::defaults::disable(tx, &grant, now)?;
        super::approvals::cancel_grant(tx, &grant, now)?;
    }
    tx.execute("INSERT INTO agent_grant_events(kind,grant_id,at) SELECT 'grant_revoked',grant_id,?2 FROM agent_grants WHERE device_id=?1 AND revoked IS NULL",params![id,now])?;
    tx.execute(
        "UPDATE agent_grants SET revoked=?2 WHERE device_id=?1 AND revoked IS NULL",
        params![id, now],
    )?;
    Ok(())
}

pub(super) fn create_in_transaction(
    tx: &Transaction<'_>,
    owner: &Principal,
    request: &mut CreateGrant,
    signed: Option<&OwnerSignatureInput>,
    now: i64,
) -> Result<AgentGrant> {
    validate_time(now)?;
    validate(request)?;
    if let Some(signed) = signed {
        validate_owner_signature(request, signed, now)?;
    }
    owned_device(tx, owner, &request.device_ids[0])?;
    let scope = serde_json::to_string(&request.scope).map_err(|_| PairingError::Storage)?;
    let prior: Option<String> = tx.query_row("SELECT grant_id FROM agent_grants WHERE owner=?1 AND client_id=?2 AND device_id=?3 AND scope=?4 AND revoked IS NULL AND NOT EXISTS(SELECT 1 FROM default_grant_ids d WHERE d.grant_id=agent_grants.grant_id)",params![owner_json(owner)?,request.client_id,request.device_ids[0],scope],|r|r.get(0)).optional()?;
    if let Some(id) = prior {
        return read(tx, &id, owner);
    }
    let count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM agent_grants WHERE owner=?1",
        [owner_json(owner)?],
        |r| r.get(0),
    )?;
    if count >= 1000 {
        return Err(PairingError::Limited);
    }
    let id = ulid::Ulid::new().to_string();
    tx.execute(
        "INSERT INTO agent_grants VALUES(?1,?2,?3,?4,?5,?6,NULL)",
        params![
            id,
            owner_json(owner)?,
            request.client_id,
            request.device_ids[0],
            scope,
            now
        ],
    )?;
    tx.execute(
        "INSERT INTO agent_grant_events(kind,grant_id,at) VALUES('grant_created',?1,?2)",
        params![id, now],
    )?;
    if let Some(signed) = signed {
        accept_owner_signature(tx, &id, request, signed, now)?;
    }
    read(tx, &id, owner)
}

fn validate_owner_signature(
    request: &CreateGrant,
    signed: &OwnerSignatureInput,
    now: i64,
) -> Result<()> {
    if signed.request_id.len() != 26
        || !signed.request_id.bytes().all(|b| b.is_ascii_alphanumeric())
        || signed.nonce.len() != 32
        || !signed
            .nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || signed.expires_at <= now
        || signed.expires_at
            > now.saturating_add(
                fintether_protocol::owner_read::OWNER_SIGNED_GRANT_MAX_MS
                    + fintether_protocol::owner_read::OWNER_SIGNED_GRANT_SKEW_MS,
            )
        || !fintether_protocol::owner_read::owner_grant_fields_well_formed(
            Some(&signed.grant_signature),
            Some(&signed.signer_id),
        )
    {
        return Err(PairingError::Invalid);
    }
    let expected = fintether_protocol::owner_read::owner_grant_args_digest(
        &request.client_id,
        &request.device_ids[0],
        &request.scope,
    )
    .map_err(|_| PairingError::Invalid)?;
    if signed.args_digest != expected {
        return Err(PairingError::Invalid);
    }
    Ok(())
}

fn accept_owner_signature(
    tx: &Transaction<'_>,
    grant_id: &str,
    request: &CreateGrant,
    signed: &OwnerSignatureInput,
    now: i64,
) -> Result<()> {
    validate_owner_signature(request, signed, now)?;
    tx.execute(
        "INSERT INTO owner_signed_grants(grant_id,request_id,args_digest,nonce,expires_at,grant_signature,signer_id) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            grant_id,
            signed.request_id,
            signed.args_digest,
            signed.nonce,
            signed.expires_at,
            signed.grant_signature,
            signed.signer_id
        ],
    )?;
    Ok(())
}

#[cfg(all(test, unix))]
mod emergency_unpair_tests {
    use super::*;
    fn setup() -> (tempfile::TempDir, PairingStore) {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let s =
            PairingStore::open(d.path().join("owner.sqlite3"), "https://localhost:49995").unwrap();
        // Storage-only transaction fixtures, NOT issued credentials or owner authentication.
        for (g, dev) in [
            ("default-old", "old"),
            ("explicit-old", "old"),
            ("other-grant", "other"),
        ] {
            s.connection.execute("INSERT INTO agent_grants VALUES(?1,'owner','client',?2,'[\"fs_write\"]',1,NULL)",params![g,dev]).unwrap();
            s.connection
                .execute(
                    "INSERT INTO oauth_families VALUES(?1,?2,'client',999999,0)",
                    params![format!("family-{g}"), g],
                )
                .unwrap();
        }
        s.connection
            .execute("INSERT INTO default_grant_ids VALUES('default-old')", [])
            .unwrap();
        s.connection.execute("INSERT INTO device_defaults VALUES('owner','client','old','default-old','[\"fs_write\"]',0)",[]).unwrap();
        (d, s)
    }
    #[test]
    fn device_removal_atomically_fences_default_and_all_device_families() {
        let (_d, mut s) = setup();
        let tx = s.connection.transaction().unwrap();
        revoke_device(&tx, "old", 100).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            s.connection
                .query_row(
                    "SELECT disabled FROM device_defaults WHERE device_id='old'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1,
            "unpair must retain an explicit disabled default tombstone"
        );
        assert_eq!(s.connection.query_row("SELECT count(*) FROM oauth_families WHERE grant_id IN ('default-old','explicit-old') AND revoked=1",[],|r|r.get::<_,i64>(0)).unwrap(),2,"all old device families must be durably revoked");
        assert_eq!(
            s.connection
                .query_row(
                    "SELECT revoked FROM oauth_families WHERE grant_id='other-grant'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
    #[test]
    fn device_removal_storage_fault_rolls_back_the_whole_authority_transition() {
        let (_d, mut s) = setup();
        s.connection.execute_batch("CREATE TRIGGER owned_abort_family BEFORE UPDATE OF revoked ON oauth_families WHEN NEW.revoked=1 BEGIN SELECT RAISE(ABORT,'owned transaction fault'); END;").unwrap();
        {
            let tx = s.connection.transaction().unwrap();
            assert!(
                revoke_device(&tx, "old", 100).is_err(),
                "family invalidation participates in removal transaction"
            );
        }
        assert_eq!(
            s.connection
                .query_row(
                    "SELECT count(*) FROM agent_grants WHERE revoked IS NOT NULL",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            s.connection
                .query_row("SELECT disabled FROM device_defaults", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            s.connection
                .query_row(
                    "SELECT count(*) FROM oauth_families WHERE revoked!=0",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
}
