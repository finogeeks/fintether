//! Durable canonical approval/read outcomes. Mutable execution is never authorized.
use super::*;
use fintether_protocol::owner_read::{NeedsApproval, ReadCall};
use serde::Deserialize;
pub(crate) struct ApprovalKeys {
    pub device_key: String,
    pub gateway_signing_key_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub owner: Principal,
    pub client_id: String,
    pub client_name: String,
    pub grant_id: String,
    pub device_key: String,
    pub gateway_signing_key_id: String,
    pub call: ReadCall,
    pub needs: NeedsApproval,
    pub state: String,
    pub decided_at: Option<i64>,
    #[serde(default)]
    pub result: Option<fintether_protocol::owner_read::ReadResult>,
    /// Owner signature over the approval, stored only for an approve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_signature: Option<String>,
    /// Signer id that goes with `grant_signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
}
pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("CREATE TABLE IF NOT EXISTS standard_approvals(request_id TEXT PRIMARY KEY,owner TEXT NOT NULL,grant_id TEXT NOT NULL,device_id TEXT NOT NULL,call_id TEXT NOT NULL,state TEXT NOT NULL,expires INTEGER NOT NULL,record TEXT NOT NULL,UNIQUE(grant_id,call_id)); CREATE TABLE IF NOT EXISTS standard_terminal_ack_cursors(owner TEXT NOT NULL,device_id TEXT NOT NULL,last_rowid INTEGER NOT NULL,PRIMARY KEY(owner,device_id)); CREATE TABLE IF NOT EXISTS standard_terminal_ack_receipts(request_id TEXT PRIMARY KEY,request_digest TEXT NOT NULL,result_digest TEXT NOT NULL,confirmed INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS standard_approval_events(sequence INTEGER PRIMARY KEY,request_id TEXT NOT NULL,kind TEXT NOT NULL,at INTEGER NOT NULL);")?;
    Ok(())
}
pub(super) fn load(c: &Connection, id: &str, owner: &Principal) -> Result<ApprovalRecord> {
    let row: Option<(String, String, String)> = c
        .query_row(
            "SELECT record,state,owner FROM standard_approvals WHERE request_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (text, state, saved_owner) = row.ok_or(PairingError::NotFound)?;
    if saved_owner != owner_json(owner)? {
        return Err(PairingError::Denied);
    }
    let mut r: ApprovalRecord = serde_json::from_str(&text).map_err(|_| PairingError::Storage)?;
    r.state = state;
    Ok(r)
}

pub(super) fn live(c: &Connection, r: &ApprovalRecord) -> Result<bool> {
    let grant = grants::read(c, &r.grant_id, &r.owner)?;
    let enrolled = match grants::owned_device(c, &r.owner, &r.call.device_id) {
        Ok(()) => true,
        Err(PairingError::Denied) => false,
        Err(e) => return Err(e),
    };
    Ok(enrolled
        && grant.revoked_at.is_none()
        && grant.client_id == r.client_id
        && grant.device_ids == [r.call.device_id.as_str()]
        && grant.scope.iter().any(|s| s == &r.call.tool)
        && read_device(c, &r.call.device_id)?
            .is_some_and(|d| d.owner == r.owner && d.public_key_hex == r.device_key))
}
fn save(tx: &Transaction<'_>, r: &ApprovalRecord, now: i64) -> Result<()> {
    let record = serde_json::to_string(r).map_err(|_| PairingError::Storage)?;
    if record.len() > 32768 {
        return Err(PairingError::Limited);
    }
    tx.execute(
        "UPDATE standard_approvals SET state=?2,record=?3 WHERE request_id=?1",
        params![r.needs.request_id, r.state, record],
    )?;
    tx.execute(
        "INSERT INTO standard_approval_events(request_id,kind,at) VALUES(?1,?2,?3)",
        params![r.needs.request_id, r.state, now],
    )?;
    Ok(())
}
pub(super) fn refreshed(
    tx: &Transaction<'_>,
    mut r: ApprovalRecord,
    now: i64,
) -> Result<ApprovalRecord> {
    if matches!(
        r.state.as_str(),
        "pending" | "approved" | "executing" | "deciding"
    ) {
        let grant_expired = grants::read(tx, &r.grant_id, &r.owner)
            .map(|grant| grant.expired_at(now))
            .unwrap_or(false);
        let new = if !live(tx, &r)? || grant_expired {
            Some("cancelled")
        } else if now > r.needs.expires_at {
            Some("expired")
        } else {
            None
        };
        if let Some(state) = new {
            r.state = state.into();
            save(tx, &r, now)?;
        }
    }
    Ok(r)
}
fn stored_ack(
    c: &Connection,
    owner: &Principal,
    device: &str,
    id: &str,
    key: &str,
    now: i64,
) -> Result<Option<(ReadCall, fintether_protocol::owner_read::ResultAck)>> {
    let r = load(c, id, owner)?;
    if r.owner != *owner
        || r.call.device_id != device
        || r.gateway_signing_key_id != key
        || now > r.needs.expires_at
        || !live(c, &r)?
        || matches!(
            r.state.as_str(),
            "pending" | "approved" | "executing" | "deciding"
        )
    {
        return Ok(None);
    }
    let Some(result) = r.result else {
        return Ok(None);
    };
    if !r.needs.binds(&r.call) || !result.matches(&r.call) || result.approval.is_some() {
        return Err(PairingError::Denied);
    }
    Ok(Some((
        r.call,
        result.ack().map_err(|_| PairingError::Invalid)?,
    )))
}
impl PairingStore {
    pub(crate) fn pause_approval(
        &mut self,
        owner: &Principal,
        access: &str,
        call: ReadCall,
        needs: NeedsApproval,
        keys: ApprovalKeys,
        now: i64,
    ) -> Result<ApprovalRecord> {
        let context = self.authorize_mcp(owner, access, now)?;
        if !context.authorizes_file(&call)
            || !needs.binds(&call)
            || ulid::Ulid::from_string(&needs.request_id).is_err()
            || needs.expires_at <= now
            || needs.expires_at > now.saturating_add(601000)
        {
            return Err(PairingError::Denied);
        }
        let metadata: String = self.connection.query_row(
            "SELECT metadata FROM oauth_clients WHERE client_id=?1",
            [&call.client_id],
            |r| r.get(0),
        )?;
        let client_name = serde_json::from_str::<ClientRegistration>(&metadata)
            .map_err(|_| PairingError::Storage)?
            .client_name;
        let record = ApprovalRecord {
            owner: owner.clone(),
            client_id: call.client_id.clone(),
            client_name,
            grant_id: call.grant_id.clone(),
            device_key: keys.device_key,
            gateway_signing_key_id: keys.gateway_signing_key_id,
            call,
            needs,
            state: "pending".into(),
            decided_at: None,
            result: None,
            grant_signature: None,
            signer_id: None,
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !live(&tx, &record)? {
            return Err(PairingError::Denied);
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT request_id FROM standard_approvals WHERE grant_id=?1 AND call_id=?2",
                params![record.grant_id, record.call.call_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            let old = load(&tx, &id, owner)?;
            if old.needs != record.needs
                || old.device_key != record.device_key
                || old.gateway_signing_key_id != record.gateway_signing_key_id
            {
                return Err(PairingError::Conflict);
            }
            tx.commit()?;
            return Ok(old);
        }
        tx.execute("UPDATE standard_approvals SET state='expired' WHERE state IN ('pending','approved','executing','deciding') AND expires<?1",[now])?;
        let (grant_count,device_count,total):(i64,i64,i64)=tx.query_row("SELECT sum(CASE WHEN grant_id=?1 AND state IN ('pending','approved','executing','deciding') THEN 1 ELSE 0 END),sum(CASE WHEN device_id=?2 AND state IN ('pending','approved','executing','deciding') THEN 1 ELSE 0 END),count(*) FROM standard_approvals",params![record.grant_id,record.call.device_id],|r|Ok((r.get::<_,Option<i64>>(0)?.unwrap_or(0),r.get::<_,Option<i64>>(1)?.unwrap_or(0),r.get(2)?)))?;
        if grant_count >= 5 || device_count >= 16 || total >= 10000 {
            return Err(PairingError::Limited);
        }
        let text = serde_json::to_string(&record).map_err(|_| PairingError::Storage)?;
        if text.len() > 16384 {
            return Err(PairingError::Invalid);
        }
        tx.execute(
            "INSERT INTO standard_approvals VALUES(?1,?2,?3,?4,?5,'pending',?6,?7)",
            params![
                record.needs.request_id,
                owner_json(owner)?,
                record.grant_id,
                record.call.device_id,
                record.call.call_id,
                record.needs.expires_at,
                text
            ],
        )?;
        save(&tx, &record, now)?;
        tx.commit()?;
        Ok(record)
    }
    pub(crate) fn cancel_approval(
        &mut self,
        owner: &Principal,
        access: &str,
        id: &str,
        now: i64,
    ) -> Result<ApprovalRecord> {
        let context = self.authorize_mcp(owner, access, now)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut r = load(&tx, id, owner)?;
        if ulid::Ulid::from_string(id).is_err()
            || r.owner != *owner
            || r.client_id != context.client_id()
            || r.grant_id != context.grant_id()
            || !context.authorizes_file(&r.call)
            || !live(&tx, &r)?
            || now > r.needs.expires_at
            || !matches!(r.state.as_str(), "pending" | "approved")
        {
            return Err(PairingError::NotFound);
        }
        r.state = "cancelled".into();
        r.result = None;
        save(&tx, &r, now)?;
        tx.commit()?;
        Ok(r)
    }
    /// Termination only: a revoked grant must not prevent scoped pause deletion.
    pub(crate) fn cancelled_pauses(
        &mut self,
        owner: &Principal,
        device: &str,
        public: &str,
        signing: &str,
        ids: &[String],
        now: i64,
    ) -> Result<Vec<ApprovalRecord>> {
        if ids.len() > 16 {
            return Err(PairingError::Limited);
        }
        if !read_device(&self.connection, device)?
            .is_some_and(|d| d.owner == *owner && d.public_key_hex == public)
        {
            return Err(PairingError::Denied);
        }
        let mut stops = Vec::new();
        for id in ids {
            let r = match self.approval_detail(owner, id, now) {
                Ok(r) => r,
                Err(PairingError::NotFound) => continue,
                Err(e) => return Err(e),
            };
            if r.owner != *owner
                || r.call.device_id != device
                || r.device_key != public
                || r.gateway_signing_key_id != signing
            {
                return Err(PairingError::Denied);
            }
            if matches!(r.state.as_str(), "cancelled" | "expired") || r.result.is_some() {
                stops.push(r);
            }
        }
        Ok(stops)
    }
    pub fn approval_detail(
        &mut self,
        owner: &Principal,
        id: &str,
        now: i64,
    ) -> Result<ApprovalRecord> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let r = load(&tx, id, owner)?;
        let r = refreshed(&tx, r, now)?;
        tx.commit()?;
        Ok(r)
    }
    pub fn decide_approval(
        &mut self,
        owner: &Principal,
        id: &str,
        digest: &str,
        decision: &str,
        key_id: &str,
        now: i64,
    ) -> Result<ApprovalRecord> {
        self.decide_approval_with_grant_signature(
            owner, id, digest, decision, key_id, now, None, None,
        )
    }

    /// Same as [`Self::decide_approval`]. On approve, stores a well-formed
    /// owner grant signature so the device can verify it. Deny stores neither.
    pub fn decide_approval_with_grant_signature(
        &mut self,
        owner: &Principal,
        id: &str,
        digest: &str,
        decision: &str,
        key_id: &str,
        now: i64,
        grant_signature: Option<String>,
        signer_id: Option<String>,
    ) -> Result<ApprovalRecord> {
        if !matches!(decision, "approve" | "deny") {
            return Err(PairingError::Invalid);
        }
        if !fintether_protocol::owner_read::owner_grant_fields_well_formed(
            grant_signature.as_deref(),
            signer_id.as_deref(),
        ) {
            return Err(PairingError::Invalid);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let r = load(&tx, id, owner)?;
        let mut r = refreshed(&tx, r, now)?;
        if matches!(r.state.as_str(), "expired" | "cancelled") {
            tx.commit()?;
            return Err(PairingError::Expired);
        }
        if r.state != "pending" || r.needs.args_digest != digest {
            return Err(PairingError::Conflict);
        }
        if r.gateway_signing_key_id != key_id {
            r.state = "cancelled".into();
            save(&tx, &r, now)?;
            tx.commit()?;
            return Err(PairingError::Expired);
        }
        r.state = if decision == "approve" {
            "approved"
        } else {
            "denied"
        }
        .into();
        r.decided_at = Some(now);
        if decision == "approve" {
            r.grant_signature = grant_signature;
            r.signer_id = signer_id;
        }
        save(&tx, &r, now)?;
        tx.commit()?;
        Ok(r)
    }

    // Only called after the owner decision audit append. Never replay an uncertain send.
    pub(crate) fn start_approval(
        &mut self,
        owner: &Principal,
        id: &str,
        now: i64,
    ) -> Result<ApprovalRecord> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut r = refreshed(&tx, load(&tx, id, owner)?, now)?;
        if !matches!(r.state.as_str(), "approved" | "denied") {
            tx.commit()?;
            return Err(PairingError::Conflict);
        }
        if now > r.needs.expires_at || !live(&tx, &r)? {
            r.state = "cancelled".into();
            save(&tx, &r, now)?;
            tx.commit()?;
            return Err(PairingError::Expired);
        }
        r.state = if r.state == "approved" {
            "executing"
        } else {
            "deciding"
        }
        .into();
        save(&tx, &r, now)?;
        tx.commit()?;
        Ok(r)
    }
    pub(crate) fn check_approval_dispatch(
        &mut self,
        owner: &Principal,
        d: &fintether_protocol::owner_read::ApprovalDispatch,
        key: &str,
        now: i64,
    ) -> Result<()> {
        let r = self.approval_detail(owner, &d.decision.request_id, now)?;
        if !matches!(r.state.as_str(), "executing" | "deciding")
            || r.gateway_signing_key_id != key
            || !live(&self.connection, &r)?
            || r.call.digest().map_err(|_| PairingError::Invalid)?
                != d.call.digest().map_err(|_| PairingError::Invalid)?
            || !d.decision.binds(&r.needs)
            || d.decision.grant_signature != r.grant_signature
            || d.decision.signer_id != r.signer_id
            || d.decision.decided_at != r.decided_at.unwrap_or(0)
            || ((r.state == "executing") != (d.decision.decision == "approve"))
        {
            return Err(PairingError::Denied);
        }
        Ok(())
    }
    pub(crate) fn finish_approval(
        &mut self,
        owner: &Principal,
        id: &str,
        result: Option<fintether_protocol::owner_read::ReadResult>,
        now: i64,
    ) -> Result<()> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut r = load(&tx, id, owner)?;
        if !matches!(r.state.as_str(), "executing" | "deciding") {
            return Err(PairingError::Conflict);
        }
        if result.is_none() && live(&tx, &r)? && now <= r.needs.expires_at {
            // Await a DATA-only probe, never redispatch a consumed execution decision.
            tx.commit()?;
            return Ok(());
        }
        if !live(&tx, &r)? || now > r.needs.expires_at || result.is_none() {
            r.state = "cancelled".into();
            r.result = None;
        } else {
            let result = result.ok_or(PairingError::Invalid)?;
            if r.needs.long_running
                && result.approval.is_none()
                && result.error_code.is_none()
                && result
                    .result
                    .as_ref()
                    .and_then(|v| v.get("status"))
                    .and_then(|v| v.as_str())
                    == Some("accepted")
            {
                // Non-terminal: approved long-running work has started.
                tx.commit()?;
                return Ok(());
            }
            if !result.matches(&r.call)
                || result.approval.is_some()
                || (r.state == "deciding" && result.result.is_some())
            {
                return Err(PairingError::Denied);
            }
            r.state = if result.result.is_some() {
                "succeeded"
            } else {
                match result.error_code.as_deref() {
                    Some("approval_denied") => "denied",
                    Some("cancelled") => "cancelled",
                    Some("timed_out") => "expired",
                    Some("approval_stale") => "approval_stale",
                    _ => "failed",
                }
            }
            .into();
            r.result = Some(result);
        }
        save(&tx, &r, now)?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn reconcile_approvals(
        &mut self,
        owner: &Principal,
        device: &str,
        ids: &[String],
        now: i64,
    ) -> Result<()> {
        if ids.len() > 16 || ids.iter().any(|id| ulid::Ulid::from_string(id).is_err()) {
            return Err(PairingError::Invalid);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending: Vec<String> = {
            let mut q=tx.prepare("SELECT request_id FROM standard_approvals WHERE owner=?1 AND device_id=?2 AND state IN ('pending','approved','executing','deciding')")?;
            let rows = q.query_map(params![owner_json(owner)?, device], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for id in pending {
            let mut r = load(&tx, &id, owner)?;
            if matches!(r.state.as_str(), "executing" | "deciding") {
                continue;
            }
            // Preserve the canonical current-authority/strict-expiry result
            // before classifying a missing live-process pause as lost.
            r = refreshed(&tx, r, now)?;
            if !matches!(r.state.as_str(), "pending" | "approved") {
                continue;
            }
            if !ids.contains(&id) {
                r.state = "cancelled".into();
                r.result = None;
                save(&tx, &r, now)?;
            }
        }
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn pending_terminal_results(
        &self,
        owner: &Principal,
        device: &str,
    ) -> Result<Vec<ApprovalRecord>> {
        let mut q=self.connection.prepare("SELECT request_id FROM standard_approvals WHERE owner=?1 AND device_id=?2 AND state IN ('executing','deciding') LIMIT 16")?;
        let ids = q
            .query_map(params![owner_json(owner)?, device], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ids.iter()
            .map(|id| load(&self.connection, id, owner))
            .collect()
    }
    /// Only durable terminal DATA generates a deletion ACK, never execution authority.
    pub(crate) fn terminal_ack_candidates(
        &mut self,
        owner: &Principal,
        device: &str,
        now: i64,
    ) -> Result<Vec<String>> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner = owner_json(owner)?;
        let cursor:Option<i64>=tx.query_row("SELECT last_rowid FROM standard_terminal_ack_cursors WHERE owner=?1 AND device_id=?2",params![owner,device],|r|r.get(0)).optional()?;
        let mut after = cursor.unwrap_or(0);
        let mut selected = Vec::new();
        for _ in 0..2 {
            {
                let mut q=tx.prepare("SELECT s.rowid,s.request_id FROM standard_approvals s WHERE s.owner=?1 AND s.device_id=?2 AND s.rowid>?3 AND s.state NOT IN ('pending','approved','executing','deciding') AND s.expires>=?4 AND NOT EXISTS(SELECT 1 FROM standard_terminal_ack_receipts a WHERE a.request_id=s.request_id) ORDER BY s.rowid ASC LIMIT 16")?;
                selected = q
                    .query_map(params![owner, device, after, now], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
            }
            if !selected.is_empty() {
                break;
            }
            after = 0;
        }
        if let Some((last, _)) = selected.last() {
            tx.execute("INSERT INTO standard_terminal_ack_cursors VALUES(?1,?2,?3) ON CONFLICT(owner,device_id) DO UPDATE SET last_rowid=excluded.last_rowid",params![owner,device,last])?;
        }
        tx.commit()?;
        Ok(selected.into_iter().map(|(_, id)| id).collect())
    }
    pub(crate) fn confirm_terminal_ack(
        &mut self,
        owner: &Principal,
        device: &str,
        key: &str,
        ack: &fintether_protocol::owner_read::ResultAck,
        now: i64,
    ) -> Result<ReadCall> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids = {
            let mut q=tx.prepare("SELECT request_id FROM standard_approvals WHERE owner=?1 AND device_id=?2 AND call_id=?3 LIMIT 2")?;
            let rows = q.query_map(params![owner_json(owner)?, device, ack.call_id], |r| {
                r.get::<_, String>(0)
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        if ids.len() != 1 {
            return Err(PairingError::Denied);
        }
        let (call, expected) =
            stored_ack(&tx, owner, device, &ids[0], key, now)?.ok_or(PairingError::Denied)?;
        if ack.request_digest != expected.request_digest
            || ack.result_digest != expected.result_digest
        {
            return Err(PairingError::Denied);
        }
        tx.execute("INSERT INTO standard_terminal_ack_receipts VALUES(?1,?2,?3,?4) ON CONFLICT(request_id) DO NOTHING",params![ids[0],ack.request_digest,ack.result_digest,now])?;
        tx.commit()?;
        Ok(call)
    }
    pub(crate) fn stored_terminal_ack(
        &self,
        owner: &Principal,
        device: &str,
        id: &str,
        key: &str,
        now: i64,
    ) -> Result<Option<(ReadCall, fintether_protocol::owner_read::ResultAck)>> {
        stored_ack(&self.connection, owner, device, id, key, now)
    }
    pub(crate) fn poll_approval(
        &mut self,
        owner: &Principal,
        grant: &str,
        id: &str,
        now: i64,
    ) -> Result<ApprovalRecord> {
        let r = self.approval_detail(owner, id, now)?;
        if r.grant_id != grant || !live(&self.connection, &r)? {
            return Err(PairingError::NotFound);
        }
        if now > r.needs.expires_at {
            return Err(PairingError::Expired);
        }
        Ok(r)
    }
}
pub(super) fn cancel_grant(tx: &Transaction<'_>, id: &str, now: i64) -> Result<()> {
    tx.execute("INSERT INTO standard_approval_events(request_id,kind,at) SELECT request_id,'cancelled',?2 FROM standard_approvals WHERE grant_id=?1 AND state IN ('pending','approved','executing','deciding')",params![id,now])?;
    tx.execute("UPDATE standard_approvals SET state='cancelled' WHERE grant_id=?1 AND state IN ('pending','approved','executing','deciding')",[id])?;
    Ok(())
}
