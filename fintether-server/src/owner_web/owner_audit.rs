//! Private chained owner-mode audit. No credentials, metadata bodies or query
//! values. Exact client identifiers correlate through a domain-separated digest.
use super::*;
use fintether_audit::{ChainedJsonl, JsonlOptions};
use sha2::{Digest, Sha256};
pub(super) struct OwnerAudit(Mutex<Option<ChainedJsonl>>);
impl OwnerAudit {
    pub(super) fn open(path: &Path) -> anyhow::Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let meta = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "invalid owner audit file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            anyhow::ensure!(
                meta.permissions().mode() & 0o777 == 0o600,
                "private owner audit required"
            );
        }
        anyhow::ensure!(
            fintether_audit::verify_chain(path)?.ok,
            "owner audit verification failed"
        );
        Ok(Self(Mutex::new(Some(ChainedJsonl::open(
            path.to_path_buf(),
            JsonlOptions::default(),
        )?))))
    }
    fn record(&self, kind: &str, payload: serde_json::Value) -> anyhow::Result<()> {
        let mut chain = self.0.lock();
        let result = chain
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("owner audit unavailable"))?
            .append(kind, payload);
        if result.is_err() {
            *chain = None;
        }
        result.map(|_| ())
    }
    pub(super) fn owner_app(
        &self,
        kind: &str,
        owner: &Principal,
        client: &str,
        result: &str,
    ) -> anyhow::Result<()> {
        self.record(kind,serde_json::json!({"owner":owner,"client_id_digest":client_digest(client),"result":result}))
    }
    pub(super) fn approval(&self, r: &crate::pairing_store::ApprovalRecord) -> anyhow::Result<()> {
        self.record("approval",serde_json::json!({"owner":r.owner,"request_id":r.needs.request_id,"call_id":r.call.call_id,"grant_id":format!("id:{}",r.grant_id),"device_id":r.call.device_id,"tool":r.call.tool,"args_digest":r.needs.args_digest,"state":r.state,"client_id_digest":format!("sha256:{}",hex::encode(Sha256::digest([b"cimd-client\0".as_slice(),r.client_id.as_bytes()].concat()))),"policy_version":r.needs.policy_version}))
    }
    /// One Standard-path call: which agent asked which device for which
    /// entry, and how it ended. Argument values and output stay out.
    pub(super) fn standard_call(
        &self,
        client_id: &str,
        device_id: &str,
        tool: &str,
        call_id: &str,
        args_digest: &str,
        result: &str,
    ) -> anyhow::Result<()> {
        self.record("standard_call",serde_json::json!({"call_id":call_id,"client_id":safe_url(client_id),"client_id_digest":client_digest(client_id),"device_id":device_id,"tool":tool,"args_digest":args_digest,"result":result}))
    }
    pub(super) fn standard_revoke(
        &self,
        client_id: &str,
        device_id: &str,
        result: &str,
    ) -> anyhow::Result<()> {
        self.record("standard_revoke",serde_json::json!({"client_id":safe_url(client_id),"client_id_digest":client_digest(client_id),"device_id":device_id,"result":result}))
    }
    pub(super) fn read(
        &self,
        c: &fintether_protocol::owner_read::ReadCall,
        result: &str,
    ) -> anyhow::Result<()> {
        self.record("tool_read",serde_json::json!({"request_id":c.call_id,"call_id":c.call_id,"client_id":safe_url(&c.client_id),"client_id_digest":client_digest(&c.client_id),"grant_id":format!("id:{}",c.grant_id),"device_id":c.device_id,"tool":c.tool,"args_digest":c.args_digest,"result":result}))
    }
    pub(super) fn environment(
        &self,
        c: &fintether_protocol::environment::Call,
        result: &str,
    ) -> anyhow::Result<()> {
        use fintether_protocol::environment::Operation;
        let (operation, recipe_id, workspace_id, plan_id, preparation_id) = match &c.operation {
            Operation::Workspace { request } => {
                ("workspace", None, Some(request.workspace_id()), None, None)
            }
            Operation::Discover {} => ("discover", None, None, None, None),
            Operation::CreateWorkspace { .. } => ("create_workspace", None, None, None, None),
            Operation::Plan {
                workspace_id,
                recipe_id,
            } => (
                "plan",
                Some(recipe_id.as_str()),
                Some(workspace_id.as_str()),
                None,
                None,
            ),
            Operation::Prepare {
                plan_id,
                plan_digest: _,
                idempotency_key: _,
            } => ("prepare", None, None, Some(plan_id.as_str()), None),
            Operation::Get { preparation_id } => {
                ("get", None, None, None, Some(preparation_id.as_str()))
            }
            Operation::Cancel { preparation_id } => {
                ("cancel", None, None, None, Some(preparation_id.as_str()))
            }
        };
        let mut payload = serde_json::json!({
            "request_id": c.request_id,
            "device_id": c.binding.device_id,
            "grant_id": c.binding.grant_id,
            "client_id_digest": client_digest(&c.binding.client_id),
            "scope": c.operation.scope(),
            "operation": operation,
            "request_digest": fintether_protocol::environment::digest(c),
            "result": result,
        });
        let Some(obj) = payload.as_object_mut() else {
            anyhow::bail!("environment audit payload");
        };
        if let Some(id) = recipe_id {
            obj.insert("recipe_id".into(), serde_json::json!(id));
        }
        if let Some(id) = workspace_id {
            obj.insert("workspace_id".into(), serde_json::json!(id));
        }
        if let Some(id) = plan_id {
            obj.insert("plan_id".into(), serde_json::json!(id));
        }
        if let Some(id) = preparation_id {
            obj.insert("preparation_id".into(), serde_json::json!(id));
        }
        self.record("environment", payload)
    }
    pub(super) fn mcp(
        &self,
        context: &crate::pairing_store::McpAuthorization,
        method: &str,
    ) -> anyhow::Result<String> {
        let request_id = uuid::Uuid::new_v4().to_string();
        self.record("mcp_request",serde_json::json!({"request_id":request_id,"owner":context.owner(),"client_id":safe_url(context.client_id()),"client_id_digest":client_digest(context.client_id()),"grant_id":format!("id:{}",context.grant_id()),"device_ids":[context.device().device_id],"method":method,"result":"authorized"}))?;
        Ok(request_id)
    }
    pub(super) fn cimd(
        &self,
        owner: &Principal,
        client_id: &str,
        result: &str,
        source: &str,
    ) -> anyhow::Result<()> {
        let safe_url = safe_url(client_id);
        let digest = client_digest(client_id);
        self.record("cimd_fetch_result",serde_json::json!({"request_id":uuid::Uuid::new_v4().to_string(),"owner":owner,"client_id":safe_url,"client_id_digest":digest,"result":result,"source":source,"grant_id":null}))?;
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn cimd_client_id_mismatch(
        &self,
        owner: &Principal,
        client_id: &str,
        grants: usize,
        families: usize,
        codes: usize,
        pending_deleted: usize,
        cimd_clients_deleted: usize,
    ) -> anyhow::Result<()> {
        self.record(
            "cimd_client_id_mismatch",
            serde_json::json!({
                "owner": owner,
                "client_id": safe_url(client_id),
                "client_id_digest": client_digest(client_id),
                "grants_revoked": grants,
                "families_revoked": families,
                "codes_deleted": codes,
                "pending_deleted": pending_deleted,
                "cimd_clients_deleted": cimd_clients_deleted,
            }),
        )
    }
    /// §10 enrollment lifecycle. Never logs pairing codes, proofs, or tokens.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pairing(
        &self,
        kind: &str,
        owner: &Principal,
        enrollment_id: Option<&str>,
        device_id: Option<&str>,
        public_key_hex: Option<&str>,
        path: &str,
        denylisted: Option<bool>,
    ) -> anyhow::Result<()> {
        let mut payload = serde_json::json!({
            "owner": owner,
            "path": path,
        });
        let obj = payload.as_object_mut().unwrap();
        if let Some(id) = enrollment_id {
            obj.insert(
                "enrollment_id".into(),
                serde_json::Value::String(id.to_owned()),
            );
        }
        if let Some(id) = device_id.filter(|s| !s.is_empty()) {
            obj.insert("device_id".into(), serde_json::Value::String(id.to_owned()));
        } else if let Some(hex) = public_key_hex {
            if let Some(id) = device_id_from_hex(hex) {
                obj.insert("device_id".into(), serde_json::Value::String(id));
            }
        }
        if let Some(hex) = public_key_hex {
            obj.insert(
                "device_public_digest".into(),
                serde_json::Value::String(device_public_digest(hex)),
            );
        }
        if let Some(flag) = denylisted {
            obj.insert("denylisted".into(), serde_json::Value::Bool(flag));
        }
        self.record(kind, payload)
    }
    pub(super) fn grant_revoke(
        &self,
        grant: &crate::pairing_store::AgentGrant,
    ) -> anyhow::Result<()> {
        self.record(
            "grant_revoke",
            serde_json::json!({
                "owner": grant.owner,
                "grant_id": format!("id:{}", grant.grant_id),
                "client_id": safe_url(&grant.client_id),
                "client_id_digest": client_digest(&grant.client_id),
                "device_ids": grant.device_ids,
            }),
        )
    }
    pub(super) fn refresh_token_reuse(
        &self,
        owner: &Principal,
        grant_id: &str,
        client_id: &str,
    ) -> anyhow::Result<()> {
        self.record(
            "refresh_token_reuse",
            serde_json::json!({
                "owner": owner,
                "grant_id": format!("id:{grant_id}"),
                "client_id": safe_url(client_id),
                "client_id_digest": client_digest(client_id),
                "result": "refresh_reuse_detected",
            }),
        )
    }
    /// Approval gate result for one approve decision. `reason` is a fixed code.
    pub(super) fn approval_gate(
        &self,
        owner: &Principal,
        request_id: &str,
        args_digest: &str,
        channel: &str,
        outcome: &str,
        reason: Option<&str>,
    ) -> anyhow::Result<()> {
        self.record(
            "approval_gate",
            serde_json::json!({
                "owner": owner,
                "request_id": request_id,
                "args_digest": args_digest,
                "channel": channel,
                "outcome": outcome,
                "reason": reason,
            }),
        )
    }
    /// The gate allowed an approve but no decision was recorded.
    pub(super) fn approval_gate_orphaned(
        &self,
        owner: &Principal,
        request_id: &str,
        args_digest: &str,
        reason: &str,
    ) -> anyhow::Result<()> {
        self.record(
            "approval_gate_orphaned",
            serde_json::json!({
                "owner": owner,
                "request_id": request_id,
                "args_digest": args_digest,
                "outcome": "error",
                "reason": reason,
            }),
        )
    }
    /// Gateway receipt for one mounted owner route call. No body, no session.
    pub(super) fn owner_route_receipt(
        &self,
        owner: &Principal,
        prefix: &str,
        status: u16,
        outcome: &str,
    ) -> anyhow::Result<()> {
        self.record(
            "owner_route",
            serde_json::json!({
                "owner": owner,
                "prefix": prefix,
                "status": status,
                "outcome": outcome,
            }),
        )
    }
    /// Fixed-schema record written by a mounted handler; fields pre-validated.
    pub(super) fn owner_route_event(
        &self,
        owner: &Principal,
        prefix: &str,
        record: &crate::operator_hooks::OwnerRouteAudit<'_>,
    ) -> anyhow::Result<()> {
        use crate::operator_hooks::AuditOutcome;
        self.record(
            "owner_route_event",
            serde_json::json!({
                "owner": owner,
                "prefix": prefix,
                "event": record.event,
                "outcome": match record.outcome {
                    AuditOutcome::Ok => "ok",
                    AuditOutcome::Denied => "denied",
                    AuditOutcome::Error => "error",
                },
                "request_id": record.request_id,
                "args_digest": record.args_digest,
                "reason": record.reason,
            }),
        )
    }
    pub(super) fn verify_result(
        &self,
        issuer: &str,
        subject: &str,
        auth_time: i64,
        result: &str,
    ) -> anyhow::Result<()> {
        self.record(
            "verify_result",
            serde_json::json!({
                "issuer": issuer,
                "subject": subject,
                "auth_time": auth_time,
                "result": result,
            }),
        )
    }
}

fn client_digest(id: &str) -> String {
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(
            [b"cimd-client\0".as_slice(), id.as_bytes()].concat()
        ))
    )
}
fn safe_url(id: &str) -> String {
    (if id.len() <= 2048 {
        url::Url::parse(id)
            .ok()
            .filter(|u| u.scheme() == "https")
            .map(|mut u| {
                let _ = u.set_username("");
                let _ = u.set_password(None);
                u.set_query(None);
                u.set_fragment(None);
                u.to_string()
            })
    } else {
        None
    })
    .unwrap_or_else(|| "<invalid_url>".into())
}

fn device_public_digest(public_key_hex: &str) -> String {
    let bytes = hex::decode(public_key_hex).unwrap_or_default();
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}
fn device_id_from_hex(public_key_hex: &str) -> Option<String> {
    let raw: [u8; 32] = hex::decode(public_key_hex).ok()?.try_into().ok()?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&raw).ok()?;
    Some(fintether_protocol::device_id_from_public(&key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fintether_protocol::environment::{Binding, Call, Operation};
    use fintether_protocol::Principal;

    #[test]
    fn environment_audit_names_the_operation_and_preparation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = OwnerAudit::open(&path).unwrap();
        let preparation_id = "ab".repeat(32);
        let call = Call {
            request_id: uuid::Uuid::new_v4().to_string(),
            binding: Binding {
                owner: Principal {
                    tenant_id: "tenant".into(),
                    issuer: "local".into(),
                    subject: "owner".into(),
                },
                device_id: "device".into(),
                client_id: "https://client.example/client.json".into(),
                grant_id: "grant".into(),
            },
            operation: Operation::Cancel {
                preparation_id: preparation_id.clone(),
            },
            expires_at: 1,
        };
        audit.environment(&call, "grant_denied").unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.contains("\"operation\":\"cancel\""), "{text}");
        assert!(text.contains("grant_denied"), "{text}");
        assert!(text.contains(&preparation_id), "{text}");
        assert!(text.contains("environment:prepare"), "{text}");
    }
}
