//! Read-only owner channel. Connection nonce/sequence stay in OwnerFrame;
//! call_id and request digest identify the operation, never the connection.
use crate::tool::ToolIntent;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ReadArguments {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// When set on `fs_write`, the device requires the on-disk file to match this digest
    /// (or be absent with the empty-file digest) before applying the write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_content_sha256: Option<String>,
    /// Additional declared-tool arguments. Empty for builtin file tools.
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    #[schemars(default, skip)]
    #[serde(flatten)]
    pub extras: serde_json::Map<String, Value>,
}
impl Default for ReadArguments {
    fn default() -> Self {
        Self {
            path: String::new(),
            content: None,
            expected_content_sha256: None,
            extras: serde_json::Map::new(),
        }
    }
}
impl ReadArguments {
    pub fn file(path: impl Into<String>, content: Option<String>) -> Self {
        Self {
            path: path.into(),
            content,
            expected_content_sha256: None,
            extras: serde_json::Map::new(),
        }
    }
    pub fn command(fields: serde_json::Map<String, Value>) -> Self {
        let mut extras = fields;
        let path = extras
            .remove("path")
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let content = extras
            .remove("content")
            .and_then(|v| v.as_str().map(str::to_string));
        Self {
            path,
            content,
            expected_content_sha256: None,
            extras,
        }
    }
    pub fn json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Object(Default::default()))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadCall {
    pub call_id: String,
    pub client_id: String,
    pub grant_id: String,
    pub device_id: String,
    pub tool: String,
    pub arguments: ReadArguments,
    pub intent: ToolIntent,
    pub expires_at: i64,
    pub args_digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadResult {
    pub call_id: String,
    pub request_digest: String,
    pub result: Option<Value>,
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<NeedsApproval>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalTarget {
    pub kind: String,
    pub value: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NeedsApproval {
    pub request_id: String,
    pub device_id: String,
    pub call_id: String,
    pub tool: String,
    pub intent: ToolIntent,
    pub args_digest: String,
    pub policy_version: String,
    pub summary: String,
    pub target: ApprovalTarget,
    pub long_running: bool,
    pub expires_at: i64,
    pub nonce: String,
}
impl NeedsApproval {
    pub fn binds(&self, c: &ReadCall) -> bool {
        self.request_id.len() == 26
            && self.request_id.bytes().all(|b| b.is_ascii_alphanumeric())
            && self.device_id == c.device_id
            && self.call_id == c.call_id
            && self.tool == c.tool
            && self.intent == c.intent
            && self.args_digest == c.args_digest
            && self.nonce.len() == 32
            && self.nonce.bytes().all(|b| b.is_ascii_hexdigit())
            && !self.policy_version.is_empty()
            && self.policy_version.len() <= 256
            && self.summary.len() <= 1024
            && !self.summary.chars().any(char::is_control)
            && valid_target(&self.target)
            && self.expires_at > c.expires_at.saturating_sub(10000)
            && self.expires_at <= c.expires_at.saturating_add(600000)
    }
}
/// Data acknowledgement only; never approval or execution authority.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultAck {
    pub call_id: String,
    pub request_digest: String,
    pub result_digest: String,
}
impl ReadResult {
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        digest(self)
    }
    pub fn ack(&self) -> Result<ResultAck, serde_json::Error> {
        Ok(ResultAck {
            call_id: self.call_id.clone(),
            request_digest: self.request_digest.clone(),
            result_digest: self.digest()?,
        })
    }
}
/// Canonical §5.6 authorization; only meaningful inside the pinned signed OwnerFrame.
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecision {
    pub request_id: String,
    pub device_id: String,
    pub call_id: String,
    pub tool: String,
    pub intent: ToolIntent,
    pub args_digest: String,
    pub nonce: String,
    pub decision: String,
    pub expires_at: i64,
    pub decided_at: i64,
    /// Owner Ed25519 signature over [`owner_grant_signature_bytes`].
    /// With no enrolled owner key the device ignores it. After
    /// `fintetherd enroll-owner-grant-key`, a missing, wrong, or expired
    /// signature refuses the write. A password is not a substitute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_signature: Option<String>,
    /// Signer id enrolled with the owner grant key. Present only with `grant_signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDispatch {
    pub call: ReadCall,
    pub decision: ApprovalDecision,
}
/// Best-effort stop for ONE exact operation. Only inside a verified pinned OwnerFrame.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelCall {
    pub call_id: String,
    pub client_id: String,
    pub grant_id: String,
    pub device_id: String,
    pub request_digest: String,
}
impl CancelCall {
    pub fn for_call(c: &ReadCall) -> Result<Self, serde_json::Error> {
        Ok(Self {
            call_id: c.call_id.clone(),
            client_id: c.client_id.clone(),
            grant_id: c.grant_id.clone(),
            device_id: c.device_id.clone(),
            request_digest: c.digest()?,
        })
    }
    pub fn binds(&self, c: &ReadCall) -> bool {
        self.call_id == c.call_id
            && self.client_id == c.client_id
            && self.grant_id == c.grant_id
            && self.device_id == c.device_id
            && c.digest().is_ok_and(|d| d == self.request_digest)
    }
}
impl ApprovalDecision {
    pub fn from_needs(a: &NeedsApproval, decision: &str, at: i64) -> Self {
        Self {
            request_id: a.request_id.clone(),
            device_id: a.device_id.clone(),
            call_id: a.call_id.clone(),
            tool: a.tool.clone(),
            intent: a.intent,
            args_digest: a.args_digest.clone(),
            nonce: a.nonce.clone(),
            decision: decision.into(),
            expires_at: a.expires_at,
            decided_at: at,
            grant_signature: None,
            signer_id: None,
        }
    }
    pub fn binds(&self, a: &NeedsApproval) -> bool {
        self.request_id == a.request_id
            && self.device_id == a.device_id
            && self.call_id == a.call_id
            && self.tool == a.tool
            && self.intent == a.intent
            && self.args_digest == a.args_digest
            && self.nonce == a.nonce
            && self.expires_at == a.expires_at
            && matches!(self.decision.as_str(), "approve" | "deny")
            && self.decided_at > 0
            && self.decided_at <= a.expires_at
    }
}

/// Longest lifetime of an owner-signed agent grant, measured from gateway time.
pub const OWNER_SIGNED_GRANT_MAX_MS: i64 = 86_400_000;
/// Extra room so a browser clock a few minutes ahead of the gateway still fits.
pub const OWNER_SIGNED_GRANT_SKEW_MS: i64 = 600_000;

/// Canonical bytes an owner-held key signs for one approval or grant.
/// The signed object is exactly `{request_id, args_digest, device_id, expires_at, nonce}`
/// in RFC 8785 order: `args_digest`, `device_id`, `expires_at`, `nonce`, `request_id`.
pub fn owner_grant_signature_bytes(
    request_id: &str,
    args_digest: &str,
    device_id: &str,
    expires_at: i64,
    nonce: &str,
) -> Result<Vec<u8>, serde_json::Error> {
    #[derive(Serialize)]
    struct Signed<'a> {
        request_id: &'a str,
        args_digest: &'a str,
        device_id: &'a str,
        expires_at: i64,
        nonce: &'a str,
    }
    serde_jcs::to_vec(&Signed {
        request_id,
        args_digest,
        device_id,
        expires_at,
        nonce,
    })
}

/// `sha256:` digest of the grant body an owner signs, via [`owner_grant_signature_bytes`].
/// Scope is sorted so the browser and the gateway hash the same bytes.
pub fn owner_grant_args_digest(
    client_id: &str,
    device_id: &str,
    scope: &[String],
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Body<'a> {
        client_id: &'a str,
        device_id: &'a str,
        scope: &'a [String],
    }
    let mut scope = scope.to_vec();
    scope.sort();
    let bytes = serde_jcs::to_vec(&Body {
        client_id,
        device_id,
        scope: &scope,
    })?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
}

/// Both absent is an unsigned v1 decision. Both present must be a 64-byte
/// Ed25519 signature (128 lowercase hex digits) and a signer id. One of the
/// two is never well formed.
pub fn owner_grant_fields_well_formed(signature: Option<&str>, signer_id: Option<&str>) -> bool {
    match (signature, signer_id) {
        (None, None) => true,
        (Some(signature), Some(signer_id)) => {
            signature.len() == 128
                && signature
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && !signer_id.is_empty()
                && signer_id.len() <= 64
                && signer_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        }
        _ => false,
    }
}

/// Verifies `signature_hex` over [`owner_grant_signature_bytes`] with `key`.
/// An expired `expires_at` (`<= now_ms`) fails closed.
pub fn verify_owner_grant_signature(
    key: &VerifyingKey,
    signature_hex: &str,
    request_id: &str,
    args_digest: &str,
    device_id: &str,
    expires_at: i64,
    nonce: &str,
    now_ms: i64,
) -> bool {
    if expires_at <= now_ms || !owner_grant_fields_well_formed(Some(signature_hex), Some("signer"))
    {
        return false;
    }
    let Ok(raw) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(raw) = <[u8; 64]>::try_from(raw) else {
        return false;
    };
    let Ok(bytes) =
        owner_grant_signature_bytes(request_id, args_digest, device_id, expires_at, nonce)
    else {
        return false;
    };
    key.verify_strict(&bytes, &Signature::from_bytes(&raw))
        .is_ok()
}

fn valid_content_sha256(label: &str) -> bool {
    let hex = label.strip_prefix("sha256:").unwrap_or(label);
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn digest<T: Serialize>(v: &T) -> Result<String, serde_json::Error> {
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(serde_jcs::to_vec(v)?))
    ))
}
fn valid_target(t: &ApprovalTarget) -> bool {
    if t.value.is_empty() || t.value.len() > 2048 || t.value.chars().any(char::is_control) {
        return false;
    }
    match t.kind.as_str() {
        "path" => true,
        "argv" => serde_json::from_str::<Vec<String>>(&t.value).is_ok_and(|argv| {
            !argv.is_empty()
                && argv.len() <= 64
                && argv
                    .iter()
                    .all(|s| !s.is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control))
        }),
        _ => false,
    }
}
fn ijson(v: &Value) -> bool {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.unsigned_abs() <= 9_007_199_254_740_991
            } else if let Some(u) = n.as_u64() {
                u <= 9_007_199_254_740_991
            } else {
                n.as_f64().is_some_and(|f| f.is_finite())
            }
        }
        Value::Array(a) => a.iter().all(ijson),
        Value::Object(m) => m.values().all(ijson),
        _ => true,
    }
}
impl ApprovalTarget {
    pub fn path(value: impl Into<String>) -> Self {
        Self {
            kind: "path".into(),
            value: value.into(),
        }
    }
    pub fn argv(argv: &[String]) -> Self {
        Self {
            kind: "argv".into(),
            value: serde_json::to_string(argv).unwrap_or_default(),
        }
    }
}
impl ReadCall {
    /// Strict builtin file operation shape, not an authorization capability.
    pub fn valid_file_operation(&self) -> bool {
        if !self.arguments.extras.is_empty()
            || self.arguments.path.is_empty()
            || self.arguments.path.len() > 2048
            || self.arguments.path.chars().any(char::is_control)
        {
            return false;
        }
        match (
            self.tool.as_str(),
            self.intent,
            &self.arguments.content,
            &self.arguments.expected_content_sha256,
        ) {
            ("fs_read", ToolIntent::Read, None, None) => true,
            ("fs_write", ToolIntent::Write, Some(content), expected) => {
                content.len() <= 2048
                    && !content
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                    && !self.arguments.path.contains(['\\', ':'])
                    && self
                        .arguments
                        .path
                        .split('/')
                        .all(|s| !s.is_empty() && s != "." && s != "..")
                    && expected
                        .as_ref()
                        .map(|s| valid_content_sha256(s))
                        .unwrap_or(true)
            }
            _ => false,
        }
    }
    /// Declared-command operation shape. Not an authorization capability.
    pub fn valid_declared_operation(&self) -> bool {
        if matches!(
            self.tool.as_str(),
            "fs_read" | "fs_write" | "fs_list" | "fs_delete" | "surface_info"
        ) {
            return false;
        }
        let name_ok = (1..=128).contains(&self.tool.len())
            && self
                .tool
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
        let args = self.arguments.json();
        let encoded = serde_json::to_vec(&args).unwrap_or_default();
        name_ok && args.is_object() && encoded.len() <= 4096 && ijson(&args)
    }
    pub fn args_digest(arguments: &ReadArguments) -> Result<String, serde_json::Error> {
        digest(arguments)
    }
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        digest(self)
    }
    pub fn valid(&self, device: &str, now: i64) -> bool {
        self.device_id == device
            && (self.valid_file_operation() || self.valid_declared_operation())
            && self.call_id.len() == 36
            && self
                .call_id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b'-')
            && self.client_id.starts_with("https://")
            && self.client_id.len() <= 2048
            && self.client_id.bytes().all(|c| c.is_ascii_graphic())
            && !self.grant_id.is_empty()
            && self.grant_id.len() <= 128
            && self.grant_id.bytes().all(|c| c.is_ascii_graphic())
            && self.expires_at > now
            && self.expires_at.checked_sub(now).is_some_and(|d| d <= 10000)
            && Self::args_digest(&self.arguments).is_ok_and(|d| d == self.args_digest)
    }
}
impl ReadResult {
    pub fn matches(&self, call: &ReadCall) -> bool {
        self.call_id == call.call_id
            && call.digest().is_ok_and(|d| d == self.request_digest)
            && ((self.approval.as_ref().is_some_and(|a| a.binds(call))
                && self.result.is_none()
                && self.error_code.is_none())
                || (self.approval.is_none() && self.result.is_some() && self.error_code.is_none())
                || (self.approval.is_none()
                    && self.result.is_none()
                    && self.error_code.as_deref().is_some_and(|s| {
                        matches!(
                            s,
                            "execution_uncertain"
                                | "execution_unavailable"
                                | "approval_denied"
                                | "approval_stale"
                                | "timed_out"
                                | "approval_limit"
                                | "read_refused"
                                | "policy_denied"
                                | "invalid_request"
                                | "replayed_call"
                                | "result_too_large"
                                | "cancelled"
                                | "content_stale"
                        )
                    })))
            && serde_json::to_vec(self).is_ok_and(|b| b.len() <= 8192)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_context_digest_rejects_mutation_correlation_and_expiry() {
        let args = ReadArguments {
            content: None,
            path: "oracle.txt".into(),
            ..Default::default()
        };
        let mut c = ReadCall {
            call_id: "12345678-1234-1234-1234-123456789abc".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture-grant".into(),
            device_id: "fixture-device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: 2000,
        };
        assert!(c.valid("fixture-device", 1000));
        assert!(!c.valid("other", 1000));
        assert!(!c.valid("fixture-device", 2000));
        let r = ReadResult {
            call_id: c.call_id.clone(),
            request_digest: c.digest().unwrap(),
            result: Some(serde_json::json!({"content":"oracle"})),
            error_code: None,
            approval: None,
        };
        assert!(r.matches(&c));
        c.arguments.path = "different".into();
        assert!(!c.valid("fixture-device", 1000));
        assert!(!r.matches(&c));
        c.tool = "fs_write".into();
        assert!(!c.valid("fixture-device", 1000));
    }
    #[test]
    fn strictly_typed_write_binds_content_intent_and_rejects_ambiguous_arguments() {
        let args = serde_json::json!({"path":"approved.txt","content":"APPROVED_WRITE_ORACLE"});
        let digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(serde_jcs::to_vec(&args).unwrap()))
        );
        let wire = serde_json::json!({"call_id":"00000000-0000-0000-0000-000000000001","client_id":"https://client.example/doc","grant_id":"explicit-write-grant","device_id":"device","tool":"fs_write","intent":"write","arguments":args,"args_digest":digest,"expires_at":2000});
        let parsed = serde_json::from_value::<ReadCall>(wire.clone());
        assert!(
            parsed.is_ok(),
            "explicit bounded fs_write content must have a typed canonical representation"
        );
        let c = parsed.unwrap();
        assert!(c.valid("device", 1000));
        for (field, value) in [
            ("intent", serde_json::json!("read")),
            ("tool", serde_json::json!("fs_delete")),
        ] {
            let mut v = wire.clone();
            v[field] = value;
            assert!(!serde_json::from_value::<ReadCall>(v)
                .unwrap()
                .valid("device", 1000));
        }
        let mut v = wire;
        v["arguments"]["unknown"] = serde_json::json!(true);
        let parsed = serde_json::from_value::<ReadCall>(v).unwrap();
        assert!(
            !parsed.valid_file_operation() && !parsed.valid("device", 1000),
            "unknown file-tool arguments must not be a valid file operation"
        );
    }
    #[test]
    fn argv_target_and_long_running_declared_command_bind() {
        let args = ReadArguments::command(
            serde_json::json!({"payload":"keep"})
                .as_object()
                .cloned()
                .unwrap(),
        );
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-00000000a009".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture-grant".into(),
            device_id: "device".into(),
            tool: "echo_write".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Write,
            expires_at: 2000,
        };
        assert!(c.valid("device", 1000));
        let a = NeedsApproval {
            request_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            device_id: c.device_id.clone(),
            call_id: c.call_id.clone(),
            tool: c.tool.clone(),
            intent: c.intent,
            args_digest: c.args_digest.clone(),
            policy_version: "sha256:policy:tools".into(),
            summary: "run echo_write keep".into(),
            target: ApprovalTarget::argv(&["echo".into(), "keep".into()]),
            long_running: true,
            expires_at: 2000,
            nonce: "ab".repeat(16),
        };
        assert!(a.binds(&c), "argv + long_running must bind");
        let mut stale = a.clone();
        stale.target = ApprovalTarget::argv(&["echo".into(), "other".into()]);
        assert!(
            stale.binds(&c),
            "binds checks kind/shape, not later re-resolution"
        );
        let mut path = a.clone();
        path.target = ApprovalTarget::path("echo");
        assert!(path.binds(&c));
        let mut bad = a.clone();
        bad.target.kind = "digest".into();
        assert!(!bad.binds(&c));
    }

    /// AC-13 / §5.9: reserved hardened fields on approval_decision are optional.
    /// A v1 device deserializes them without error, does not use them for
    /// authorization, and still rejects other unknown fields.
    #[test]
    fn ac13_v1_device_ignores_reserved_hardened_fields() {
        let args = ReadArguments {
            path: "oracle.txt".into(),
            content: None,
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-00000000ac13".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "fixture-grant".into(),
            device_id: "fixture-device".into(),
            tool: "fs_read".into(),
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            intent: ToolIntent::Read,
            expires_at: 2_000,
        };
        let needs = NeedsApproval {
            request_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            device_id: c.device_id.clone(),
            call_id: c.call_id.clone(),
            tool: c.tool.clone(),
            intent: c.intent,
            args_digest: c.args_digest.clone(),
            policy_version: "policy-v1".into(),
            summary: "read oracle.txt".into(),
            target: ApprovalTarget::path("oracle.txt"),
            long_running: false,
            expires_at: 2_000,
            nonce: "aa".repeat(16),
        };
        let d = ApprovalDecision::from_needs(&needs, "approve", 1_500);
        assert!(d.binds(&needs));
        let mut wire = serde_json::to_value(&d).unwrap();
        wire["grant_signature"] = serde_json::json!("ab".repeat(32));
        wire["signer_id"] = serde_json::json!("hardened-signer-v2");
        let parsed: ApprovalDecision = serde_json::from_value(wire).unwrap();
        assert_eq!(parsed.request_id, d.request_id);
        let sig = "ab".repeat(32);
        assert_eq!(parsed.grant_signature.as_deref(), Some(sig.as_str()));
        assert_eq!(parsed.signer_id.as_deref(), Some("hardened-signer-v2"));
        assert!(
            parsed.binds(&needs),
            "reserved fields must not participate in v1 binding"
        );
        let mut unknown = serde_json::to_value(&d).unwrap();
        unknown["not_reserved"] = serde_json::json!("no");
        assert!(
            serde_json::from_value::<ApprovalDecision>(unknown).is_err(),
            "unknown fields stay denied"
        );
    }

    #[test]
    fn owner_grant_signature_verifies_the_five_fields_and_rejects_expiry() {
        use ed25519_dalek::Signer;
        let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let bytes =
            owner_grant_signature_bytes("req-1", "sha256:ab", "device", 5_000, "nonce").unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            r#"{"args_digest":"sha256:ab","device_id":"device","expires_at":5000,"nonce":"nonce","request_id":"req-1"}"#
        );
        let signature = hex::encode(key.sign(&bytes).to_bytes());
        assert!(owner_grant_fields_well_formed(
            Some(&signature),
            Some("owner-key-1")
        ));
        assert!(!owner_grant_fields_well_formed(Some(&signature), None));
        assert!(!owner_grant_fields_well_formed(
            Some(&"ab".repeat(32)),
            Some("owner-key-1")
        ));
        assert!(verify_owner_grant_signature(
            &key.verifying_key(),
            &signature,
            "req-1",
            "sha256:ab",
            "device",
            5_000,
            "nonce",
            4_000,
        ));
        assert!(!verify_owner_grant_signature(
            &key.verifying_key(),
            &signature,
            "req-1",
            "sha256:ab",
            "device",
            5_000,
            "other-nonce",
            4_000,
        ));
        assert!(
            !verify_owner_grant_signature(
                &key.verifying_key(),
                &signature,
                "req-1",
                "sha256:ab",
                "device",
                5_000,
                "nonce",
                5_000,
            ),
            "expires_at equal to now is already expired"
        );
    }

    #[test]
    fn owner_grant_args_digest_sorts_scope_and_matches_jcs() {
        let digest = owner_grant_args_digest(
            "https://client.example/client.json",
            "device-1",
            &["fs_write".into(), "fs_read".into()],
        )
        .unwrap();
        let json = br#"{"client_id":"https://client.example/client.json","device_id":"device-1","scope":["fs_read","fs_write"]}"#;
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(json)));
        assert_eq!(digest, expected);
        // Same bytes as grant_signer.js canonicalGrantBody + sha256Label.
        assert_eq!(
            digest,
            "sha256:8d2309bff237b12ff8418c135ca409752ce791c19c2757965a65700e8673cf93"
        );
    }

    #[test]
    fn browser_webcrypto_signature_verifies_on_the_canonical_approval() {
        // Node WebCrypto Ed25519 over the locked sample in grant_signer.js.
        let raw = hex::decode("f06acca2b346d6f29778fd77cc9d6884df315d6f8bc4de1bd1fa8a9acec919aa")
            .unwrap();
        let key = VerifyingKey::from_bytes(raw.as_slice().try_into().unwrap()).unwrap();
        let signature = "559a41cb5382591be5f1b10c550f5a2219de7a46a4a42ec24be4d9a338d26a650cbfe724e370a8445235ebf927cccccd602ed5e0eaae0df5c836a4712b8f1706";
        assert!(verify_owner_grant_signature(
            &key,
            signature,
            "req-1",
            "sha256:ab",
            "device",
            5_000,
            "nonce",
            4_000,
        ));
    }
}
