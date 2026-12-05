//! Stable connection and authentication diagnostic codes (issue I02).
//! Secret-bearing values must be redacted before export; use [`redact_json`].

pub const SCHEMA: &str = "fintether.connection_diagnostics.v1";

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Fail,
    Skip,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticCheck {
    pub layer: String,
    pub code: String,
    pub status: CheckStatus,
    pub summary: String,
    pub remediation: String,
}

impl DiagnosticCheck {
    pub fn ok(layer: &str, code: &str, summary: impl Into<String>) -> Self {
        Self {
            layer: layer.into(),
            code: code.into(),
            status: CheckStatus::Ok,
            summary: summary.into(),
            remediation: remediation_for(code).into(),
        }
    }

    pub fn fail(layer: &str, code: &str, summary: impl Into<String>) -> Self {
        Self {
            layer: layer.into(),
            code: code.into(),
            status: CheckStatus::Fail,
            summary: summary.into(),
            remediation: remediation_for(code).into(),
        }
    }

    pub fn skip(layer: &str, code: &str, summary: impl Into<String>) -> Self {
        Self {
            layer: layer.into(),
            code: code.into(),
            status: CheckStatus::Skip,
            summary: summary.into(),
            remediation: remediation_for(code).into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentInfo {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallStatus {
    Healthy,
    Degraded,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticReport {
    pub schema: String,
    pub correlation_id: String,
    pub generated_at_ms: i64,
    pub component: ComponentInfo,
    pub checks: Vec<DiagnosticCheck>,
    pub overall: OverallStatus,
}

impl DiagnosticReport {
    pub fn new(
        component: ComponentInfo,
        generated_at_ms: i64,
        checks: Vec<DiagnosticCheck>,
    ) -> Self {
        let overall = overall_from_checks(&checks);
        Self {
            schema: SCHEMA.into(),
            correlation_id: ulid::Ulid::new().to_string(),
            generated_at_ms,
            component,
            checks,
            overall,
        }
    }

    pub fn to_support_export(&self) -> serde_json::Value {
        redact_json(&serde_json::to_value(self).expect("report serializes"))
    }
}

pub fn overall_from_checks(checks: &[DiagnosticCheck]) -> OverallStatus {
    let any_fail = checks.iter().any(|c| c.status == CheckStatus::Fail);
    let any_ok = checks.iter().any(|c| c.status == CheckStatus::Ok);
    if any_fail {
        OverallStatus::Failed
    } else if any_ok {
        OverallStatus::Healthy
    } else {
        OverallStatus::Degraded
    }
}

/// Documented corrective step for each stable code. Falls back to a generic hint.
pub fn remediation_for(code: &str) -> &'static str {
    match code {
        "gateway_unreachable" => "Start fintether-gateway, fix DNS, and use the exact owner origin (scheme, host, port). Connect directly without a reverse proxy in front of FinTether TLS.",
        "gateway_tls_failed" => "Point FINTETHER_TLS_CA_FILE at the CA that signed the gateway certificate, or use the public DNS name on the certificate. Do not disable TLS verification.",
        "gateway_metadata_invalid" => "Confirm FINTETHER_OWNER_ORIGIN is the FinTether gateway. The protected-resource metadata must advertise /mcp.",
        "owner_not_provisioned" => "Create the owner on the loopback setup page (http://127.0.0.1:8790/setup through an SSH tunnel). Phone or agent login cannot substitute for this host step.",
        "device_not_paired" => "Run fintetherd pair once in a terminal with a private data directory. Enter the pairing code at the hidden prompt; never pass it on the command line.",
        "pairing_origin_mismatch" => "Use the gateway origin stored at pair time, or pair a new empty data directory for the gateway you intend.",
        "pairing_unreadable" => "Leave corrupt pairing.json in place and pair into a new empty directory if needed. Do not print pairing.json; it holds the device token.",
        "client_transport_misconfigured" => "Use an https:// owner origin with no path, query, userinfo, or fragment. Cleartext is refused unless FINTETHER_ALLOW_INSECURE_PLAINTEXT=1 (development only).",
        "device_credential_invalid" => "Device id, public key, owner pin, or token does not match enrollment. Re-pair only if the enrollment was removed; otherwise fix the token or pins without pairing again.",
        "device_unpaired" => "Enrollment ended. Pair again in a terminal if you still own this device key and the gateway allows it.",
        "device_revoked" => "This device key was revoked on the gateway. Contact the owner to un-revoke or pair a different key with owner confirmation.",
        "device_credential_expired" => "Renew the device session by starting fintetherd connect with the same data directory. This does not require pairing again.",
        "device_session_offline" => "Start fintetherd connect on the device and keep it running. Sleeping the host or stopping connect makes tools fail with device_offline.",
        "device_connect_not_running" => "Start fintetherd connect with the same --data-dir and tool flags. Rerun diagnostics after connect prints Owner-authenticated WSS connected.",
        "oauth_access_expired" => "Sign in again through the MCP client OAuth flow, or refresh the access token at POST /oauth/token with grant_type=refresh_token. Owner browser consent is required for a new authorization code.",
        "oauth_access_unknown" => "Register the MCP client and complete OAuth consent on the gateway. The access token is not recognized.",
        "oauth_grant_revoked" => "Owner revoked this grant. Re-consent in the browser with the intended device and tools; phone login alone does not recreate the grant.",
        "oauth_family_revoked" => "Refresh-token reuse or owner action revoked the whole OAuth family. Sign in again through the supported client OAuth flow.",
        "oauth_resource_mismatch" => "Configure the MCP client resource to match {origin}/v1 from gateway metadata. Mismatched resource URLs fail token exchange and refresh.",
        "mcp_device_offline" => "The grant points at a device that is not connected. Start fintetherd connect on that device; do not pair again if pairing.json is unchanged.",
        "policy_denied" => "An owner or device policy blocked access. Adjust grants, defaults, or device policy files. Detailed permission explanation is tracked separately (I04).",
        "owner_session_expired" => "Sign in again at the owner web UI on the gateway host or through your SSH tunnel. Owner-app API tokens expire with the browser session; they are not renewed by MCP phone login.",
        _ => "Fix the failing layer and rerun diagnostics. Pair again only when enrollment is missing or intentionally replaced.",
    }
}

const REDACTED: &str = "<redacted>";

/// Redact access/refresh tokens, device tokens, keys, passwords, and credential-bearing URLs.
pub fn redact_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => serde_json::Value::String(redact_string(s)),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact_json).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if sensitive_key(k) {
                    out.insert(k.clone(), serde_json::Value::String(REDACTED.into()));
                } else {
                    out.insert(k.clone(), redact_json(v));
                }
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn normalize_key(key: &str) -> String {
    key.to_ascii_lowercase().replace('-', "_")
}

fn sensitive_key(key: &str) -> bool {
    let norm = normalize_key(key);
    matches!(
        norm.as_str(),
        "device_token"
            | "access_token"
            | "refresh_token"
            | "authorization"
            | "password"
            | "code_verifier"
            | "client_secret"
            | "private_key"
            | "device_public_key"
            | "gateway_public_key"
            | "token"
            | "bearer"
            | "csrf"
            | "api_key"
            | "apikey"
            | "x_api_key"
            | "cookie"
            | "set_cookie"
            | "credentials"
            | "pairing_code"
    ) || norm.ends_with("_token")
        || norm.contains("secret")
        || norm.starts_with("session")
        || norm.starts_with("credential")
}

pub fn redact_string(input: &str) -> String {
    let mut out = input.to_string();
    for token in extract_credential_bearing_fragments(input) {
        if token.len() >= 16 {
            out = out.replace(&token, REDACTED);
        }
    }
    out
}

fn extract_credential_bearing_fragments(s: &str) -> Vec<String> {
    let mut found = Vec::new();
    push_captures(s, bearer_token_re(), &mut found, 1);
    push_captures(s, credential_param_re(), &mut found, 2);
    push_captures(s, long_hex_re(), &mut found, 0);
    push_long_base64url(s, &mut found);

    if s.contains("://")
        && (s.contains("code=") || s.contains("token=") || s.contains("access_token="))
    {
        found.push(s.to_string());
    }
    dedup_longest_first(found)
}

fn push_captures(text: &str, re: &regex::Regex, out: &mut Vec<String>, group: usize) {
    for cap in re.captures_iter(text) {
        if let Some(m) = cap.get(group) {
            let frag = m.as_str().to_string();
            if !frag.is_empty() {
                out.push(frag);
            }
        }
    }
}

fn dedup_longest_first(mut items: Vec<String>) -> Vec<String> {
    items.sort_by_key(|a| std::cmp::Reverse(a.len()));
    items.dedup();
    items
}

fn bearer_token_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)(?-u:\b)bearer\s+([A-Za-z0-9._~+/=-]{16,})")
            .expect("bearer token pattern")
    })
}

fn credential_param_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r"(?i)(?:^|[^A-Za-z0-9_-])([A-Za-z0-9_.-]*?(?:token|code|secret|key|password))=([^&\s\x22\x27]+)",
        )
        .expect("credential param pattern")
    })
}

fn long_hex_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?-u:\b)[0-9a-fA-F]{32,}(?-u:\b)").expect("long hex pattern")
    })
}

fn long_base64url_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?-u:\b)[A-Za-z0-9_-]{32,}(?-u:\b)").expect("long base64url pattern")
    })
}

fn push_long_base64url(text: &str, out: &mut Vec<String>) {
    for m in long_base64url_re().find_iter(text) {
        let frag = m.as_str();
        if frag.bytes().any(|b| b.is_ascii_digit()) && !frag.bytes().all(|b| b.is_ascii_hexdigit())
        {
            out.push(frag.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remediation_documents_each_documented_failure_category() {
        for code in [
            "gateway_unreachable",
            "gateway_tls_failed",
            "device_session_offline",
            "device_unpaired",
            "client_transport_misconfigured",
            "oauth_access_expired",
            "oauth_grant_revoked",
            "policy_denied",
        ] {
            let r = remediation_for(code);
            assert!(!r.is_empty(), "{code}");
            assert!(!r.contains("TODO"), "{code}");
        }
    }

    #[test]
    fn redaction_strips_hex_tokens_and_sensitive_keys() {
        let secret = "a".repeat(64);
        let raw = serde_json::json!({
            "device_token": secret,
            "nested": {"refresh_token": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
            "summary": format!("saw {secret} in text"),
            "device_id": "device-ok"
        });
        let redacted = redact_json(&raw);
        let text = redacted.to_string();
        assert!(!text.contains(&secret));
        assert_eq!(redacted["device_token"], REDACTED);
        assert_eq!(redacted["nested"]["refresh_token"], REDACTED);
        assert!(redacted["summary"].as_str().unwrap().contains(REDACTED));
        assert_eq!(redacted["device_id"], "device-ok");
        let report = serde_json::json!({"code": "oauth_access_unknown", "summary": "Access token is not recognized."});
        let kept = redact_json(&report);
        assert_eq!(kept["code"], "oauth_access_unknown");
    }

    #[test]
    fn overall_status_reflects_failures() {
        let checks = vec![
            DiagnosticCheck::ok("reachability", "gateway_metadata_valid", "ok"),
            DiagnosticCheck::fail("device_session", "device_session_offline", "down"),
        ];
        assert_eq!(overall_from_checks(&checks), OverallStatus::Failed);
    }

    #[test]
    fn diagnostic_codes_are_snake_case_stable() {
        for code in [
            "gateway_unreachable",
            "oauth_family_revoked",
            "device_credential_expired",
        ] {
            assert!(
                code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{code}"
            );
        }
    }
}
