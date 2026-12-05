//! Support-export redaction coverage for common credential shapes in diagnostic text.

use fintether_diagnostics::{redact_json, redact_string};

const DUMMY_BEARER: &str = "DUMMYqaTOKENnotREAL0123456789abcdefXYZ";
const DUMMY_HEX32: &str = "0123456789abcdef0123456789abcdef";
const REDACTED: &str = "<redacted>";

#[test]
fn redacts_authorization_bearer_header_in_string() {
    let input = format!("Authorization: Bearer {DUMMY_BEARER}");
    let out = redact_string(&input);
    assert!(!out.contains(DUMMY_BEARER));
    assert!(out.contains(REDACTED));
    assert!(out.contains("Authorization:"));
}

#[test]
fn redacts_refresh_token_assignment_without_url() {
    let input = format!("retry with refresh_token={DUMMY_BEARER}");
    let out = redact_string(&input);
    assert!(!out.contains(DUMMY_BEARER));
    assert!(out.contains("refresh_token="));
    assert!(out.contains(REDACTED));
}

#[test]
fn redacts_bare_32_char_hex_token() {
    let out = redact_string(&format!("device secret was {DUMMY_HEX32} in log"));
    assert!(!out.contains(DUMMY_HEX32));
    assert!(out.contains(REDACTED));
}

#[test]
fn redacts_long_hex_run_adjacent_to_non_ascii_letters() {
    let secret = "a".repeat(64);
    let input = format!("{secret}é");
    let out = redact_string(&input);
    assert!(!out.contains(&secret), "{out}");
    assert!(out.contains(REDACTED), "{out}");
}

#[test]
fn keeps_callback_url_redaction() {
    let url = format!("https://example.com/cb?code={DUMMY_BEARER}");
    let out = redact_string(&url);
    assert!(!out.contains(DUMMY_BEARER));
    assert_eq!(out, REDACTED);
}

#[test]
fn redacts_json_sensitive_key_variants() {
    let cases = [
        ("api_key", DUMMY_BEARER),
        ("apiKey", DUMMY_BEARER),
        ("x-api-key", DUMMY_BEARER),
        ("cookie", DUMMY_BEARER),
        ("set-cookie", DUMMY_BEARER),
        ("session_id", DUMMY_BEARER),
        ("credentials", DUMMY_BEARER),
        ("pairing_code", "123456"),
    ];
    for (key, value) in cases {
        let raw = serde_json::json!({ key: value });
        let out = redact_json(&raw);
        assert_eq!(
            out[key].as_str(),
            Some(REDACTED),
            "key {key} should be redacted"
        );
        assert!(!out.to_string().contains(value), "key {key}");
    }
}

#[test]
fn export_summary_keeps_paired_gateway_target_label() {
    use fintether_diagnostics::{summary_for_export, CheckStatus};
    let raw = "target=paired_gateway origin=https://gw.example.com:8443: connect failed";
    let out = summary_for_export("gateway_unreachable", CheckStatus::Fail, raw);
    assert!(out.contains("target=paired_gateway"));
    assert!(!out.contains("gw.example.com"));
    assert!(!out.contains(":8443"));
}

#[test]
fn export_summary_strips_userinfo_path_and_query_from_origin_label() {
    use fintether_diagnostics::{summary_for_export, CheckStatus};
    let raw = "target=paired_gateway origin=https://user:pw@host:8443/x?y: connect failed";
    let out = summary_for_export("gateway_unreachable", CheckStatus::Fail, raw);
    assert!(out.contains("target=paired_gateway origin=https://<host>:"));
    assert!(!out.contains("user"));
    assert!(!out.contains("pw"));
    assert!(!out.contains("/x"));
    assert!(!out.contains("?y"));
}

#[test]
fn export_summary_scrubs_http_uppercase_origin_label() {
    use fintether_diagnostics::{redact_paths_and_hosts, summary_for_export, CheckStatus};
    let raw = "target=reachability_override origin=Http://user:pw@host:8443/x?y: down";
    let out = summary_for_export("gateway_unreachable", CheckStatus::Fail, raw);
    assert!(out.contains("target=reachability_override origin=http://<host>:"));
    assert!(!out.contains("user"));
    assert!(!out.contains("pw"));
    assert!(!out.contains("8443"));
    let tail = redact_paths_and_hosts("error at HTTPS://user:pw@host:8443/x?y");
    assert_eq!(tail, "error at https://<host>");
}

#[test]
fn export_summary_forged_target_in_tail_is_not_parsed_as_label() {
    use fintether_diagnostics::{summary_for_export, CheckStatus};
    let raw = "target=paired_gateway origin=https://good.example: tail target=reachability_override origin=https://evil.example: detail";
    let out = summary_for_export("device_session_offline", CheckStatus::Fail, raw);
    assert!(out.starts_with("target=paired_gateway origin=https://<host>:"));
    assert!(!out.contains("evil.example"));
    assert!(!out.contains("good.example"));
    assert!(out.contains("tail target=reachability_override origin=https://<host> detail"));
}

#[test]
fn redacts_base64url_secret_in_export_string() {
    let secret = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ab";
    let out = redact_string(&format!("log had token {secret} trailing"));
    assert!(!out.contains(secret));
    assert!(out.contains(REDACTED));
}

#[test]
fn leaves_ordinary_diagnostic_text_untouched() {
    let plain = "gateway_unreachable: DNS lookup failed for owner.example.com (no secrets).";
    assert_eq!(redact_string(plain), plain);
    let json = serde_json::json!({
        "code": "device_session_offline",
        "summary": "Start fintetherd connect on the device.",
        "device_id": "device-ok"
    });
    let out = redact_json(&json);
    assert_eq!(out["code"], "device_session_offline");
    assert_eq!(out["summary"], "Start fintetherd connect on the device.");
    assert_eq!(out["device_id"], "device-ok");
}
