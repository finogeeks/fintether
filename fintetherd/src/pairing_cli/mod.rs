//! Guided initial pairing. Deliberately does not start a legacy connection.
#[cfg(test)]
#[allow(
    dead_code,
    reason = "fixture entry points serve the gateway's A-17 test"
)]
pub(crate) mod a17_support;
#[cfg(unix)]
mod bootstrap_ipc;
#[cfg(unix)]
mod unbound;
#[cfg(unix)]
pub(super) async fn bootstrap_proof(values: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    unbound::run(values).await
}
mod approve_access;
mod approve_signin;
#[cfg(unix)]
mod connection;
mod device_profile;
#[cfg(unix)]
mod diagnostics;
mod install;
mod posture;
#[cfg(unix)]
mod private_identity;
#[cfg(windows)]
#[path = "private_identity_win.rs"]
mod private_identity;

/// Longest `client_id` accepted from gateway bind/sign-in replies (matches CIMD URL cap).
pub(super) const MAX_AGENT_CLIENT_ID_LEN: usize = 2048;

pub(super) fn gateway_agent_client_id_valid(client_id: &str) -> bool {
    !client_id.is_empty() && client_id.len() <= MAX_AGENT_CLIENT_ID_LEN
}
mod rename;
mod standard_session;
#[cfg(unix)]
pub(super) async fn diagnose(values: Vec<OsString>) -> anyhow::Result<()> {
    diagnostics::run(values).await
}
#[cfg(unix)]
pub(super) async fn enroll_owner_grant_key(values: Vec<OsString>) -> anyhow::Result<()> {
    connection::enroll_owner_grant_key(values).await
}
pub(super) async fn device_posture(values: Vec<OsString>) -> anyhow::Result<()> {
    posture::device_posture(values).await
}
pub(super) async fn hardware_device_key(values: Vec<OsString>) -> anyhow::Result<()> {
    posture::hardware_device_key(values).await
}
#[cfg(unix)]
pub(super) async fn connect(
    values: Vec<std::ffi::OsString>,
    selection: crate::owner_backend::OwnerBackendSelection,
) -> anyhow::Result<()> {
    connection::run(values, selection).await
}
mod terminal;
use anyhow::{bail, Result};
use fintether_agent::pairing_state::PairingPins;
use fintether_protocol::{
    pairing::{
        normalize_pairing_code, pairing_code_hash, sign_key_proof, KeyProofPayload,
        KeyProofPurpose, PairConfirmRequest, PairEnrollRequest, PairPlatform,
    },
    Principal,
};
use serde::{de::DeserializeOwned, Deserialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::IsTerminal,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use terminal::Cancellation;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayOwner {
    issuer_display: String,
    account_hint: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    enrollment_id: String,
    owner_display: DisplayOwner,
    confirm_by: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmed {
    device_id: String,
    device_token: String,
    gateway_public_key: String,
    owner: Principal,
    enrolled_at: i64,
}
/// Static usage for `pair`/`connect`/`bootstrap-proof`. Only an exact `--help`/`-h`
/// is recognized; it never echoes any other argument (which might be a secret).
pub fn subcommand_help(sub: &str, flag: &str) -> Option<&'static str> {
    if flag != "--help" && flag != "-h" {
        return None;
    }
    match sub {
        "pair" => Some("Usage: fintetherd pair [--data-dir PATH] [--execution-backend builtin|finsafe] [--finsafe-bin PATH]\n\nGuided two-phase pairing with a Standard gateway. Prompts for the HTTPS gateway\naddress, the one-time pairing code (hidden) and explicit confirmation of the owner\naccount. Requires a real terminal. Never pass the code as an argument or env var.\nPATH must be a private 0700 directory (default ./fintetherd-data).\n--execution-backend finsafe probes the FinShield CLI only (preflight); it is not persisted.\nPrivate CA: set FINTETHER_TLS_CA_FILE to the CA's public certificate.\nSee docs/standard-quickstart.md."),
        "install" => Some("Usage: fintetherd install [--data-dir PATH] [--name DISPLAY_NAME]\n\nBind this device to an agent and write access.toml. Prompts for the HTTPS gateway,\nthe agent's binding or sign-in code (hidden), a device display name (or --name), and\nworkspace access, named commands, or both. On Windows, only named commands are offered.\nRequires a real terminal. Never pass the code as an argument or env var.\nA workspace entry prints one warning: in is a starting directory, not a confinement wall.\nFinShield, a separate product, can confine commands.\nPrivate CA: set FINTETHER_TLS_CA_FILE to the CA's public certificate.\nSee docs/standard-contract.md."),
        "rename" => Some("Usage: fintetherd rename --name DISPLAY_NAME [--data-dir PATH]\n\nChange this device's display name stored locally. Restart fintetherd connect so the next\nhello publishes it to the gateway. Requires the same --data-dir as install. See\ndocs/standard-contract.md."),
        "approve-signin" => Some("Usage: fintetherd approve-signin [--data-dir PATH]\n\nApprove a new sign-in for the agent this device is already bound to. Prompts for\nthe code on the agent's sign-in page (hidden) and shows how many devices that\nagent can reach. Approving gives the new session access to all of them.\nRequires a real terminal. See docs/standard-path.md."),
        "connect" => Some("Usage: fintetherd connect [--data-dir PATH] [--execution-backend builtin|finsafe] [--finsafe-bin PATH]\n\nConnect this device to its gateway and stay available. Requires access.toml from `fintetherd install`.\n  --data-dir PATH  device data folder (default ./fintetherd-data)\n  --execution-backend finsafe  run every access.toml entry inside FinShield. The device\n      tests the confinement first and does not start if FinShield is missing or the test fails.\n  --finsafe-bin PATH  the finsafe program (or set FINSAFE_BIN)\nAn access.toml that differs from the one you approved is refused; run `fintetherd approve-access`.\nPrivate CA: set FINTETHER_TLS_CA_FILE to the CA's public certificate.\nSee docs/standard-path.md and docs/finshield.md."),
        "approve-access" => Some("Usage: fintetherd approve-access [--data-dir PATH]\n\nShow what the current access.toml allows and record your approval. `fintetherd connect`\nrefuses an access.toml that changed since the last approval.\nRequires a real terminal. See docs/standard-contract.md."),
        "bootstrap-proof" => Some("Usage: fintetherd bootstrap-proof [--data-dir PATH]\n\nUnbound key-proof for a signed-in first-party owner app. Prompts for the bootstrap\ncontext JSON and explicit confirmation. See docs/http-api.md."),
        #[cfg(unix)]
        "diagnose" => diagnostics::subcommand_help(flag),
        #[cfg(not(unix))]
        "diagnose" => Some(
            "Usage: fintetherd diagnose [--data-dir PATH] [--origin URL] [--connect-log PATH] [--export] [--json]\n\n\
Read-only per-layer connection and authentication checks with stable codes.\n\
Does not pair or write credentials. See docs/connection-diagnostics.md.",
        ),
        "enroll-owner-grant-key" => Some("Usage: fintetherd enroll-owner-grant-key --signer-id ID --public-key HEX [--data-dir PATH]\n\nStore an owner-held Ed25519 public key on this device. Later approvals must carry that key's signature over request_id, args_digest, device_id, expires_at and nonce. Requires a real terminal and the exact confirmation line enroll. A password does not replace that signature.\nPATH must be a private 0700 directory (default ./fintetherd-data)."),
        "device-posture" => Some("Usage: fintetherd device-posture [--data-dir PATH]\n\nPrint this device's posture: file-backed key, enrolled owner grant signer, and that tool arguments are still plaintext on the gateway. Hardware backing is reported and is not available."),
        "hardware-device-key" => Some("Usage: fintetherd hardware-device-key [--data-dir PATH]\n\nPrint the hardware-backed device key status. This release has no hardware module enrolled. The live device key stays the file device.key."),
        _ => None,
    }
}
#[cfg(test)]
mod help_tests {
    use super::subcommand_help;
    #[test]
    fn subcommand_help_is_exact_static_and_never_echoes_input() {
        for sub in [
            "pair",
            "connect",
            "bootstrap-proof",
            "diagnose",
            "enroll-owner-grant-key",
            "device-posture",
            "hardware-device-key",
        ] {
            for flag in ["--help", "-h"] {
                let text = subcommand_help(sub, flag).expect("usage");
                assert!(text.starts_with(&format!("Usage: fintetherd {sub}")));
            }
        }
        assert!(subcommand_help("connect", "--read-root").is_none());
        assert!(subcommand_help("pair", "1234-ABCD-5678-EFGH").is_none());
        assert!(subcommand_help("legacy", "--help").is_none());
        let connect = subcommand_help("connect", "--help").unwrap();
        assert!(connect.contains("--data-dir"));
        assert!(!connect.contains("--read-root"));
        assert!(!connect.contains("--write-root"));
        assert!(!connect.contains("--policy-file"));
        assert!(!connect.contains("fs_read"));
        assert!(!connect.contains("fintetherd pair"));
    }
}
fn args(values: Vec<OsString>) -> Result<PathBuf> {
    match values.as_slice(){[]=>Ok("./fintetherd-data".into()),[flag,path]if flag=="--data-dir"&&!path.is_empty()=>Ok(path.into()),_=>bail!("unsupported pairing arguments; use pair [--data-dir PATH]; never supply a code on the command line")}
}
fn origin(input: &str) -> Result<String> {
    let url = reqwest::Url::parse(input)
        .map_err(|_| anyhow::anyhow!("enter an HTTPS gateway origin only"))?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("enter an HTTPS gateway origin only");
    }
    Ok(url.origin().ascii_serialization())
}
fn now_ms() -> Result<i64> {
    #[cfg(test)]
    if let Some(now) = a17_support::now_ms() {
        return Ok(now);
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .ok_or_else(|| anyhow::anyhow!("system clock unavailable"))
}
fn yes(value: &str) -> bool {
    matches!(value.trim(), "y" | "yes")
}
fn inert(value: &str) -> String {
    let mut result = String::new();
    for c in value.chars().take(256) {
        if c.is_control()
            || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200e}'|'\u{200f}')
        {
            result.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            result.push(c);
        }
    }
    result
}
async fn response<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    cancel: &Cancellation,
) -> Result<T> {
    response_with(request, cancel, &[]).await
}
/// Like `response`, with a specific message for listed refusal statuses.
async fn response_with<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    cancel: &Cancellation,
    refusals: &[(u16, &str)],
) -> Result<T> {
    let operation = async {
        let mut response = request
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("HTTPS pairing request failed"))?;
        if response.status() != 200 {
            let status = response.status().as_u16();
            match refusals.iter().find(|(code, _)| *code == status) {
                Some((_, message)) => bail!("{message}"),
                None => bail!("pairing request refused"),
            }
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("pairing reply unavailable"))?
        {
            if bytes.len() + chunk.len() > 8192 {
                bail!("pairing reply too large");
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid pairing reply"))
    };
    tokio::select! {result=tokio::time::timeout(Duration::from_secs(10),operation)=>result.map_err(|_|anyhow::anyhow!("pairing request timed out"))?,_=terminal::cancelled(cancel.receiver.clone())=>bail!("pairing cancelled")}
}
fn proof(
    key: &ed25519_dalek::SigningKey,
    origin: &str,
    purpose: KeyProofPurpose,
    binding: BTreeMap<String, String>,
) -> Result<String> {
    sign_key_proof(
        key,
        &KeyProofPayload {
            purpose,
            gateway_origin: origin.into(),
            public_key_hex: hex::encode(key.verifying_key().as_bytes()),
            binding,
            iat: now_ms()?,
        },
    )
    .map_err(|_| anyhow::anyhow!("device proof unavailable"))
}
pub(super) async fn install(values: Vec<OsString>) -> Result<()> {
    install::run(values).await
}
pub(super) async fn rename(values: Vec<OsString>) -> Result<()> {
    rename::run(values).await
}
pub(super) async fn approve_signin(values: Vec<OsString>) -> Result<()> {
    approve_signin::run(values).await
}
pub(super) async fn standard_connect(
    values: Vec<OsString>,
    selection: crate::owner_backend::OwnerBackendSelection,
) -> Result<()> {
    standard_session::run(values, selection).await
}
pub(super) async fn approve_access(values: Vec<OsString>) -> Result<()> {
    approve_access::run(values).await
}
pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let dir = args(values)?;
    if std::env::var_os("FINTETHER_PAIRING_CODE").is_some() {
        bail!("pairing code environment input is forbidden; use an interactive terminal");
    }
    for flag in [
        "FINTETHER_ALLOW_INSECURE_PLAINTEXT",
        "FINTETHER_ALLOW_UNPINNED_GATEWAY",
    ] {
        if std::env::var_os(flag).is_some() {
            bail!("insecure or unpinned escape flags are not permitted for pairing");
        }
    }
    if !std::io::stdin().is_terminal() {
        bail!("pairing requires an interactive terminal, including over SSH");
    }
    if std::fs::symlink_metadata(dir.join("pairing.json")).is_ok() {
        bail!("already paired; explicit confirmed repair or unpair is required");
    }
    let cancel = Cancellation::new()?;
    let gateway = origin(&cancel.prompt("Gateway address: ", false, 2048).await?)?;
    let code = normalize_pairing_code(&cancel.prompt("Pairing code: ", true, 64).await?)
        .map_err(|_| anyhow::anyhow!("invalid pairing code format"))?;
    let _lock = private_identity::prepare(&dir)?;
    if std::fs::symlink_metadata(dir.join("pairing.json")).is_ok() {
        bail!("already paired; explicit confirmed repair or unpair is required");
    }
    let mut key = private_identity::load_or_generate(&dir)?;
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10));
    if let Some(path) = std::env::var_os("FINTETHER_TLS_CA_FILE") {
        let ca = std::fs::read(path).map_err(|_| anyhow::anyhow!("pairing CA unavailable"))?;
        let cert = reqwest::Certificate::from_pem(&ca)
            .map_err(|_| anyhow::anyhow!("invalid pairing CA"))?;
        builder = builder.add_root_certificate(cert);
    }
    let client = builder
        .build()
        .map_err(|_| anyhow::anyhow!("HTTPS client unavailable"))?;
    let mut rotated = false;
    let pending: Pending = loop {
        let body = PairEnrollRequest {
            daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
            one_time_code: code.clone(),
            public_key_hex: hex::encode(key.signing.verifying_key().as_bytes()),
            platform: PairPlatform::Desktop,
            display_name: None,
            device_key_proof: proof(
                &key.signing,
                &gateway,
                KeyProofPurpose::Enroll,
                BTreeMap::from([(
                    "code_hash".into(),
                    pairing_code_hash(&code)
                        .map_err(|_| anyhow::anyhow!("invalid pairing code"))?,
                )]),
            )?,
        };
        // Only status inspection, never a logged response body. The successful reply
        // still passes the same bounded reader; rebuilding this POST is forbidden.
        let request = client.post(format!("{gateway}/v1/enroll")).json(&body);
        let sent = tokio::select! {r=request.send()=>r.map_err(|_|anyhow::anyhow!("HTTPS pairing request failed"))?,_=terminal::cancelled(cancel.receiver.clone())=>bail!("pairing cancelled")};
        if sent.status() == 403 && !rotated {
            drop(sent);
            println!("This device key was revoked. A new key requires separate confirmation; the old key will be preserved.");
            if !yes(&cancel
                .prompt("Rotate revoked device key? [y/N]: ", false, 8)
                .await?)
            {
                bail!("pairing cancelled; revoked key preserved");
            }
            key = private_identity::rotate_revoked(&dir)?;
            rotated = true;
            continue;
        }
        if sent.status() != 200 {
            bail!("pairing code invalid, expired, consumed or refused");
        }
        let operation = async {
            let mut sent = sent;
            let mut data = Vec::new();
            while let Some(chunk) = sent
                .chunk()
                .await
                .map_err(|_| anyhow::anyhow!("pairing reply unavailable"))?
            {
                if data.len() + chunk.len() > 8192 {
                    bail!("pairing reply too large");
                }
                data.extend_from_slice(&chunk);
            }
            serde_json::from_slice::<Pending>(&data)
                .map_err(|_| anyhow::anyhow!("invalid pending pairing reply"))
        };
        break tokio::select! {r=tokio::time::timeout(Duration::from_secs(10),operation)=>r.map_err(|_|anyhow::anyhow!("pairing reply timed out"))??,_=terminal::cancelled(cancel.receiver.clone())=>bail!("pairing cancelled")};
    };
    if pending.enrollment_id.len() > 128
        || pending.enrollment_id.is_empty()
        || pending.confirm_by <= now_ms()?
        || pending.owner_display.issuer_display.len() > 1024
        || pending.owner_display.account_hint.len() > 1024
    {
        bail!("invalid pending pairing context");
    }
    println!(
        "This device will be controlled by: {} account {}",
        inert(&pending.owner_display.issuer_display),
        inert(&pending.owner_display.account_hint)
    );
    println!("Only continue if this is YOUR account and you minted this code yourself.");
    let confirmed = yes(&cancel.prompt("Pair this device? [y/N]: ", false, 8).await?);
    let body = PairConfirmRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        enrollment_id: pending.enrollment_id.clone(),
        device_key_proof: proof(
            &key.signing,
            &gateway,
            KeyProofPurpose::EnrollConfirm,
            BTreeMap::from([("enrollment_id".into(), pending.enrollment_id)]),
        )?,
    };
    if !confirmed {
        let _: serde_json::Value = response(
            client
                .post(format!("{gateway}/v1/enroll/cancel"))
                .json(&body),
            &cancel,
        )
        .await?;
        bail!("pairing cancelled; no owner pin was saved");
    }
    let result: Confirmed = response(
        client
            .post(format!("{gateway}/v1/enroll/confirm"))
            .json(&body),
        &cancel,
    )
    .await?;
    let pins = PairingPins::new(
        gateway,
        result.device_id,
        hex::encode(key.signing.verifying_key().as_bytes()),
        result.owner,
        result.gateway_public_key,
        result.device_token,
        result.enrolled_at,
    )
    .map_err(|_| anyhow::anyhow!("confirmed pairing identity or pin mismatch"))?;
    pins.publish_new(dir.join("pairing.json"))?;
    println!("Paired. Ready for a secure device connection; this command has not connected WSS.");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsupported_arguments_are_rejected_without_returning_their_contents() {
        assert!(args(vec!["fixture-positional".into()]).is_err());
        assert!(args(vec!["--code".into(), "fixture-positional".into()]).is_err());
        assert_eq!(args(vec![]).unwrap(), PathBuf::from("./fintetherd-data"));
    }
    #[test]
    fn origin_and_terminal_confirmation_are_strict_and_display_is_inert() {
        assert!(origin("http://localhost").is_err());
        assert!(origin("https://u:p@host.example").is_err());
        assert!(origin("https://host.example/path").is_err());
        assert_eq!(
            origin("https://HOST.example:443/").unwrap(),
            "https://host.example"
        );
        assert!(yes("yes"));
        assert!(!yes("YES"));
        assert!(!yes(""));
        assert!(!inert("\x1b[2J\r\n\u{202e}").contains('\x1b'));
        assert!(!inert("\x1b[2J\r\n\u{202e}").contains('\u{202e}'));
    }

    #[test]
    fn install_and_approve_signin_accept_cimd_sized_client_ids() {
        let over_128 = format!("https://agent.example/fintether/{}.json", "a".repeat(130));
        assert!(over_128.len() > 128 && over_128.len() <= MAX_AGENT_CLIENT_ID_LEN);
        assert!(gateway_agent_client_id_valid(&over_128));
        assert!(!gateway_agent_client_id_valid(
            &"a".repeat(MAX_AGENT_CLIENT_ID_LEN + 1)
        ));
        assert!(!gateway_agent_client_id_valid(""));
    }
}
