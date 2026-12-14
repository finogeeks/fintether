//! Local connection diagnostics (`fintetherd diagnose`). Read-only; never pairs or mutates pairing.json.

use super::private_identity;
use anyhow::{bail, Context, Result};
use fintether_agent::pairing_state::{PairingPins, PairingStateError};
use fintether_diagnostics::{
    redact_string, CheckStatus, ComponentInfo, DiagnosticCheck, DiagnosticReport, OverallStatus,
    SCHEMA,
};
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug)]
struct LocalArgs {
    data_dir: PathBuf,
    origin_override: Option<String>,
    connect_log: Option<PathBuf>,
    export: bool,
    json_only: bool,
}

pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let args = parse_args(values)?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    let (report, stdout) = collect(&args, now_ms).await?;
    if args.export {
        let path = args.data_dir.join("diagnostics-export.json");
        let export = report.to_support_export();
        write_support_export(&path, &serde_json::to_vec_pretty(&export)?)?;
        if !args.json_only {
            println!("support export written to {}", path.display());
        }
    }
    if args.json_only {
        println!(
            "{}",
            serde_json::to_string_pretty(&report.to_support_export())?
        );
    } else {
        print_human(&report, &stdout);
    }
    if report.overall == OverallStatus::Failed {
        std::process::exit(1);
    }
    Ok(())
}

async fn collect(args: &LocalArgs, now_ms: i64) -> Result<(DiagnosticReport, String)> {
    let mut checks = Vec::new();
    let mut pairing: Option<PairingPins> = None;
    let origin = resolve_origin(args, &mut checks, &mut pairing)?;
    if let Some(reach_origin) = origin {
        let target =
            pairing
                .as_ref()
                .map_or(OriginTarget::ReachabilityOverride(&reach_origin), |pins| {
                    if reach_origin == pins.gateway_origin() {
                        OriginTarget::PairedGateway(pins.gateway_origin())
                    } else {
                        OriginTarget::ReachabilityOverride(&reach_origin)
                    }
                });
        gateway_checks(target, &mut checks).await;
    }
    if let Some(pins) = pairing.as_ref() {
        // Device credentials always use the origin stored in pairing.json only.
        remote_device_checks(pins, now_ms, &mut checks).await?;
    }
    if let Some(log) = &args.connect_log {
        connect_log_check(log, &mut checks);
    } else if pairing.is_some() {
        checks.push(DiagnosticCheck::skip(
            "device_session",
            "device_connect_not_running",
            "Set FINTETHER_CONNECT_LOG or pass --connect-log to verify a live connect session.",
        ));
    }
    let version = env!("CARGO_PKG_VERSION");
    let report = DiagnosticReport::new(
        ComponentInfo {
            name: "fintetherd".into(),
            version: version.into(),
            build_id: Some("fintether-local-owner-wss".into()),
        },
        now_ms,
        checks,
    );
    Ok((report, pairing_meta(pairing.as_ref())))
}

fn pairing_meta(pins: Option<&PairingPins>) -> String {
    match pins {
        Some(p) => format!(
            "device_id={} gateway_origin={}",
            p.device_id(),
            p.gateway_origin()
        ),
        None => String::new(),
    }
}

fn resolve_origin(
    args: &LocalArgs,
    checks: &mut Vec<DiagnosticCheck>,
    pairing: &mut Option<PairingPins>,
) -> Result<Option<String>> {
    let data_dir = &args.data_dir;
    if !data_dir.is_dir() {
        checks.push(DiagnosticCheck::fail(
            "device_local",
            "device_not_paired",
            "Device data directory does not exist.",
        ));
        return Ok(None);
    }
    let path = data_dir.join("pairing.json");
    if !path.exists() {
        checks.push(DiagnosticCheck::fail(
            "device_local",
            "device_not_paired",
            "No pairing.json in the device data directory.",
        ));
        return Ok(args.origin_override.clone());
    }
    let key = private_identity::load_existing(data_dir)?;
    let pins = match PairingPins::load(&path, &hex::encode(key.signing.verifying_key().to_bytes()))
    {
        Ok(p) => p,
        Err(PairingStateError::Invalid) | Err(PairingStateError::Storage(_)) => {
            checks.push(DiagnosticCheck::fail(
                "device_local",
                "pairing_unreadable",
                "pairing.json is not a valid FinTether pairing record.",
            ));
            return Ok(args.origin_override.clone());
        }
        Err(e) => return Err(e.into()),
    };
    checks.push(DiagnosticCheck::ok(
        "device_local",
        "device_pairing_present",
        format!(
            "Device {} is paired to the configured gateway.",
            pins.device_id()
        ),
    ));
    let origin = args
        .origin_override
        .clone()
        .unwrap_or_else(|| pins.gateway_origin().to_string());
    if origin != pins.gateway_origin() {
        checks.push(DiagnosticCheck::fail(
            "device_local",
            "pairing_origin_mismatch",
            "Requested origin does not match the paired gateway origin.",
        ));
    }
    *pairing = Some(pins);
    Ok(Some(origin))
}

#[derive(Clone, Copy)]
enum OriginTarget<'a> {
    ReachabilityOverride(&'a str),
    PairedGateway(&'a str),
}

impl OriginTarget<'_> {
    fn url(&self) -> &str {
        match self {
            OriginTarget::ReachabilityOverride(u) | OriginTarget::PairedGateway(u) => u,
        }
    }

    fn summary_prefix(self) -> String {
        match self {
            OriginTarget::ReachabilityOverride(url) => {
                format!("target=reachability_override origin={url}: ")
            }
            OriginTarget::PairedGateway(url) => format!("target=paired_gateway origin={url}: "),
        }
    }
}

fn label_summary(target: OriginTarget<'_>, summary: impl Into<String>) -> String {
    format!("{}{}", target.summary_prefix(), summary.into())
}

async fn gateway_checks(target: OriginTarget<'_>, checks: &mut Vec<DiagnosticCheck>) {
    let origin = target.url();
    if fintether_agent::tls_client::require_tls_url(origin).is_err() {
        checks.push(DiagnosticCheck::fail(
            "client_transport",
            "client_transport_misconfigured",
            label_summary(
                target,
                "Owner origin must be https:// or wss:// with no path, query, userinfo, or fragment.",
            ),
        ));
        return;
    }
    let client = match reachability_http_client() {
        Ok(c) => c,
        Err(_) => {
            checks.push(DiagnosticCheck::fail(
                "reachability",
                "gateway_unreachable",
                label_summary(target, "Could not build HTTPS client for gateway checks."),
            ));
            return;
        }
    };
    let url = format!(
        "{}/.well-known/oauth-protected-resource",
        origin.trim_end_matches('/')
    );
    let response = client.get(&url).send().await;
    match response {
        Ok(r) => {
            let status = r.status();
            let body = r.text().await.unwrap_or_default();
            if status.as_u16() == 503 && body.contains("Request refused") {
                checks.push(DiagnosticCheck::fail(
                    "owner",
                    "owner_not_provisioned",
                    label_summary(
                        target,
                        "Gateway is refusing work because no owner exists yet.",
                    ),
                ));
            } else if !status.is_success() {
                checks.push(DiagnosticCheck::fail(
                    "reachability",
                    "gateway_metadata_invalid",
                    label_summary(target, format!("Metadata HTTP {status}")),
                ));
            } else if !body.contains("/mcp") {
                checks.push(DiagnosticCheck::fail(
                    "reachability",
                    "gateway_metadata_invalid",
                    label_summary(target, "Metadata did not advertise /mcp."),
                ));
            } else {
                checks.push(DiagnosticCheck::ok(
                    "reachability",
                    "gateway_metadata_valid",
                    label_summary(target, "OAuth protected-resource metadata is reachable."),
                ));
            }
        }
        Err(e) => {
            let msg = e.to_string();
            let tls_err = msg.contains("certificate")
                || msg.contains("Certificate")
                || msg.contains("TLS")
                || msg.contains("ssl");
            let code = if tls_err {
                "gateway_tls_failed"
            } else {
                "gateway_unreachable"
            };
            let layer = if tls_err { "tls" } else { "reachability" };
            let summary = if tls_err {
                "TLS handshake or certificate verification failed."
            } else {
                "Could not reach the gateway protected-resource metadata."
            };
            checks.push(DiagnosticCheck::fail(
                layer,
                code,
                label_summary(target, summary),
            ));
        }
    }
}

async fn remote_device_checks(
    pins: &PairingPins,
    now_ms: i64,
    checks: &mut Vec<DiagnosticCheck>,
) -> Result<()> {
    let pinned = pins.gateway_origin();
    let target = OriginTarget::PairedGateway(pinned);
    let client = device_credential_http_client().context("https client")?;
    let body = serde_json::json!({
        "device_id": pins.device_id(),
        "device_public_key": pins.device_public_key(),
        "owner": pins.owner(),
    });
    let url = format!("{}/v1/diagnostics/device", pinned.trim_end_matches('/'));
    let response = client
        .post(url)
        .header("Authorization", format!("Bearer {}", pins.device_token()))
        .json(&body)
        .send()
        .await
        .context("gateway device diagnostics")?;
    if !response.status().is_success() {
        checks.push(DiagnosticCheck::fail(
            "device_enrollment",
            "gateway_unreachable",
            label_summary(
                target,
                format!("Device diagnostics HTTP {}", response.status()),
            ),
        ));
        return Ok(());
    }
    let remote: DiagnosticReport = response.json().await.context("decode diagnostics")?;
    for check in remote.checks {
        if check.status != CheckStatus::Skip {
            let mut tagged = check;
            tagged.summary = label_summary(target, tagged.summary);
            checks.push(tagged);
        }
    }
    let _ = now_ms;
    Ok(())
}

fn connect_log_check(log: &PathBuf, checks: &mut Vec<DiagnosticCheck>) {
    if !log.is_file() {
        checks.push(DiagnosticCheck::fail(
            "device_session",
            "device_connect_not_running",
            "Connect log file is missing.",
        ));
        return;
    }
    let content = std::fs::read_to_string(log).unwrap_or_default();
    if content.contains("Owner-authenticated WSS connected") {
        checks.push(DiagnosticCheck::ok(
            "device_session",
            "device_session_online",
            "Connect log shows an owner-authenticated session.",
        ));
    } else {
        checks.push(DiagnosticCheck::fail(
            "device_session",
            "device_connect_not_running",
            "Connect log does not show Owner-authenticated WSS connected.",
        ));
    }
}

fn write_support_export(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let temp = parent.join(format!(".diagnostics-export-{}.tmp", ulid::Ulid::new()));
        struct TempFile(std::path::PathBuf);
        impl Drop for TempFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let temp_guard = TempFile(temp.clone());
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp_guard.0)
            .with_context(|| format!("create temporary export {}", temp_guard.0.display()))?;
        let chmod_rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if chmod_rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("set mode 0600 on {}", temp_guard.0.display()));
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp_guard.0, path).with_context(|| {
            format!(
                "publish support export to {} (symlinks are replaced, not followed)",
                path.display()
            )
        })?;
        std::mem::forget(temp_guard);
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("sync export directory {}", parent.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

fn tls_ca_builder() -> Result<reqwest::ClientBuilder> {
    let mut builder = reqwest::Client::builder();
    if let Ok(path) = std::env::var("FINTETHER_TLS_CA_FILE") {
        let pem = std::fs::read(path)?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
    }
    Ok(builder)
}

fn reachability_http_client() -> Result<reqwest::Client> {
    Ok(tls_ca_builder()?.build()?)
}

/// Device tokens must never be sent to another origin via redirects.
fn device_credential_http_client() -> Result<reqwest::Client> {
    Ok(tls_ca_builder()?
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

fn parse_args(values: Vec<OsString>) -> Result<LocalArgs> {
    let mut data_dir: Option<PathBuf> = None;
    let mut origin_override = None;
    let mut connect_log = None;
    let mut export = false;
    let mut json_only = false;
    let mut iter = values.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.to_string_lossy();
        match s.as_ref() {
            "--data-dir" => {
                data_dir = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| anyhow::anyhow!("--data-dir needs a path"))?,
                ));
            }
            "--origin" => {
                origin_override = Some(
                    iter.next()
                        .ok_or_else(|| anyhow::anyhow!("--origin needs a value"))?
                        .to_string_lossy()
                        .into_owned(),
                );
            }
            "--connect-log" => {
                connect_log =
                    Some(PathBuf::from(iter.next().ok_or_else(|| {
                        anyhow::anyhow!("--connect-log needs a path")
                    })?));
            }
            "--export" => export = true,
            "--json" => json_only = true,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => bail!("unsupported diagnose argument: {other}"),
        }
    }
    Ok(LocalArgs {
        data_dir: data_dir.unwrap_or_else(|| PathBuf::from("./fintetherd-data")),
        origin_override,
        connect_log: connect_log
            .or_else(|| std::env::var_os("FINTETHER_CONNECT_LOG").map(PathBuf::from)),
        export,
        json_only,
    })
}

fn print_help() {
    println!(
        "Usage: fintetherd diagnose [--data-dir PATH] [--origin URL] [--connect-log PATH] [--export] [--json]\n\n\
Read-only connection and authentication diagnostics (I02). Does not pair, enroll, or modify pairing.json.\n\
Re-run after fixing a failure to confirm the new state.\n\n\
Environment: FINTETHER_TLS_CA_FILE, FINTETHER_CONNECT_LOG.\n\
See docs/connection-diagnostics.md."
    );
}

fn print_human(report: &DiagnosticReport, meta: &str) {
    println!("{SCHEMA} correlation_id={}", report.correlation_id);
    if !meta.is_empty() {
        println!("{meta}");
    }
    for c in &report.checks {
        let status = match c.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skip => "skip",
        };
        println!(
            "RESULT {} {} [{}] {}",
            c.code,
            status,
            c.layer,
            redact_string(&c.summary)
        );
        if c.status == CheckStatus::Fail {
            println!("  -> {}", redact_string(&c.remediation));
        }
    }
    println!("overall: {:?}", report.overall);
}

pub fn subcommand_help(flag: &str) -> Option<&'static str> {
    if flag == "--help" || flag == "-h" {
        Some(
            "Usage: fintetherd diagnose [--data-dir PATH] [--origin URL] [--connect-log PATH] [--export] [--json]\n\n\
Read-only per-layer connection and authentication checks with stable codes.\n\
Does not pair or write credentials. See docs/connection-diagnostics.md.",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use fintether_agent::pairing_state::PairingPins;
    use fintether_diagnostics::redact_json;
    use fintether_protocol::Principal;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn export_redacts_device_token_in_summary() {
        let secret = "d".repeat(64);
        let raw = serde_json::json!({"device_token": secret, "summary": secret});
        let out = redact_json(&raw);
        assert!(!out.to_string().contains(&secret));
    }

    #[cfg(unix)]
    #[test]
    fn support_export_file_is_mode_0600() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("diagnostics-export.json");
        write_support_export(&path, br#"{}"#)?;
        let mode = path.metadata()?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "export must be owner-read/write only");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn support_export_replaces_preexisting_world_readable_file() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("diagnostics-export.json");
        std::fs::write(&path, b"old")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        write_support_export(&path, br#"{"new":true}"#)?;
        assert_eq!(std::fs::read(&path)?, br#"{"new":true}"#);
        let mode = path.metadata()?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn support_export_leaves_no_temp_file_after_success() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("diagnostics-export.json");
        write_support_export(&path, br#"{}"#)?;
        assert_no_diagnostics_export_temps(dir.path())?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn support_export_leaves_no_temp_file_after_failed_publish() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("diagnostics-export.json");
        std::fs::create_dir(&path)?;
        assert!(write_support_export(&path, br#"{}"#).is_err());
        assert_no_diagnostics_export_temps(dir.path())?;
        Ok(())
    }

    fn assert_no_diagnostics_export_temps(dir: &std::path::Path) -> Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name();
            let s = name.to_string_lossy();
            assert!(
                !s.starts_with(".diagnostics-export-"),
                "unexpected temp file {s}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn support_export_does_not_follow_symlink_at_destination() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("secret-target.json");
        std::fs::write(&target, b"unchanged")?;
        let link = dir.path().join("diagnostics-export.json");
        std::os::unix::fs::symlink(&target, &link)?;
        write_support_export(&link, br#"{"export":true}"#)?;
        assert_eq!(
            std::fs::read(&target)?,
            b"unchanged",
            "symlink target must not be modified"
        );
        assert_eq!(std::fs::read(&link)?, br#"{"export":true}"#);
        assert!(link.symlink_metadata()?.file_type().is_file());
        Ok(())
    }

    #[test]
    fn support_export_summary_uses_placeholders_not_home_path() {
        let pathy = "/home/alice/fintetherd-data/connect.log";
        let check = fintether_diagnostics::DiagnosticCheck::fail(
            "device_session",
            "device_connect_not_running",
            format!("Connect log missing: {pathy}"),
        );
        let summary =
            fintether_diagnostics::summary_for_export(&check.code, check.status, &check.summary);
        assert!(!summary.contains("/home/alice"));
        assert!(summary.contains("Connect log"));
    }

    fn paired_dir(pinned: &str) -> (tempfile::TempDir, SigningKey) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let signing = SigningKey::from_bytes(&[81; 32]);
        super::super::private_identity::prepare(dir.path()).unwrap();
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = dir.path().join("device.key");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&signing.to_bytes()).unwrap();
        let gateway_key = SigningKey::from_bytes(&[82; 32]);
        let pins = PairingPins::new(
            pinned.into(),
            fintether_protocol::device_id_from_public(&signing.verifying_key()),
            hex::encode(signing.verifying_key().as_bytes()),
            Principal {
                tenant_id: "default".into(),
                issuer: "https://test.invalid/identity/local".into(),
                subject: "owner".into(),
            },
            hex::encode(gateway_key.verifying_key().as_bytes()),
            "a".repeat(64),
            1_000,
        )
        .unwrap();
        pins.publish_new(dir.path().join("pairing.json")).unwrap();
        (dir, signing)
    }

    #[test]
    fn origin_override_mismatch_keeps_pairing_for_pinned_device_checks() {
        let pinned = "https://pinned.example";
        let (dir, _) = paired_dir(pinned);
        let mut checks = Vec::new();
        let mut pairing = None;
        let args = LocalArgs {
            data_dir: dir.path().to_path_buf(),
            origin_override: Some("https://evil.example".into()),
            connect_log: None,
            export: false,
            json_only: false,
        };
        let reach = resolve_origin(&args, &mut checks, &mut pairing)
            .unwrap()
            .unwrap();
        assert_eq!(reach, "https://evil.example");
        let pins = pairing.expect("paired state");
        assert_eq!(pins.gateway_origin(), pinned);
        assert_ne!(reach, pins.gateway_origin());
        assert!(checks.iter().any(|c| c.code == "pairing_origin_mismatch"));
    }

    #[tokio::test]
    async fn gateway_check_summaries_name_paired_gateway_target() {
        let mut checks = Vec::new();
        gateway_checks(
            OriginTarget::PairedGateway("https://pinned.example"),
            &mut checks,
        )
        .await;
        assert!(!checks.is_empty());
        for check in &checks {
            assert!(
                check
                    .summary
                    .starts_with("target=paired_gateway origin=https://pinned.example:"),
                "summary: {}",
                check.summary
            );
        }
    }

    #[tokio::test]
    async fn gateway_check_summaries_name_reachability_override_target() {
        let mut checks = Vec::new();
        gateway_checks(
            OriginTarget::ReachabilityOverride("https://evil.example"),
            &mut checks,
        )
        .await;
        assert!(!checks.is_empty());
        for check in &checks {
            assert!(
                check
                    .summary
                    .starts_with("target=reachability_override origin=https://evil.example:"),
                "summary: {}",
                check.summary
            );
        }
    }

    #[tokio::test]
    async fn device_credential_post_does_not_follow_redirect_to_other_origin() {
        use http_body_util::Full;
        use hyper::body::Bytes;
        use hyper::service::service_fn;
        use hyper::{Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let evil_hits = Arc::new(AtomicUsize::new(0));
        let evil_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_port = evil_listener.local_addr().unwrap().port();
        let evil_origin = format!("http://127.0.0.1:{evil_port}");
        let evil_hits_bg = evil_hits.clone();
        let evil_server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = evil_listener.accept().await else {
                    break;
                };
                let evil_hits_bg = evil_hits_bg.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let evil_hits_bg = evil_hits_bg.clone();
                        async move {
                            if req.method() == hyper::Method::POST
                                && req.uri().path() == "/v1/diagnostics/device"
                            {
                                evil_hits_bg.fetch_add(1, Ordering::SeqCst);
                            }
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from("{\"checks\":[]}")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, service)
                    .await;
                });
            }
        });

        let pinned_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pinned_port = pinned_listener.local_addr().unwrap().port();
        let pinned_origin = format!("http://127.0.0.1:{pinned_port}");
        let redirect_to = format!("{evil_origin}/v1/diagnostics/device");
        let pinned_server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = pinned_listener.accept().await else {
                    break;
                };
                let redirect_to = redirect_to.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let redirect_to = redirect_to.clone();
                        async move {
                            let response = if req.uri().path() == "/v1/diagnostics/device" {
                                Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header(hyper::header::LOCATION, redirect_to)
                                    .body(Full::new(Bytes::from("redirect")))
                                    .unwrap()
                            } else {
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            };
                            Ok::<_, hyper::Error>(response)
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, service)
                    .await;
                });
            }
        });

        let client = device_credential_http_client().unwrap();
        let url = format!("{pinned_origin}/v1/diagnostics/device");
        let response = client
            .post(&url)
            .header("Authorization", format!("Bearer {}", "b".repeat(64)))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(evil_hits.load(Ordering::SeqCst), 0);

        evil_server.abort();
        pinned_server.abort();
    }
}
