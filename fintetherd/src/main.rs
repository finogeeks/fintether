use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use clap::{Parser, ValueEnum};
use fintether_agent::hosts::{AuditRecord, AuditSink};
use fintether_agent::policy::StaticAllowlist;
use fintether_agent::{
    load_connection_count, run_with_reconnect, AgentConfig, AgentHosts, ApprovalDecision,
};
use fintether_testkit::{FileKeyStore, ProgrammableApproval};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

mod approval_modes;
mod daemon_root_layout;
mod declared_tools;
mod environment_service;
mod execution_backend;
mod finsafe;
#[cfg(unix)]
mod governance;
mod host_tools;
mod owner_backend;
mod pairing_cli;
mod policy_source;
mod reloading_policy;
mod root_ids;
mod runtime_cli;
mod safe_fs;

use approval_modes::TtyApproval;
use execution_backend::{BackendPaths, ExecutionBackendKind, FinsafeOptions};
use fintether_audit::{ChainedJsonl, JsonlOptions};
use host_tools::HostToolProvider;
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliApprovalMode {
    Policy,
    Tty,
    AlwaysDeny,
    DemoAlwaysApprove,
    FullAccess,
}

#[derive(Parser)]
#[command(
    name = "fintetherd",
    after_help = "Standard device setup: fintetherd install [--data-dir PATH]; keep available: fintetherd connect [--data-dir PATH]. Runtime preparation: fintetherd env --help (Unix). See docs/getting-started.md."
)]
struct Args {
    #[arg(
        long,
        env = "FINTETHER_GATEWAY_WS",
        default_value = "ws://127.0.0.1:8787"
    )]
    gateway_ws: String,
    /// Prefer `FINTETHER_DEVICE_TOKEN_FILE`; env-only (not accepted on argv in production).
    #[arg(long, env = "FINTETHER_DEVICE_TOKEN_FILE")]
    device_token_file: Option<PathBuf>,
    #[arg(
        long,
        env = "FINTETHER_KEY_FILE",
        default_value = "./fintetherd-data/device.key"
    )]
    key_file: PathBuf,
    #[arg(
        long,
        env = "FINTETHER_AUDIT_LOG",
        default_value = "./fintetherd-data/audit.jsonl"
    )]
    audit_log: PathBuf,
    #[arg(long, env = "FINTETHER_READ_ROOT")]
    read_root: Option<PathBuf>,
    #[arg(long, env = "FINTETHER_SANDBOX_ROOT")]
    sandbox_root: Option<PathBuf>,
    #[arg(
        long,
        value_enum,
        default_value = "policy",
        env = "FINTETHER_APPROVAL_MODE"
    )]
    approval_mode: CliApprovalMode,
    /// Opt-in: change local prompt tiers to allow; explicit/default deny remains deny.
    /// Also enabled by `FINTETHER_FULL_ACCESS=1`. Off by default; never implied by debug builds.
    #[arg(long)]
    full_access: bool,
    #[arg(long, env = "FINTETHER_POLICY_FILE")]
    policy_file: Option<PathBuf>,
    #[arg(long, env = "FINTETHER_TOOLS_FILE")]
    tools_file: Option<PathBuf>,
    #[arg(long, help = "Use testkit echo tools (demo only)")]
    demo: bool,
    #[arg(
        long,
        value_enum,
        default_value = "builtin",
        env = "FINTETHER_EXECUTION_BACKEND",
        help = "Tool/bot execution backend (builtin, finsafe, or external integrator hook)"
    )]
    execution_backend: ExecutionBackendKind,
    #[arg(
        long,
        env = "FINSAFE_BIN",
        help = "Path to finsafe CLI when using finsafe backend"
    )]
    finsafe_bin: Option<PathBuf>,
    #[arg(
        long,
        env = "FINSAFE_POLICY_DIR",
        help = "Directory for generated FinSafe wrapper policies"
    )]
    finsafe_policy_dir: Option<PathBuf>,
}

fn access_list_dir(values: &[std::ffi::OsString]) -> Option<std::path::PathBuf> {
    let mut dir = std::path::PathBuf::from("./fintetherd-data");
    let mut i = 0;
    while i + 1 < values.len() {
        if values[i] == "--data-dir" {
            dir = std::path::PathBuf::from(&values[i + 1]);
            break;
        }
        i += 1;
    }
    dir.join("access.toml").is_file().then_some(dir)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("env")) {
        return runtime_cli::run().await;
    }
    // Dispatch before legacy logging/token/config handling. Do not let generic
    // argument errors echo a mistakenly supplied secret positional value.
    if matches!(
        std::env::args_os().nth(1).as_deref(),
        Some(value) if value == "pair"
            || value == "connect"
            || value == "install"
            || value == "approve-signin"
            || value == "approve-access"
            || value == "bootstrap-proof"
            || value == "diagnose"
            || value == "rename"
            || value == "enroll-owner-grant-key"
            || value == "device-posture"
            || value == "hardware-device-key"
    ) {
        #[cfg(unix)]
        let sub = std::env::args_os().nth(1).unwrap_or_default();
        #[cfg(unix)]
        if std::env::args_os().count() == 3 {
            if let Some(text) = std::env::args_os().nth(2).and_then(|flag| {
                pairing_cli::subcommand_help(&sub.to_string_lossy(), &flag.to_string_lossy())
            }) {
                println!("{text}");
                return Ok(());
            }
        }
        #[cfg(unix)]
        {
            validate_governance_source(std::env::var_os("FINTETHER_GOVERNANCE_SOURCE").as_deref())?;
            let (rest, cli) =
                owner_backend::strip_owner_backend_flags(std::env::args_os().skip(2).collect())
                    .map_err(|()| anyhow::anyhow!(owner_backend::REFUSAL))?;
            let selection = owner_backend::resolve_owner_backend(
                &cli,
                std::env::var_os("FINTETHER_EXECUTION_BACKEND").as_deref(),
            )
            .map_err(|()| anyhow::anyhow!(owner_backend::REFUSAL))?;
            let selection = owner_backend::preflight(&selection)
                .map_err(|()| anyhow::anyhow!(owner_backend::REFUSAL))?;
            if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("connect")) {
                if let Some(dir) = access_list_dir(&rest) {
                    // The selection is not dropped here: `finsafe` confines every
                    // access.toml entry or the device refuses to start.
                    let args = vec![std::ffi::OsString::from("--data-dir"), dir.into()];
                    return pairing_cli::standard_connect(args, selection).await;
                }
                return pairing_cli::connect(rest, selection).await;
            }
            if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("install")) {
                return pairing_cli::install(rest).await;
            }
            if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("rename")) {
                return pairing_cli::rename(rest).await;
            }
            if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("approve-signin"))
            {
                return pairing_cli::approve_signin(rest).await;
            }
            if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("approve-access"))
            {
                return pairing_cli::approve_access(rest).await;
            }
            if std::env::args_os().nth(1).as_deref()
                == Some(std::ffi::OsStr::new("bootstrap-proof"))
            {
                return pairing_cli::bootstrap_proof(rest).await;
            }
            if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("diagnose")) {
                return pairing_cli::diagnose(rest).await;
            }
            if std::env::args_os().nth(1).as_deref()
                == Some(std::ffi::OsStr::new("enroll-owner-grant-key"))
            {
                return pairing_cli::enroll_owner_grant_key(rest).await;
            }
            if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("device-posture"))
            {
                return pairing_cli::device_posture(rest).await;
            }
            if std::env::args_os().nth(1).as_deref()
                == Some(std::ffi::OsStr::new("hardware-device-key"))
            {
                return pairing_cli::hardware_device_key(rest).await;
            }
            return pairing_cli::run(rest).await;
        }
        #[cfg(windows)]
        {
            let sub = std::env::args_os().nth(1).unwrap_or_default();
            if std::env::args_os().count() == 3 {
                if let Some(text) = std::env::args_os().nth(2).and_then(|flag| {
                    pairing_cli::subcommand_help(&sub.to_string_lossy(), &flag.to_string_lossy())
                }) {
                    println!("{text}");
                    return Ok(());
                }
            }
            validate_governance_source(std::env::var_os("FINTETHER_GOVERNANCE_SOURCE").as_deref())?;
            let (rest, cli) =
                owner_backend::strip_owner_backend_flags(std::env::args_os().skip(2).collect())
                    .map_err(|()| anyhow::anyhow!(owner_backend::REFUSAL))?;
            let selection = owner_backend::resolve_owner_backend(
                &cli,
                std::env::var_os("FINTETHER_EXECUTION_BACKEND").as_deref(),
            )
            .map_err(|()| anyhow::anyhow!(owner_backend::REFUSAL))?;
            if selection.kind != owner_backend::OwnerBackendKind::Builtin {
                anyhow::bail!(crate::environment_service::GUARDED_PLATFORM_UNSUPPORTED);
            }
            let selection = owner_backend::preflight(&selection)
                .map_err(|()| anyhow::anyhow!(owner_backend::REFUSAL))?;
            if sub == "connect" {
                if let Some(dir) = access_list_dir(&rest) {
                    let args = vec![std::ffi::OsString::from("--data-dir"), dir.into()];
                    return pairing_cli::standard_connect(args, selection).await;
                }
                anyhow::bail!("signed owner connection is not supported on this platform yet");
            }
            if sub == "install" {
                return pairing_cli::install(rest).await;
            }
            if sub == "approve-access" {
                return pairing_cli::approve_access(rest).await;
            }
            if sub == "device-posture" {
                return pairing_cli::device_posture(rest).await;
            }
            if sub == "hardware-device-key" {
                return pairing_cli::hardware_device_key(rest).await;
            }
            anyhow::bail!("guided pairing is not supported on this platform yet");
        }
        #[cfg(not(any(unix, windows)))]
        {
            anyhow::bail!("guided pairing is not supported on this platform yet");
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    validate_governance_source(std::env::var_os("FINTETHER_GOVERNANCE_SOURCE").as_deref())?;
    // MCP stdio spawn diagnostics append to the same JSONL as device audit (`mcp_stdio.rs`).
    std::env::set_var("FINTETHER_AUDIT_LOG", &args.audit_log);

    let device_token = if let Some(path) = args.device_token_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)?.permissions().mode();
            if mode & 0o077 != 0 {
                anyhow::bail!("device token file must be mode 0600");
            }
        }
        std::fs::read_to_string(&path)?.trim().to_string()
    } else if let Ok(tok) = std::env::var("FINTETHER_DEVICE_TOKEN") {
        if tok.trim().is_empty() {
            anyhow::bail!("FINTETHER_DEVICE_TOKEN is empty");
        }
        tok.trim().to_string()
    } else {
        anyhow::bail!("set FINTETHER_DEVICE_TOKEN_FILE (preferred) or FINTETHER_DEVICE_TOKEN env");
    };

    let keystore = if args.key_file.exists() {
        FileKeyStore::load(args.key_file.clone())?
    } else {
        FileKeyStore::generate(args.key_file.parent().unwrap_or(std::path::Path::new(".")))?
    };

    let data_dir = args
        .key_file
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf();
    let read_root = args.read_root.unwrap_or_else(|| data_dir.join("read_root"));
    let sandbox_root = args
        .sandbox_root
        .unwrap_or_else(|| data_dir.join("sandbox"));
    let policy_path_early = args
        .policy_file
        .clone()
        .unwrap_or_else(|| data_dir.join("policy.json"));
    ensure_roots_disjoint_from_data(
        &data_dir,
        &read_root,
        &sandbox_root,
        &args.key_file,
        &args.audit_log,
        &policy_path_early,
    )?;
    let finsafe_policy_dir =
        daemon_root_layout::default_policy_dir(&data_dir, args.finsafe_policy_dir.as_deref());
    daemon_root_layout::ensure_sensitive_dirs_outside_tool_roots(
        &daemon_root_layout::ToolRootLayout {
            data_dir: data_dir.clone(),
            policy_dir: finsafe_policy_dir.clone(),
            read_root: read_root.clone(),
            write_root: sandbox_root.clone(),
        },
    )?;

    let tools_path = args
        .tools_file
        .clone()
        .unwrap_or_else(|| data_dir.join("tools.toml"));
    let backend_kind = ExecutionBackendKind::from_env_or_cli(args.execution_backend);
    std::fs::create_dir_all(&read_root)?;
    std::fs::create_dir_all(&sandbox_root)?;
    if backend_kind == ExecutionBackendKind::Finsafe {
        let policy_roots = crate::finsafe::PolicyRoots::from_daemon_paths(
            read_root.clone(),
            sandbox_root.clone(),
            data_dir.clone(),
            finsafe_policy_dir.clone(),
        );
        let skip_anchors = args
            .finsafe_bin
            .as_ref()
            .filter(|p| p.is_file())
            .map(|p| crate::finsafe::finsafe_runtime_deny_globs_without_anchors(p))
            .unwrap_or_else(|| {
                std::env::var("FINSAFE_BIN")
                    .ok()
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .map(|p| crate::finsafe::finsafe_runtime_deny_globs_without_anchors(&p))
                    .unwrap_or(false)
            });
        if !skip_anchors {
            crate::finsafe::ensure_sandbox_deny_read_anchors(&policy_roots)?;
        }
    }
    let backend = execution_backend::load(
        backend_kind,
        BackendPaths {
            read_root: read_root.clone(),
            sandbox_root: sandbox_root.clone(),
            tools_file: tools_path.clone(),
            data_dir: data_dir.clone(),
        },
        args.demo,
        FinsafeOptions {
            finsafe_bin: args.finsafe_bin.clone(),
            policy_dir: Some(finsafe_policy_dir),
        },
    )?;

    let audit_chain = Arc::new(ChainedJsonl::open(
        args.audit_log.clone(),
        JsonlOptions::default(),
    )?);
    let audit = Arc::new(DeviceJsonlAudit(audit_chain.clone()));

    let fallback_tools = backend
        .composite
        .as_ref()
        .map(|c| c.tool_names())
        .unwrap_or_else(|| {
            vec![
                "surface_info".into(),
                "fs_read".into(),
                "fs_write".into(),
                "fs_delete".into(),
                "delegate_task".into(),
            ]
        });

    let full_access = full_access_enabled(
        args.full_access,
        args.approval_mode,
        std::env::var("FINTETHER_FULL_ACCESS").ok().as_deref(),
    );
    if full_access {
        reject_conflicting_approval_mode(args.approval_mode)?;
    }

    let policy_path = args
        .policy_file
        .clone()
        .unwrap_or_else(|| data_dir.join("policy.json"));
    if (matches!(args.approval_mode, CliApprovalMode::Policy) || full_access)
        && !policy_path.exists()
    {
        write_default_policy(&policy_path)?;
    }

    let reloading_policy = if matches!(args.approval_mode, CliApprovalMode::Policy) || full_access {
        Some(reloading_policy::ReloadingPolicyApproval::load(
            policy_path.clone(),
            Some(audit_chain.clone()),
            full_access,
        )?)
    } else {
        None
    };

    let approval: Arc<dyn fintether_agent::hosts::ApprovalUi> = if full_access {
        warn_full_access(backend_kind);
        reloading_policy.clone().unwrap()
    } else {
        match args.approval_mode {
            CliApprovalMode::DemoAlwaysApprove => {
                Arc::new(ProgrammableApproval::always(ApprovalDecision::Approved))
            }
            CliApprovalMode::AlwaysDeny => {
                Arc::new(ProgrammableApproval::always(ApprovalDecision::Denied))
            }
            CliApprovalMode::Tty => Arc::new(TtyApproval),
            CliApprovalMode::Policy => reloading_policy.clone().unwrap(),
            CliApprovalMode::FullAccess => unreachable!("full-access handled above"),
        }
    };

    let policy_change = combined_policy_notify(
        reloading_policy.as_ref().map(|p| p.policy_change_notify()),
        backend.composite.as_ref(),
    );
    let policy: Option<Arc<dyn fintether_agent::hosts::PolicySource>> = reloading_policy
        .map(|p| {
            Arc::new(policy_source::DevicePolicySource {
                approval: p,
                composite: backend.composite.clone(),
                fallback_tools: fallback_tools.clone(),
            }) as Arc<dyn fintether_agent::hosts::PolicySource>
        })
        .or_else(|| {
            Some(Arc::new(StaticAllowlist {
                tools: fallback_tools.clone(),
                version: Some("host-v1".into()),
            }))
        });

    let approval_detail = if args.demo {
        None
    } else if let Some(composite) = backend.composite.clone() {
        let fs = composite.fs.clone();
        Some(Arc::new(declared_tools::ChainedApprovalDetail {
            fs: host_tools::HostApprovalDetail {
                provider: HostToolProvider {
                    read_root: fs.read_root.clone(),
                    sandbox_root: fs.sandbox_root.clone(),
                    finsafe_fs: fs.finsafe_fs.clone(),
                    selected_backend: fs.selected_backend.clone(),
                },
            },
            declared: declared_tools::DeclaredToolsApprovalDetail::new(composite),
        })
            as Arc<dyn fintether_agent::hosts::ApprovalDetail>)
    } else {
        None
    };

    let hosts = AgentHosts {
        tools: backend.tools,
        bots: None,
        delegate: Some(backend.delegate),
        approval,
        keys: Arc::new(keystore),
        audit,
        policy,
        policy_change,
        approval_detail,
    };

    let gateway_pubkey = std::env::var("FINTETHER_GATEWAY_PUBKEY_HEX")
        .ok()
        .and_then(|h| fintether_agent::reconnect::parse_gateway_pubkey(&h));
    if gateway_pubkey.is_none()
        && !fintether_agent::tls_client::plaintext_allowed()
        && !std::env::var("FINTETHER_ALLOW_UNPINNED_GATEWAY")
            .map(|v| v == "1")
            .unwrap_or(false)
    {
        anyhow::bail!(
            "set FINTETHER_GATEWAY_PUBKEY_HEX (enrol/pin) or FINTETHER_ALLOW_INSECURE_PLAINTEXT=1 for dev"
        );
    }

    let config = AgentConfig {
        gateway_url: args.gateway_ws,
        device_token,
        connection_count: load_connection_count(&args.key_file)?,
        gateway_public_key: gateway_pubkey,
        heartbeat_interval: Duration::from_secs(30),
    };

    let transport = Arc::new(fintether_agent::transport::WssTransport::from_env()?);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    {
        let shutdown_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            if let Err(e) = tokio::signal::ctrl_c().await {
                tracing::warn!("ctrl-c handler: {e}");
            }
            let _ = shutdown_tx.send(true);
        });
    }
    #[cfg(unix)]
    {
        let shutdown_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = match signal(SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("sigterm handler: {e}");
                    return;
                }
            };
            let mut sigint = match signal(SignalKind::interrupt()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("sigint handler: {e}");
                    return;
                }
            };
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
            let _ = shutdown_tx.send(true);
        });
    }
    #[cfg(windows)]
    {
        let shutdown_tx = shutdown_tx.clone();
        std::thread::spawn(move || {
            if let Err(e) = install_windows_console_shutdown(shutdown_tx) {
                tracing::warn!("windows console handler: {e}");
            }
        });
    }

    tracing::info!("fintetherd starting (reconnect enabled)");
    if let Err(e) = run_with_reconnect(config, hosts, transport, &args.key_file, shutdown_rx).await
    {
        let key_copied = e
            .downcast_ref::<fintether_agent::KeyCopiedDisconnect>()
            .is_some()
            || e.downcast_ref::<fintether_agent::PeerClose>()
                .map(|p| p.is_key_copied())
                .unwrap_or(false);
        let revoked = e
            .downcast_ref::<fintether_agent::transport::DeviceRevokedDisconnect>()
            .is_some()
            || e.downcast_ref::<fintether_agent::PeerClose>()
                .map(|p| p.is_device_revoked())
                .unwrap_or(false);
        if revoked {
            eprintln!(
                "FINTETHER: device permanently revoked; re-enrollment denied (WebSocket close code {}).",
                fintether_protocol::WS_CLOSE_DEVICE_REVOKED
            );
            std::process::exit(1);
        }
        if key_copied {
            eprintln!(
                "FINTETHER: cannot connect — device key appears copied or revoked (WebSocket close code {}). Re-enroll this device.",
                fintether_protocol::WS_CLOSE_KEY_COPIED
            );
            std::process::exit(1);
        }
        if e.downcast_ref::<fintether_agent::DuplicateSessionExhausted>()
            .is_some()
        {
            eprintln!(
                "FINTETHER: duplicate session rejected (code {}); retry window expired.",
                fintether_protocol::WS_CLOSE_DUPLICATE_SESSION
            );
            std::process::exit(1);
        }
        return Err(e);
    }
    Ok(())
}

struct DeviceJsonlAudit(Arc<ChainedJsonl>);

#[async_trait]
impl AuditSink for DeviceJsonlAudit {
    async fn append(&self, record: AuditRecord) -> anyhow::Result<String> {
        let kind = if record.kind.is_empty() {
            "tool_call"
        } else {
            record.kind.as_str()
        };
        let mut payload = serde_json::json!({
            "call_id": record.call_id,
            "event": record.kind,
            "args_hash": record.args_hash,
            "result_hash": record.result_hash,
            "decision": record.decision,
        });
        if let Some(t) = record.tool {
            payload["tool"] = serde_json::json!(t);
        }
        if let Some(i) = record.intent {
            payload["intent"] = serde_json::json!(i);
        }
        if let Some(p) = record.path {
            payload["path"] = serde_json::json!(p);
        }
        if let Some(t) = record.tenant {
            payload["tenant"] = serde_json::json!(t);
        }
        if let Some(d) = record.detail {
            payload["detail"] = serde_json::json!(d);
        }
        if let Some(v) = record.exit_code {
            payload["exit_code"] = serde_json::json!(v);
        }
        if let Some(v) = record.output_bytes {
            payload["output_bytes"] = serde_json::json!(v);
        }
        if let Some(v) = record.duration_ms {
            payload["duration_ms"] = serde_json::json!(v);
        }
        if let Some(v) = record.timed_out {
            payload["timed_out"] = serde_json::json!(v);
        }
        if let Some(v) = record.resolved_command {
            payload["resolved_command"] = serde_json::json!(v);
        }
        if let Some(v) = record.execution_backend {
            payload["execution_backend"] = serde_json::json!(v);
        }
        if let Some(v) = record.policy_digest {
            payload["policy_digest"] = serde_json::json!(v);
        }
        if let Some(v) = record.selected_backend {
            payload["selected_backend"] = serde_json::json!(v);
        }
        let rec = self.0.append(kind, payload)?;
        Ok(rec.record_hash)
    }
}

fn ensure_roots_disjoint_from_data(
    data_dir: &std::path::Path,
    read_root: &std::path::Path,
    sandbox_root: &std::path::Path,
    key_file: &std::path::Path,
    audit_log: &std::path::Path,
    policy_file: &std::path::Path,
) -> anyhow::Result<()> {
    let data_canon = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_path_buf());
    for (label, root) in [("read", read_root), ("sandbox", sandbox_root)] {
        let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        if canon == data_canon {
            anyhow::bail!("{label}_root must not equal daemon data directory");
        }
        for sensitive in [key_file, audit_log, policy_file] {
            if let Ok(s) = sensitive.canonicalize() {
                if s.starts_with(&canon) {
                    anyhow::bail!("{label}_root must not contain sensitive daemon files");
                }
            } else if sensitive.starts_with(&canon) {
                anyhow::bail!("{label}_root must not contain sensitive daemon files");
            }
        }
    }
    Ok(())
}

fn combined_policy_notify(
    policy: Option<Arc<tokio::sync::Notify>>,
    composite: Option<&Arc<declared_tools::CompositeToolProvider>>,
) -> Option<Arc<tokio::sync::Notify>> {
    let tools = composite.map(|c| c.tools_change_notify());
    match (policy, tools) {
        (None, None) => None,
        (Some(p), None) => Some(p),
        (None, Some(t)) => Some(t),
        (Some(p), Some(t)) => {
            let combined = Arc::new(tokio::sync::Notify::new());
            let merged = combined.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = p.notified() => merged.notify_waiters(),
                        _ = t.notified() => merged.notify_waiters(),
                    }
                }
            });
            Some(combined)
        }
    }
}

#[cfg(windows)]
fn install_windows_console_shutdown(shutdown_tx: watch::Sender<bool>) -> anyhow::Result<()> {
    use std::sync::OnceLock;
    static SHUTDOWN: OnceLock<watch::Sender<bool>> = OnceLock::new();
    let _ = SHUTDOWN.set(shutdown_tx);
    unsafe extern "system" fn handler(_: u32) -> i32 {
        if let Some(tx) = SHUTDOWN.get() {
            let _ = tx.send(true);
        }
        1
    }
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(handler), 1);
    }
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn write_default_policy(path: &std::path::Path) -> anyhow::Result<()> {
    let default = serde_json::json!({
        "default": "deny",
        "tiers": {
            "read": "allow",
            "write": "prompt",
            "destructive": "prompt",
            "human": "prompt"
        }
    });
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    use std::fs::OpenOptions;
    use std::io::Write;
    let body = serde_json::to_string_pretty(&default)?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

// v1 ships no governance implementation. A selected unavailable source must
// never silently become the ungoverned mode, even for reads/full-access.
fn validate_governance_source(source: Option<&std::ffi::OsStr>) -> anyhow::Result<()> {
    anyhow::ensure!(
        source.is_none() || source == Some(std::ffi::OsStr::new("none")),
        "configured governance source is not loaded; refusing startup"
    );
    Ok(())
}

fn env_value_enables_full_access(value: Option<&str>) -> bool {
    value == Some("1")
}

fn full_access_enabled(cli_flag: bool, mode: CliApprovalMode, env_value: Option<&str>) -> bool {
    cli_flag
        || matches!(mode, CliApprovalMode::FullAccess)
        || env_value_enables_full_access(env_value)
}

fn approval_mode_cli_name(mode: CliApprovalMode) -> &'static str {
    match mode {
        CliApprovalMode::Policy => "policy",
        CliApprovalMode::Tty => "tty",
        CliApprovalMode::AlwaysDeny => "always-deny",
        CliApprovalMode::DemoAlwaysApprove => "demo-always-approve",
        CliApprovalMode::FullAccess => "full-access",
    }
}

fn reject_conflicting_approval_mode(mode: CliApprovalMode) -> anyhow::Result<()> {
    match mode {
        CliApprovalMode::AlwaysDeny | CliApprovalMode::Tty => anyhow::bail!(
            "full-access opt-in conflicts with --approval-mode {}",
            approval_mode_cli_name(mode)
        ),
        CliApprovalMode::Policy
        | CliApprovalMode::DemoAlwaysApprove
        | CliApprovalMode::FullAccess => Ok(()),
    }
}

fn execution_backend_label(kind: ExecutionBackendKind) -> &'static str {
    match kind {
        ExecutionBackendKind::Builtin => "builtin",
        ExecutionBackendKind::Finsafe => "finsafe",
        ExecutionBackendKind::External => "external",
    }
}

fn warn_full_access(backend: ExecutionBackendKind) {
    let label = execution_backend_label(backend);
    let mut msg = format!(
        "FINTETHER: full-access opt-in is enabled; local prompt tiers are auto-approved; explicit and default deny stay denied.          This does not widen read_root or sandbox_root, and it does not add a shell          or undeclared commands. Execution backend: {label}."
    );
    if backend != ExecutionBackendKind::Finsafe {
        msg.push_str(
            " Execution backend is not finsafe; for production full-access, prefer FINTETHER_EXECUTION_BACKEND=finsafe.",
        );
    }
    tracing::warn!("{msg}");
    eprintln!("{msg}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn owner_execution_backend_is_explicit_and_never_falls_back() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let cli = owner_backend::OwnerBackendCliFlags::default();
        assert!(owner_backend::resolve_owner_backend(&cli, None).is_ok());
        assert!(owner_backend::resolve_owner_backend(&cli, Some(OsStr::new("builtin"))).is_ok());
        assert!(owner_backend::resolve_owner_backend(&cli, Some(OsStr::new("finsafe"))).is_ok());
        for value in ["external", "", "Builtin", "builtin ", "secret-config"] {
            assert!(owner_backend::resolve_owner_backend(
                &owner_backend::OwnerBackendCliFlags::default(),
                Some(OsStr::new(value))
            )
            .is_err());
        }
        assert!(owner_backend::resolve_owner_backend(
            &owner_backend::OwnerBackendCliFlags::default(),
            Some(OsStr::from_bytes(&[0xff]))
        )
        .is_err());
    }

    #[test]
    fn full_access_env_only_ones_count() {
        assert!(!env_value_enables_full_access(None));
        assert!(!env_value_enables_full_access(Some("")));
        assert!(!env_value_enables_full_access(Some("0")));
        assert!(!env_value_enables_full_access(Some("true")));
        assert!(env_value_enables_full_access(Some("1")));
    }

    #[test]
    fn full_access_enabled_by_flag_or_mode() {
        assert!(!full_access_enabled(false, CliApprovalMode::Policy, None));
        assert!(full_access_enabled(true, CliApprovalMode::Policy, None));
        assert!(full_access_enabled(
            false,
            CliApprovalMode::FullAccess,
            None
        ));
        assert!(!full_access_enabled(
            false,
            CliApprovalMode::DemoAlwaysApprove,
            None
        ));
        assert!(full_access_enabled(
            false,
            CliApprovalMode::Policy,
            Some("1")
        ));
        assert!(!full_access_enabled(
            false,
            CliApprovalMode::Policy,
            Some("true")
        ));
    }

    #[test]
    fn full_access_rejects_tty_and_always_deny() {
        assert!(reject_conflicting_approval_mode(CliApprovalMode::Tty).is_err());
        assert!(reject_conflicting_approval_mode(CliApprovalMode::AlwaysDeny).is_err());
        assert!(reject_conflicting_approval_mode(CliApprovalMode::Policy).is_ok());
        assert!(reject_conflicting_approval_mode(CliApprovalMode::FullAccess).is_ok());
        assert!(reject_conflicting_approval_mode(CliApprovalMode::DemoAlwaysApprove).is_ok());
    }
    #[test]
    fn missing_governance_is_not_silently_treated_as_none() {
        use std::ffi::OsStr;
        assert!(validate_governance_source(None).is_ok());
        assert!(validate_governance_source(Some(OsStr::new("none"))).is_ok());
        for value in [
            "",
            "None",
            "none ",
            "finshield",
            "mock",
            "required-plugin-not-shipped",
        ] {
            assert!(validate_governance_source(Some(OsStr::new(value))).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(validate_governance_source(Some(OsStr::from_bytes(&[0xff]))).is_err());
        }
    }
}
