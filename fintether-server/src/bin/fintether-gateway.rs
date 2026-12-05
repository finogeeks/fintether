use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use fintether_audit::JsonlOptions;
use fintether_server::audit::DevNotifier;
use fintether_server::authority::DevAuthority;
use fintether_server::file_authority::FileAuthority;
use fintether_server::gateway::{new_gateway, GatewayConfig};
use fintether_server::jsonl_audit::JsonlGatewayAudit;
use fintether_server::presence::MemoryPresence;
use fintether_server::reload_watcher::{spawn_file_reload, spawn_sighup_reload};
use fintether_server::tls::ReloadableTls;
use fintether_server::traits::Authority;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "fintether-gateway")]
struct Args {
    /// Independent emergency authority after owner UI unpair, never automatic pin reset.
    #[arg(long, conflicts_with_all = ["owner_reset", "gateway_key_revoke"])]
    gateway_key_recover: bool,
    /// Emergency offline signing revocation only; independent owner proof, no trust reset.
    #[arg(long, conflicts_with = "owner_reset")]
    gateway_key_revoke: bool,
    /// Offline OS-owner console recovery; stop the protected gateway first.
    #[arg(long)]
    owner_reset: bool,
    /// Run the protected Standard owner gateway (loopback setup, HTTPS owner pages, pairing, OAuth/MCP bridge). See docs/standard-quickstart.md.
    #[arg(long, env = "FINTETHER_OWNER_ORIGIN")]
    owner_origin: Option<String>,
    #[arg(
        long,
        env = "FINTETHER_OWNER_SETUP_BIND",
        default_value = "127.0.0.1:8790"
    )]
    owner_setup_bind: SocketAddr,
    #[arg(long, env = "FINTETHER_BIND", default_value = "127.0.0.1:8787")]
    bind: SocketAddr,
    #[arg(long, env = "FINTETHER_HTTP_BIND", default_value = "127.0.0.1:8788")]
    http_bind: SocketAddr,
    #[arg(long, env = "FINTETHER_MCP_BIND", default_value = "127.0.0.1:8789")]
    mcp_bind: SocketAddr,
    #[arg(long, env = "FINTETHER_DATA_DIR")]
    data_dir: Option<PathBuf>,
    #[arg(long, env = "FINTETHER_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    #[arg(long, env = "FINTETHER_TLS_KEY")]
    tls_key: Option<PathBuf>,
    #[arg(
        long,
        env = "FINTETHER_AUDIT_LOG",
        default_value = "./gateway-data/audit.jsonl"
    )]
    audit_log: PathBuf,
    #[arg(
        long,
        env = "FINTETHER_INSECURE_HTTP",
        default_value = "0",
        help = "Set to 1 to disable HTTP bearer auth (local dev only)"
    )]
    insecure_http: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    if args.gateway_key_recover {
        #[cfg(unix)]
        return fintether_server::owner_recovery::recover_gateway_key(
            args.data_dir
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("recovery requires --data-dir"))?,
            args.owner_origin
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("recovery requires --owner-origin"))?,
        )
        .await;
        #[cfg(not(unix))]
        anyhow::bail!("independent recovery requires supported OS-owner terminal handling");
    }
    if args.gateway_key_revoke {
        #[cfg(unix)]
        return fintether_server::owner_recovery::revoke_gateway_key(
            args.data_dir
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("revocation requires --data-dir"))?,
            args.owner_origin
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("revocation requires --owner-origin"))?,
        )
        .await;
        #[cfg(not(unix))]
        anyhow::bail!("console revocation requires supported OS-owner terminal handling");
    }
    if args.owner_reset {
        #[cfg(unix)]
        return fintether_server::owner_recovery::run(
            args.data_dir
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("recovery requires --data-dir"))?,
            args.owner_origin
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("recovery requires --owner-origin"))?,
        )
        .await;
        #[cfg(not(unix))]
        anyhow::bail!("console recovery requires supported OS-owner terminal handling");
    }
    if let Some(origin) = &args.owner_origin {
        validate_owner_mode(&args)?;
        let tls = Arc::new(ReloadableTls::load(
            args.tls_cert.as_deref().unwrap(),
            args.tls_key.as_deref().unwrap(),
        )?);
        return fintether_server::owner_web::run(
            args.data_dir.as_deref().unwrap(),
            origin,
            args.owner_setup_bind,
            args.http_bind,
            tls,
        )
        .await;
    }
    fintether_server::security::validate_admin_token_config()?;
    fintether_server::security::validate_mcp_token_config()?;
    if args.insecure_http == "1" {
        std::env::set_var("FINTETHER_INSECURE_HTTP", "1");
    }

    let authority: Arc<dyn Authority> = if let Some(dir) = args.data_dir.clone() {
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("authority.json");
        Arc::new(FileAuthority::open_or_from_env(path)?)
    } else if std::env::var("FINTETHER_DATA_DIR").is_ok() {
        let dir = PathBuf::from(std::env::var("FINTETHER_DATA_DIR")?);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("authority.json");
        Arc::new(FileAuthority::open_or_from_env(path)?)
    } else {
        tracing::warn!(
            "no FINTETHER_DATA_DIR: using in-memory authority (enrolments lost on restart)"
        );
        let signing = load_or_generate_gateway_key()?;
        Arc::new(DevAuthority::new(signing))
    };

    let presence = Arc::new(MemoryPresence::new());
    let notifier = Arc::new(DevNotifier::new());
    let audit = Arc::new(JsonlGatewayAudit::open(
        args.audit_log.clone(),
        JsonlOptions::default(),
    )?);

    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(Arc::new(ReloadableTls::load(cert, key)?)),
        (None, None) => None,
        _ => anyhow::bail!("FINTETHER_TLS_CERT and FINTETHER_TLS_KEY must be set together"),
    };

    if let Some(tls) = &tls {
        let tls = tls.clone();
        let audit = audit.clone();
        let paths = vec![tls.cert_path.clone(), tls.key_path.clone()];
        spawn_file_reload(paths.clone(), {
            let tls = tls.clone();
            let audit = audit.clone();
            Arc::new(move || {
                match tls.try_reload() {
                    Ok(()) => {
                        audit.chain().append(
                            "cert_reload",
                            serde_json::json!({
                                "cert": tls.cert_path.display().to_string(),
                                "key": tls.key_path.display().to_string(),
                            }),
                        )?;
                    }
                    Err(e) => {
                        audit.chain().append(
                            "cert_reload_rejected",
                            serde_json::json!({
                                "cert": tls.cert_path.display().to_string(),
                                "key": tls.key_path.display().to_string(),
                                "error": e.to_string(),
                            }),
                        )?;
                    }
                }
                Ok(())
            })
        })?;
        let tls = tls.clone();
        let audit = audit.clone();
        spawn_sighup_reload(Arc::new(move || {
            match tls.try_reload() {
                Ok(()) => {
                    audit
                        .chain()
                        .append("cert_reload", serde_json::json!({ "source": "SIGHUP" }))?;
                }
                Err(e) => {
                    audit.chain().append(
                        "cert_reload_rejected",
                        serde_json::json!({
                            "source": "SIGHUP",
                            "error": e.to_string(),
                        }),
                    )?;
                }
            }
            Ok(())
        }));
    }

    let gw = new_gateway(
        GatewayConfig {
            bind: args.bind,
            http_bind: args.http_bind,
            mcp_bind: Some(args.mcp_bind),
        },
        authority,
        presence,
        notifier,
        audit,
        tls,
    );

    gw.run().await
}

fn validate_owner_mode(args: &Args) -> anyhow::Result<()> {
    anyhow::ensure!(
        args.data_dir.is_some(),
        "owner mode requires durable --data-dir"
    );
    anyhow::ensure!(args.tls_cert.is_some() && args.tls_key.is_some(), "owner mode requires direct TLS certificate and key; proxy/insecure flags are not substitutes");
    fintether_server::owner_web::ensure_owner_setup_bind(args.owner_setup_bind)?;
    anyhow::ensure!(
        args.insecure_http != "1",
        "owner mode refuses insecure HTTP configuration"
    );
    Ok(())
}

fn load_or_generate_gateway_key() -> anyhow::Result<ed25519_dalek::SigningKey> {
    use ed25519_dalek::SigningKey;
    if let Ok(hex_key) = std::env::var("FINTETHER_GATEWAY_KEY_HEX") {
        let seed = hex::decode(hex_key.trim())?;
        let arr: [u8; 32] = seed
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad gateway key"))?;
        return Ok(SigningKey::from_bytes(&arr));
    }
    Ok(SigningKey::generate(&mut rand::rngs::OsRng))
}

#[cfg(test)]
mod owner_mode_tests {
    use super::*;
    #[test]
    fn owner_mode_has_safe_defaults_and_requires_durable_direct_tls() {
        let args = Args::try_parse_from([
            "fintether-gateway",
            "--owner-origin",
            "https://owner.example",
        ])
        .unwrap();
        assert!(args.owner_setup_bind.ip().is_loopback());
        assert!(validate_owner_mode(&args).is_err());
        let args = Args::try_parse_from([
            "fintether-gateway",
            "--owner-origin",
            "https://owner.example",
            "--data-dir",
            "private-state",
            "--tls-cert",
            "cert.pem",
            "--tls-key",
            "key.pem",
        ])
        .unwrap();
        assert!(validate_owner_mode(&args).is_ok());
        let mut args = args;
        args.owner_setup_bind = "0.0.0.0:8790".parse().unwrap();
        assert!(validate_owner_mode(&args).is_err());
        std::env::set_var("FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND", "1");
        assert!(validate_owner_mode(&args).is_ok());
        args.owner_setup_bind = "192.168.1.1:8790".parse().unwrap();
        assert!(validate_owner_mode(&args).is_err());
        std::env::remove_var("FINTETHER_OWNER_SETUP_CONFIRM_CONTAINER_BIND");
    }
}
