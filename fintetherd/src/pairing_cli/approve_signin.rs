//! Approve an agent sign-in from a device already bound to that agent.
use super::{inert, install::http_client, private_identity, response, yes};
use crate::pairing_cli::terminal::Cancellation;
use anyhow::{anyhow, bail, Result};
use fintether_agent::pairing_state::PairingPins;
use serde::Deserialize;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;

#[derive(Deserialize)]
struct Claim {
    claim_id: String,
    agent: Agent,
    devices: u64,
}
#[derive(Deserialize)]
struct Agent {
    client_id: String,
    client_name: String,
    #[serde(default)]
    client_kind: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

fn cimd_metadata_host(client_id: &str) -> String {
    client_id
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .and_then(|authority| authority.split('@').next())
        .and_then(|hostport| hostport.split(':').next())
        .filter(|h| !h.is_empty())
        .unwrap_or(client_id)
        .to_string()
}

fn registration_label(agent: &Agent) -> String {
    match agent.client_kind.as_deref() {
        Some("cimd") => {
            let host = cimd_metadata_host(&agent.client_id);
            format!(
                "Unverified, self-asserted metadata, not first-party (host {}).",
                inert(&host)
            )
        }
        _ => {
            let redirect = agent
                .redirect_uris
                .first()
                .map(|u| inert(u))
                .unwrap_or_else(|| "(unknown redirect)".into());
            format!(
                "Self-registered client {} with redirect {}.",
                inert(&agent.client_id),
                redirect
            )
        }
    }
}

pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let dir = match values.as_slice() {
        [] => PathBuf::from("./fintetherd-data"),
        [flag, path] if flag == "--data-dir" && !path.is_empty() => PathBuf::from(path),
        _ => bail!("usage: fintetherd approve-signin [--data-dir PATH]"),
    };
    if !std::io::stdin().is_terminal() {
        bail!("approve-signin requires an interactive terminal, including over SSH");
    }
    if std::fs::symlink_metadata(dir.join("pairing.json")).is_err() {
        bail!("this device is not bound to an agent; run `fintetherd install` first");
    }
    let key = private_identity::load_or_generate(&dir)?;
    let pins = PairingPins::load(
        dir.join("pairing.json"),
        &hex::encode(key.signing.verifying_key().as_bytes()),
    )
    .map_err(|_| anyhow!("pairing identity does not match this device"))?;
    let gateway = pins.gateway_origin().trim_end_matches('/').to_string();
    let cancel = Cancellation::new()?;
    let code = cancel.prompt("Sign-in code: ", true, 64).await?;
    let client = http_client()?;
    let claim: Claim = response(
        client
            .post(format!("{gateway}/v1/agent-signins"))
            .json(&json!({"device_token": pins.device_token(), "code": code})),
        &cancel,
    )
    .await
    .map_err(|_| {
        anyhow!("sign-in code refused: it may be wrong, expired, used, or for a different agent")
    })?;
    if claim.claim_id.len() > 128 || !super::gateway_agent_client_id_valid(&claim.agent.client_id) {
        bail!("invalid sign-in reply");
    }
    println!("{}", registration_label(&claim.agent));
    println!(
        "Agent {} ({}) is signing in.",
        inert(&claim.agent.client_name),
        inert(&claim.agent.client_id)
    );
    println!(
        "Approving lets this new session run commands on all {} device(s) bound to this agent, \
within each device's access.toml. Only continue if you started this sign-in.",
        claim.devices
    );
    let approve = yes(&cancel
        .prompt("Approve this sign-in? [y/N]: ", false, 8)
        .await?);
    let path = if approve {
        "/v1/agent-signins/confirm"
    } else {
        "/v1/agent-signins/cancel"
    };
    let _: Value = response(
        client
            .post(format!("{gateway}{path}"))
            .json(&json!({"device_token": pins.device_token(), "claim_id": claim.claim_id})),
        &cancel,
    )
    .await?;
    if approve {
        println!("Sign-in approved. The agent's sign-in page continues by itself.");
        Ok(())
    } else {
        bail!("sign-in cancelled")
    }
}
