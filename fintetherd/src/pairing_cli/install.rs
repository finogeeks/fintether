//! Install-time bind: gateway, agent binding code, and access.toml.
use super::device_profile;
use super::{inert, now_ms, origin, proof, response, response_with, yes};
use crate::pairing_cli::private_identity;
use crate::pairing_cli::terminal::Cancellation;
use anyhow::{bail, Result};
use fintether_agent::access::{
    approve, render_install, write_private, CommandDraft, InstallSelection, WorkspaceDraft,
    SHELL_WARNING,
};
use fintether_agent::pairing_state::PairingPins;
use fintether_protocol::pairing::{
    pairing_code_hash, KeyProofPurpose, PairConfirmRequest, PairEnrollRequest, PairPlatform,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::time::Duration;

#[derive(Deserialize)]
struct Pending {
    enrollment_id: String,
    agent: AgentHint,
    #[serde(default)]
    kind: Option<String>,
    confirm_by: i64,
}
#[derive(Deserialize)]
struct AgentHint {
    client_id: String,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    client_kind: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

const AGENT_HAS_DEVICES: &str = "this agent already uses another device; run \
`fintetherd approve-signin` on that device to approve the sign-in, or ask the agent \
for a binding code to add this device";
#[derive(Deserialize)]
struct Confirmed {
    device_id: String,
    device_token: String,
    gateway_public_key: String,
    owner: fintether_protocol::Principal,
    enrolled_at: i64,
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

fn registration_label(agent: &AgentHint) -> String {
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

fn describe(pending: &Pending) -> String {
    let label = registration_label(&pending.agent);
    let agent = match &pending.agent.client_name {
        Some(name) if !name.is_empty() => {
            format!("{} ({})", inert(name), inert(&pending.agent.client_id))
        }
        _ => inert(&pending.agent.client_id),
    };
    if pending.kind.as_deref() == Some("sign_in") {
        format!(
            "{label} Agent {agent} is signing in. Binding this device lets that agent run the \
commands in this device's access.toml. Only continue if you started this sign-in."
        )
    } else {
        format!("{label} This device will be bound to agent {agent}")
    }
}

pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let (dir, flag_name) = device_profile::parse_install_flags(&values)?;
    if std::env::var_os("FINTETHER_PAIRING_CODE").is_some() {
        bail!("binding code environment input is forbidden; use an interactive terminal");
    }
    match install_resume(&dir) {
        InstallResume::Complete => {
            bail!("already paired; explicit confirmed repair or unpair is required")
        }
        InstallResume::Finish => return finish_local(&dir, flag_name).await,
        InstallResume::Fresh => {}
    }
    if !std::io::stdin().is_terminal() {
        if flag_name.is_none() {
            bail!("device display name required; pass --name <display_name>");
        }
        bail!("install requires an interactive terminal, including over SSH");
    }
    let cancel = Cancellation::new()?;
    let display_name = device_profile::resolve_for_install(flag_name, Some(&cancel)).await?;
    let gateway = origin(&cancel.prompt("Gateway address: ", false, 2048).await?)?;
    let code = cancel.prompt("Binding or sign-in code: ", true, 64).await?;
    let selection = collect_selection(&cancel).await?;
    if selection.needs_shell_warning() {
        println!("{SHELL_WARNING}");
        if !yes(&cancel
            .prompt("Continue with this workspace? [y/N]: ", false, 8)
            .await?)
        {
            bail!("install cancelled");
        }
    }
    let allow = render_install(&selection)?;
    let _lock = private_identity::prepare(&dir)?;
    let key = private_identity::load_or_generate(&dir)?;
    let client = http_client()?;
    let body = PairEnrollRequest {
        daemon: Some(fintether_protocol::daemon_version::DaemonBuild::pairing_development()),
        one_time_code: code.clone(),
        public_key_hex: hex::encode(key.signing.verifying_key().as_bytes()),
        platform: PairPlatform::Desktop,
        display_name: Some(display_name.clone()),
        device_key_proof: proof(
            &key.signing,
            &gateway,
            KeyProofPurpose::Enroll,
            BTreeMap::from([(
                "code_hash".into(),
                pairing_code_hash(&code).map_err(|_| anyhow::anyhow!("invalid binding code"))?,
            )]),
        )?,
    };
    let pending: Pending = response_with(
        client
            .post(format!("{gateway}/v1/device-binds"))
            .json(&body),
        &cancel,
        &[(409, AGENT_HAS_DEVICES)],
    )
    .await?;
    if pending.confirm_by <= now_ms()?
        || !super::gateway_agent_client_id_valid(&pending.agent.client_id)
    {
        bail!("invalid binding reply");
    }
    println!("{}", describe(&pending));
    let confirmed = yes(&cancel
        .prompt("Bind this device to that agent? [y/N]: ", false, 8)
        .await?);
    let confirm = PairConfirmRequest {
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
                .post(format!("{gateway}/v1/device-binds/cancel"))
                .json(&confirm),
            &cancel,
        )
        .await?;
        bail!("install cancelled; nothing was saved");
    }
    let result: Confirmed = response(
        client
            .post(format!("{gateway}/v1/device-binds/confirm"))
            .json(&confirm),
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
    .map_err(|_| anyhow::anyhow!("confirmed binding did not match this device"))?;
    pins.publish_new(dir.join("pairing.json"))?;
    write_private(&dir.join("access.toml"), &allow)?;
    // The owner just chose these entries at this terminal.
    approve(&dir.join("access.toml"))?;
    device_profile::write_display_name_while_locked(&dir, &display_name)?;
    println!("Bound. Allow-list written. Run fintetherd connect to stay available.");
    println!(
        "If you edit access.toml later, run fintetherd approve-access before it takes effect."
    );
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum InstallResume {
    Fresh,
    Complete,
    Finish,
}

fn install_resume(dir: &std::path::Path) -> InstallResume {
    if std::fs::symlink_metadata(dir.join("pairing.json")).is_err() {
        return InstallResume::Fresh;
    }
    let access_ok = fintether_agent::access::load_approved(&dir.join("access.toml")).is_ok();
    let profile_ok = std::fs::symlink_metadata(dir.join("device_profile.json")).is_ok();
    if access_ok && profile_ok {
        InstallResume::Complete
    } else {
        InstallResume::Finish
    }
}

async fn collect_selection(cancel: &Cancellation) -> Result<InstallSelection> {
    #[cfg(windows)]
    {
        println!("Workspace shell entries are not available on Windows.");
        return Ok(InstallSelection {
            workspace: None,
            commands: commands(cancel).await?,
        });
    }
    #[cfg(not(windows))]
    {
        let choice = cancel
            .prompt("Access: 1 workspace, 2 named commands, 3 both: ", false, 8)
            .await?;
        match choice.trim() {
            "1" => Ok(InstallSelection {
                workspace: Some(workspace(cancel).await?),
                commands: Vec::new(),
            }),
            "2" => Ok(InstallSelection {
                workspace: None,
                commands: commands(cancel).await?,
            }),
            "3" => Ok(InstallSelection {
                workspace: Some(workspace(cancel).await?),
                commands: commands(cancel).await?,
            }),
            _ => bail!("choose 1, 2, or 3"),
        }
    }
}

async fn finish_local(dir: &std::path::Path, flag_name: Option<String>) -> Result<()> {
    let access = dir.join("access.toml");
    let access_ok = fintether_agent::access::load_approved(&access).is_ok();
    let profile_ok = std::fs::symlink_metadata(dir.join("device_profile.json")).is_ok();
    let needs_prompt = !access_ok || (!profile_ok && flag_name.is_none());
    if needs_prompt && !std::io::stdin().is_terminal() {
        bail!("install requires an interactive terminal, including over SSH");
    }
    let cancel = if needs_prompt {
        Some(Cancellation::new()?)
    } else {
        None
    };
    let _lock = private_identity::prepare(dir)?;
    if !access_ok {
        let cancel = cancel.as_ref().expect("prompt");
        if access.is_file() {
            fintether_agent::access::load_path(&access)
                .map_err(|err| anyhow::anyhow!("access.toml cannot be used: {err}"))?;
            if !yes(&cancel
                .prompt("Approve the allow-list already on disk? [y/N]: ", false, 8)
                .await?)
            {
                bail!("install cancelled");
            }
            approve(&access)?;
        } else {
            let selection = collect_selection(cancel).await?;
            let allow = render_install(&selection)?;
            write_private(&access, &allow)?;
            approve(&access)?;
        }
    }
    if !profile_ok {
        let display_name = device_profile::resolve_for_install(flag_name, cancel.as_ref()).await?;
        device_profile::write_display_name_while_locked(dir, &display_name)?;
    }
    println!("Bound. Allow-list written. Run fintetherd connect to stay available.");
    println!(
        "If you edit access.toml later, run fintetherd approve-access before it takes effect."
    );
    Ok(())
}

async fn workspace(cancel: &Cancellation) -> Result<WorkspaceDraft> {
    let name = cancel.prompt("Workspace name: ", false, 64).await?;
    let description = cancel.prompt("Workspace description: ", false, 512).await?;
    let folders = split_list(
        &cancel
            .prompt("Folders, comma-separated: ", false, 2048)
            .await?,
    );
    if folders.is_empty() {
        bail!("a workspace needs at least one folder");
    }
    let timeout = blank(
        cancel
            .prompt("Timeout (empty for 30m): ", false, 16)
            .await?,
    );
    Ok(WorkspaceDraft {
        name,
        description,
        folders,
        timeout,
    })
}

async fn commands(cancel: &Cancellation) -> Result<Vec<CommandDraft>> {
    let mut out = Vec::new();
    loop {
        let name = cancel.prompt("Command name: ", false, 64).await?;
        let description = cancel.prompt("Command description: ", false, 512).await?;
        let run = split_list(
            &cancel
                .prompt("Command argv, comma-separated: ", false, 2048)
                .await?,
        );
        let in_dir = blank(
            cancel
                .prompt("Starting directory (empty to skip): ", false, 1024)
                .await?,
        );
        let timeout = blank(
            cancel
                .prompt("Timeout (empty for 30m): ", false, 16)
                .await?,
        );
        let args = arg_map(
            &cancel
                .prompt(
                    "Placeholders as name=description, comma-separated (empty if none): ",
                    false,
                    2048,
                )
                .await?,
        );
        out.push(CommandDraft {
            name,
            description,
            run,
            in_dir,
            timeout,
            args,
        });
        if !yes(&cancel
            .prompt("Add another command? [y/N]: ", false, 8)
            .await?)
        {
            break;
        }
    }
    if out.is_empty() {
        bail!("add at least one command");
    }
    Ok(out)
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn blank(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn arg_map(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for part in split_list(raw) {
        if let Some((name, desc)) = part.split_once('=') {
            if !name.is_empty() && !desc.is_empty() {
                out.insert(name.to_string(), desc.to_string());
            }
        }
    }
    out
}

pub(super) fn http_client() -> Result<reqwest::Client> {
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
    builder
        .build()
        .map_err(|_| anyhow::anyhow!("HTTPS client unavailable"))
}

#[cfg(test)]
mod tests {
    use super::{install_resume, InstallResume};
    use fintether_agent::access::{approve, write_private};

    #[test]
    fn a_partial_install_is_not_treated_as_already_paired() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(install_resume(dir.path()), InstallResume::Fresh);
        std::fs::write(dir.path().join("pairing.json"), b"{}").unwrap();
        assert_eq!(install_resume(dir.path()), InstallResume::Finish);
        write_private(
            &dir.path().join("access.toml"),
            "[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[\"/bin/echo\"]\n",
        )
        .unwrap();
        approve(&dir.path().join("access.toml")).unwrap();
        assert_eq!(install_resume(dir.path()), InstallResume::Finish);
        std::fs::write(dir.path().join("device_profile.json"), b"{}").unwrap();
        assert_eq!(install_resume(dir.path()), InstallResume::Complete);
    }
}
