//! Outbound session for a device that has an access.toml allow-list.
use super::private_identity;
use crate::owner_backend::{self, OwnerBackendKind, OwnerBackendSelection};
use anyhow::{anyhow, Result};
use fintether_agent::access::{self, AccessError, Confinement, Exec, Stream};
use fintether_agent::pairing_state::PairingPins;
use fintether_audit::{hash_json, ChainedJsonl, JsonlOptions};
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::{tungstenite::protocol::WebSocketConfig, tungstenite::Message, Connector};

const USAGE: &str = "usage: fintetherd connect [--data-dir PATH] [--execution-backend builtin|finsafe] [--finsafe-bin PATH] [--finsafe-policy-dir PATH]";
/// How often an idle session looks for a newly approved allow-list.
const APPROVAL_POLL: Duration = Duration::from_secs(5);

/// What every call on this device shares.
struct Device {
    dir: PathBuf,
    access: PathBuf,
    confinement: Arc<dyn Confinement>,
    audit: ChainedJsonl,
}

pub(super) async fn run(values: Vec<OsString>, selection: OwnerBackendSelection) -> Result<()> {
    let dir = match values.as_slice() {
        [] => PathBuf::from("./fintetherd-data"),
        [flag, path] if flag == "--data-dir" && !path.is_empty() => PathBuf::from(path),
        _ => anyhow::bail!(USAGE),
    };
    let access = dir.join("access.toml");
    if !access.is_file() {
        anyhow::bail!("access.toml is missing");
    }
    let key = private_identity::load_or_generate(&dir)?;
    let pins = PairingPins::load(
        dir.join("pairing.json"),
        &hex::encode(key.signing.verifying_key().as_bytes()),
    )
    .map_err(|_| anyhow!("pairing identity does not match this device"))?;
    let (file, digest) = access::load_approved(&access).map_err(|e| match e {
        AccessError::NotApproved => anyhow!(
            "access.toml does not match the allow-list you approved. Review it, then run `fintetherd approve-access --data-dir {}`",
            dir.display()
        ),
        other => anyhow!("access.toml cannot be used: {other}"),
    })?;
    if advertised_tools(&file, false).is_empty() {
        anyhow::bail!(
            "no commands in access.toml can run on this device. Edit access.toml, then run `fintetherd approve-access --data-dir {}`",
            dir.display()
        );
    }
    let confinement = confinement(&selection, &dir, &access).await?;
    let audit = ChainedJsonl::open(
        dir.join("standard-audit").join("events.jsonl"),
        JsonlOptions::default(),
    )
    .map_err(|_| anyhow!("device audit log unavailable"))?;
    audit
        .append(
            "standard_start",
            json!({
                "confinement": confinement.label(),
                "finshield_version": selection.finsafe_cli_version,
                "access_digest": digest,
            }),
        )
        .map_err(|_| anyhow!("device audit log unavailable"))?;
    if let Some(name) = super::device_profile::read_display_name(&dir)
        .ok()
        .flatten()
    {
        warn_leftover_device_name(&name);
    }
    let device = Device {
        dir,
        access,
        confinement,
        audit,
    };
    loop {
        if let Err(err) = connect_once(&device, &pins).await {
            eprintln!("device session interrupted: {err:#}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// `--execution-backend finsafe` must confine every entry or the device does
/// not start. There is no fallback to unconfined commands.
async fn confinement(
    selection: &OwnerBackendSelection,
    dir: &Path,
    access: &Path,
) -> Result<Arc<dyn Confinement>> {
    if selection.kind == OwnerBackendKind::Builtin {
        println!(
            "Commands run without FinShield. Add --execution-backend finsafe to confine them."
        );
        return Ok(Arc::new(access::Unconfined));
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, access);
        anyhow::bail!(crate::environment_service::GUARDED_PLATFORM_UNSUPPORTED);
    }
    #[cfg(unix)]
    {
        let bin = selection
            .finsafe_bin
            .clone()
            .ok_or_else(|| anyhow!(owner_backend::REFUSAL))?;
        let policy_dir = selection
            .finsafe_policy_dir
            .clone()
            .unwrap_or_else(|| dir.join("finsafe-policies"));
        let policy_dir = owner_backend::validate_finsafe_policy_dir(&policy_dir)
            .map_err(|()| anyhow!("FinShield policy folder must be a private folder you own"))?;
        let confinement = crate::finsafe::StandardConfinement::open(bin, policy_dir, dir);
        confinement.self_test(access).await.map_err(|why| {
            anyhow!(
                "FinShield could not confine a test command, so this device will not start: {why}"
            )
        })?;
        println!(
            "Commands run confined by FinShield {}.",
            selection.finsafe_cli_version.as_deref().unwrap_or("")
        );
        Ok(Arc::new(confinement))
    }
}

fn warns_leftover_device_name(name: &str) -> bool {
    name == "device"
}

fn warn_leftover_device_name(name: &str) {
    if warns_leftover_device_name(name) {
        eprintln!(
            "This device still uses the default display name \"device\". Choose a label with: fintetherd rename --name <display_name>"
        );
    }
}

/// JSON body for the first Standard session frame (unit-tested).
fn standard_hello_frame(device_token: &str, tools: &[Value], display_name: Option<&str>) -> Value {
    let mut hello = json!({
        "type": "hello",
        "device_token": device_token,
        "tools": tools,
    });
    if let Some(name) = display_name {
        hello["display_name"] = json!(name);
    }
    hello
}

/// What the agent sees for each entry. `confined` and `network` tell it
/// whether FinShield wraps the command and whether the network is open.
fn advertised_tools(file: &access::AccessFile, confined: bool) -> Vec<Value> {
    file.entries
        .iter()
        .flat_map(|entry| {
            #[cfg(windows)]
            if matches!(entry.kind, access::AllowKind::Workspace { .. }) {
                return Vec::new();
            }
            access::advertise(entry, confined)
        })
        .collect()
}

async fn connect_once(device: &Device, pins: &PairingPins) -> Result<()> {
    let access = device.access.as_path();
    let dir = device.dir.as_path();
    let (file, session_digest) = access::load_approved(access)?;
    let tools = advertised_tools(&file, device.confinement.label() != "none");
    let mut url = reqwest::Url::parse(pins.gateway_origin())?;
    let host = url.host_str().ok_or_else(|| anyhow!("host"))?.to_owned();
    let port = url.port_or_known_default().ok_or_else(|| anyhow!("port"))?;
    url.set_scheme("wss").map_err(|_| anyhow!("scheme"))?;
    url.set_path("/v1/standard-device/ws");
    let connector = tls_connector()?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((host.as_str(), port)),
    )
    .await??;
    let config = WebSocketConfig {
        write_buffer_size: 8192,
        max_write_buffer_size: 131072,
        max_message_size: Some(65536),
        max_frame_size: Some(65536),
        ..Default::default()
    };
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::client_async_tls_with_config(url.as_str(), tcp, Some(config), connector),
    )
    .await??;
    let (mut write, mut read) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        while let Some(text) = rx.recv().await {
            if write.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
    });
    let display_name = super::device_profile::read_display_name(dir).ok().flatten();
    tx.send(standard_hello_frame(pins.device_token(), &tools, display_name.as_deref()).to_string())
        .map_err(|_| anyhow!("session closed"))?;
    let ready = tokio::time::timeout(Duration::from_secs(5), read.next())
        .await?
        .ok_or_else(|| anyhow!("session closed"))??;
    let Message::Text(text) = ready else {
        anyhow::bail!("session refused");
    };
    let ready: Value = serde_json::from_str(text.as_ref())?;
    if ready.get("type").and_then(|v| v.as_str()) != Some("ready") {
        anyhow::bail!("session refused");
    }
    let mut poll = tokio::time::interval(APPROVAL_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let msg = tokio::select! {
            msg = read.next() => msg,
            _ = poll.tick() => {
                // A newly approved allow-list has new entries to advertise.
                if access::load_approved(access).is_ok_and(|(_, digest)| digest != session_digest) {
                    println!("The approved allow-list changed; reconnecting to publish it.");
                    break;
                }
                continue;
            }
        };
        let Some(msg) = msg else { break };
        let Message::Text(text) = msg? else { continue };
        let frame: Value = serde_json::from_str(text.as_ref())?;
        if frame.get("type").and_then(|v| v.as_str()) != Some("call") {
            continue;
        }
        let call_id = frame
            .get("call_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let tool = frame
            .get("tool")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let args = frame.get("args").cloned().unwrap_or(json!({}));
        let started = Instant::now();
        let action = access::load_approved(access)
            .ok()
            .and_then(|(file, _)| access::computer_action(&file, &tool).map(str::to_string));
        let mut started_fields = json!({
            "call_id": call_id,
            "tool": tool,
            "args_digest": hash_json(&args),
            "confinement": device.confinement.label(),
        });
        if let Some(action) = &action {
            started_fields["action"] = json!(action);
        }
        let audited = device.audit.append("standard_call_started", started_fields);
        let (stop, cancel) = watch::channel(false);
        let mut session_open = true;
        let output = if audited.is_err() {
            Err("audit_unavailable")
        } else {
            let tx_chunks = tx.clone();
            let call_for_chunks = call_id.clone();
            let exec = Exec {
                confinement: device.confinement.as_ref(),
                cancel: Some(cancel),
                require_approval: true,
            };
            let run = access::execute_with(access, &tool, &args, exec, move |stream, chunk| {
                let name = match stream {
                    Stream::Stdout => "stdout",
                    Stream::Stderr => "stderr",
                };
                for piece in pieces(chunk, CHUNK_BYTES) {
                    let _ = tx_chunks.send(
                        json!({
                            "type": "output",
                            "call_id": call_for_chunks,
                            "stream": name,
                            "chunk": piece,
                        })
                        .to_string(),
                    );
                }
            });
            tokio::pin!(run);
            // The gateway sends `cancel` when the agent stops waiting or the
            // bind is revoked. A closed session stops the command as well.
            loop {
                tokio::select! {
                    out = &mut run => break out.map_err(|e| match e {
                        AccessError::Invalid(_) if access::load_approved(access).is_ok() => "invalid_args",
                        _ => "access_file_invalid",
                    }),
                    msg = read.next(), if session_open => match msg {
                        Some(Ok(Message::Text(text))) => {
                            if is_cancel_for(text.as_ref(), &call_id) {
                                let _ = stop.send(true);
                            }
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => {
                            session_open = false;
                            let _ = stop.send(true);
                        }
                    },
                }
            }
        };
        if let Ok(out) = &output {
            if let Some(detail) = &out.detail {
                eprintln!("call {tool} refused: {detail}");
            }
            if out.error_code.as_deref() == Some("access_file_changed") {
                eprintln!(
                    "access.toml does not match the allow-list you approved; nothing runs until you run `fintetherd approve-access --data-dir {}`",
                    dir.display()
                );
            }
        }
        let _ = device.audit.append(
            "standard_call_finished",
            finished_record(&call_id, &tool, &output, started.elapsed()),
        );
        if !session_open {
            anyhow::bail!("session closed during a call; the command was stopped");
        }
        if let Ok(out) = &output {
            if let Some(image) = &out.image {
                for frame in image_chunk_frames(&call_id, image) {
                    tx.send(frame.to_string())
                        .map_err(|_| anyhow!("session closed"))?;
                }
            }
        }
        tx.send(result_frame(&call_id, output).to_string())
            .map_err(|_| anyhow!("session closed"))?;
    }
    drop(tx);
    let _ = writer.await;
    Ok(())
}

fn is_cancel_for(text: &str, call_id: &str) -> bool {
    serde_json::from_str::<Value>(text).is_ok_and(|frame| {
        frame.get("type").and_then(|v| v.as_str()) == Some("cancel")
            && frame.get("call_id").and_then(|v| v.as_str()) == Some(call_id)
    })
}

/// Audit fields for a finished call. Output and argument values stay out.
fn finished_record(
    call_id: &str,
    tool: &str,
    output: &Result<access::RunOutput, &str>,
    elapsed: Duration,
) -> Value {
    let mut record = json!({
        "call_id": call_id,
        "tool": tool,
        "duration_ms": elapsed.as_millis() as u64,
    });
    match output {
        Ok(out) => {
            record["exit_code"] = json!(out.exit_code);
            record["timed_out"] = json!(out.timed_out);
            record["error_code"] = json!(out.error_code);
            record["stdout_bytes"] = json!(out.stdout.len());
            record["stderr_bytes"] = json!(out.stderr.len());
            if let Some(action) = &out.action {
                record["action"] = json!(action);
                record["image_bytes"] = json!(out
                    .image
                    .as_ref()
                    .map(|image| image.bytes.len())
                    .unwrap_or(0));
            }
        }
        Err(code) => record["error_code"] = json!(code),
    }
    record
}

/// Raw bytes per `output` frame. JSON escaping can grow a chunk about six
/// times, which still fits the gateway's 64 KiB message limit.
const CHUNK_BYTES: usize = 4096;

/// Splits `text` into pieces of at most `max` bytes without breaking a character.
fn pieces(text: &str, max: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let mut cut = rest.len().min(max);
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    out
}

/// Image bytes travel in `output` frames with stream `image/png` or
/// `image/jpeg`. The result frame stays small and does not carry them.
fn image_chunk_frames(call_id: &str, image: &access::ImageOutput) -> Vec<Value> {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&image.bytes);
    pieces(&encoded, CHUNK_BYTES)
        .into_iter()
        .map(|piece| {
            json!({
                "type": "output",
                "call_id": call_id,
                "stream": image.mime,
                "chunk": piece,
            })
        })
        .collect()
}

/// The final frame for a call. Output was already sent in `output` frames,
/// so it is not repeated here.
fn result_frame(call_id: &str, output: Result<access::RunOutput, &str>) -> Value {
    match output {
        Ok(output) => {
            let mut result = json!({
                "type": "result",
                "call_id": call_id,
                "exit_code": output.exit_code,
                "timed_out": output.timed_out,
                "timeout": output.timeout_label,
            });
            if let Some(code) = output.error_code {
                result["error_code"] = json!(code);
            }
            result
        }
        Err(code) => json!({
            "type": "result",
            "call_id": call_id,
            "exit_code": null,
            "timed_out": false,
            "error_code": code,
        }),
    }
}

fn tls_connector() -> Result<Option<Connector>> {
    let Some(path) = std::env::var_os("FINTETHER_TLS_CA_FILE") else {
        return Ok(None);
    };
    let bytes = std::fs::read(path)?;
    anyhow::ensure!(bytes.len() <= 65536, "CA bound");
    let mut roots = rustls::RootCertStore::empty();
    let mut reader = std::io::Cursor::new(bytes);
    for certificate in rustls_pemfile::certs(&mut reader) {
        roots.add(certificate?)?;
    }
    anyhow::ensure!(!roots.is_empty(), "CA unavailable");
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Some(Connector::Rustls(Arc::new(config))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_never_split_a_character_or_drop_bytes() {
        let text = "é".repeat(5000);
        let parts = pieces(&text, CHUNK_BYTES);
        assert!(parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= CHUNK_BYTES));
        assert_eq!(parts.concat(), text);
    }

    #[test]
    fn standard_hello_frame_carries_display_name_when_set() {
        let tools = vec![json!({"name":"t1"})];
        let without = standard_hello_frame("tok", &tools, None);
        assert!(without.get("display_name").is_none());
        let with = standard_hello_frame("tok", &tools, Some("Lab Mac"));
        assert_eq!(with["display_name"], "Lab Mac");
        assert_eq!(with["device_token"], "tok");
    }

    #[cfg(windows)]
    #[test]
    fn workspace_entries_are_not_advertised() {
        let only_shell = access::load_str(
            "[[allow]]\nname=\"w\"\ndescription=\"d\"\nshell=true\nin=[\"C:/work\"]\n",
        )
        .unwrap();
        assert!(advertised_tools(&only_shell, false).is_empty());
        let mixed = access::load_str(
            "[[allow]]\nname=\"w\"\ndescription=\"d\"\nshell=true\nin=[\"C:/work\"]\n\n[[allow]]\nname=\"t\"\ndescription=\"d\"\nrun=[\"C:/Tools/tool.exe\"]\n",
        )
        .unwrap();
        let tools = advertised_tools(&mixed, false);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "t");
    }

    #[test]
    fn leftover_device_name_is_only_literal_device() {
        assert!(warns_leftover_device_name("device"));
        assert!(!warns_leftover_device_name("device "));
        assert!(!warns_leftover_device_name("my-device"));
    }

    #[test]
    fn result_frame_stays_small_and_carries_no_output() {
        let output = access::RunOutput {
            exit_code: Some(0),
            timed_out: false,
            error_code: None,
            stdout: "x".repeat(1_000_000),
            stderr: "y".repeat(1_000_000),
            timeout_label: "30m".into(),
            detail: None,
            image: None,
            action: None,
        };
        let frame = result_frame("c1", Ok(output)).to_string();
        assert!(frame.len() < 512, "{frame}");
        assert!(frame.contains("\"exit_code\":0"));
        let refused = result_frame("c2", Err("invalid_args"));
        assert_eq!(refused["error_code"], "invalid_args");
    }

    #[test]
    fn image_frames_are_not_stored_in_the_audit_record() {
        use base64::Engine;
        let png: Vec<u8> = vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x05, 0xFE,
            0x02, 0xFE, 0xDC, 0xCC, 0x59, 0xE7, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
            0xAE, 0x42, 0x60, 0x82,
        ];
        let image = access::ImageOutput {
            mime: "image/png".into(),
            bytes: png.clone(),
        };
        let output = access::RunOutput {
            exit_code: Some(0),
            timed_out: false,
            error_code: None,
            stdout: String::new(),
            stderr: String::new(),
            timeout_label: "30s".into(),
            detail: None,
            image: Some(image.clone()),
            action: Some("screenshot".into()),
        };
        let record = finished_record(
            "c1",
            "desk_screenshot",
            &Ok(output),
            Duration::from_millis(12),
        );
        assert_eq!(record["action"], "screenshot");
        assert_eq!(record["image_bytes"], png.len());
        let text = record.to_string();
        assert!(!text.contains("PNG"), "{text}");
        assert!(!text.contains(&base64::engine::general_purpose::STANDARD.encode(&png)));
        let frames = image_chunk_frames("c1", &image);
        assert!(!frames.is_empty());
        let joined: String = frames
            .iter()
            .map(|frame| frame["chunk"].as_str().unwrap())
            .collect();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(joined)
                .unwrap(),
            png
        );
        assert!(frames.iter().all(|frame| frame["stream"] == "image/png"));
        let result = result_frame(
            "c1",
            Ok(access::RunOutput {
                exit_code: Some(0),
                timed_out: false,
                error_code: None,
                stdout: String::new(),
                stderr: String::new(),
                timeout_label: "30s".into(),
                detail: None,
                image: Some(image),
                action: Some("screenshot".into()),
            }),
        );
        assert!(result.get("image").is_none());
        assert!(!result.to_string().contains("iVBORw0KGgo"));
    }
}
