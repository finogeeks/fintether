//! Outbound session for a device that has an access.toml allow-list.
use super::private_identity;
use anyhow::{anyhow, Result};
use fintether_agent::access::{self, AllowKind, Stream};
use fintether_agent::pairing_state::PairingPins;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::{tungstenite::protocol::WebSocketConfig, tungstenite::Message, Connector};

pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let dir = match values.as_slice() {
        [] => PathBuf::from("./fintetherd-data"),
        [flag, path] if flag == "--data-dir" && !path.is_empty() => PathBuf::from(path),
        _ => anyhow::bail!("usage: fintetherd connect [--data-dir PATH]"),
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
    if let Some(name) = super::device_profile::read_display_name(&dir)
        .ok()
        .flatten()
    {
        warn_leftover_device_name(&name);
    }
    loop {
        if let Err(err) = connect_once(&access, &dir, &pins).await {
            eprintln!("device session interrupted: {err:#}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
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

async fn connect_once(
    access: &std::path::Path,
    dir: &std::path::Path,
    pins: &PairingPins,
) -> Result<()> {
    let file = access::load_path(access)?;
    let tools: Vec<Value> = file
        .entries
        .iter()
        .map(|entry| {
            json!({
                "name": entry.name,
                "description": entry.description,
                "input_schema": access::input_schema(entry),
                "shell": matches!(entry.kind, AllowKind::Workspace { .. }),
            })
        })
        .collect();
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
    while let Some(msg) = read.next().await {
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
        let tx_chunks = tx.clone();
        let call_for_chunks = call_id.clone();
        let output = if access::load_path(access).is_err() {
            Err("access_file_invalid")
        } else {
            access::execute(access, &tool, &args, move |stream, chunk| {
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
            })
            .await
            .map_err(|_| "invalid_args")
        };
        tx.send(result_frame(&call_id, output).to_string())
            .map_err(|_| anyhow!("session closed"))?;
    }
    drop(tx);
    let _ = writer.await;
    Ok(())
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
        };
        let frame = result_frame("c1", Ok(output)).to_string();
        assert!(frame.len() < 512, "{frame}");
        assert!(frame.contains("\"exit_code\":0"));
        let refused = result_frame("c2", Err("invalid_args"));
        assert_eq!(refused["error_code"], "invalid_args");
    }
}
