//! Owner grant public key enrolled on this device.
//! Missing file: v1 decisions stay unsigned. A present file refuses any
//! approval whose signature does not verify.
use anyhow::{bail, Result};
use ed25519_dalek::VerifyingKey;
use fintether_protocol::owner_read::{verify_owner_grant_signature, ApprovalDecision};
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const FILE_NAME: &str = "owner-grant-signer.json";
const MAX_BYTES: u64 = 512;

#[derive(Debug, Clone)]
pub(super) struct OwnerGrantSigner {
    pub(super) signer_id: String,
    key: VerifyingKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    signer_id: String,
    public_key_hex: String,
}

pub(super) fn confirmation_line_accepted(line: &str) -> bool {
    matches!(line, "enroll" | "enroll\n" | "enroll\r\n")
}

/// `Ok(None)` when this device has no enrolled owner grant key.
/// A symlink, a loose permission, a hard link, or unreadable JSON is `Err`.
pub(super) fn load(dir: &Path) -> Result<Option<OwnerGrantSigner>> {
    let path = dir.join(FILE_NAME);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => bail!("owner grant signer unavailable"),
    };
    let meta = file
        .metadata()
        .map_err(|_| anyhow::anyhow!("owner grant signer unavailable"))?;
    if !meta.is_file()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.nlink() != 1
        || meta.size() > MAX_BYTES
    {
        bail!("owner grant signer must be a private regular file");
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("owner grant signer unavailable"))?;
    if bytes.len() as u64 > MAX_BYTES {
        bail!("owner grant signer must be a private regular file");
    }
    let stored: Stored = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("owner grant signer must be a private regular file"))?;
    parse_stored(&stored)
        .map(Some)
        .ok_or_else(|| anyhow::anyhow!("owner grant signer must be a private regular file"))
}

/// Writes the enrolled key. The caller has already confirmed on this device.
pub(super) fn install(dir: &Path, signer_id: &str, public_key_hex: &str) -> Result<()> {
    let stored = Stored {
        signer_id: signer_id.to_owned(),
        public_key_hex: public_key_hex.to_owned(),
    };
    if parse_stored(&stored).is_none() {
        bail!("owner grant signer id or public key is not usable");
    }
    super::super::private_identity::ensure_private_data_dir(dir)?;
    let path = dir.join(FILE_NAME);
    let temp = dir.join(format!(
        ".owner-grant-signer-{:032x}.tmp",
        rand::random::<u128>()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|_| anyhow::anyhow!("owner grant signer unavailable"))?;
    let cleanup = TempFile(temp);
    let body = serde_json::to_vec(&stored)?;
    file.write_all(&body)
        .and_then(|_| file.sync_all())
        .map_err(|_| anyhow::anyhow!("owner grant signer unavailable"))?;
    drop(file);
    fs::rename(&cleanup.0, &path).map_err(|_| anyhow::anyhow!("owner grant signer unavailable"))?;
    std::mem::forget(cleanup);
    sync_dir(dir)
}

/// `true` when no key is enrolled, or when `decision` carries a signature
/// this device accepts. `false` when a key is enrolled and the signature is
/// missing, expired, or wrong, and when the signer file cannot be trusted.
pub(super) fn allows(
    dir: &Path,
    decision: &ApprovalDecision,
    device_id: &str,
    now_ms: i64,
) -> bool {
    match load(dir) {
        Ok(None) => true,
        Ok(Some(signer)) => {
            decision.device_id == device_id
                && decision.signer_id.as_deref() == Some(signer.signer_id.as_str())
                && decision
                    .grant_signature
                    .as_deref()
                    .is_some_and(|signature| {
                        verify_owner_grant_signature(
                            &signer.key,
                            signature,
                            &decision.request_id,
                            &decision.args_digest,
                            &decision.device_id,
                            decision.expires_at,
                            &decision.nonce,
                            now_ms,
                        )
                    })
        }
        Err(_) => false,
    }
}

pub(super) async fn enroll(values: Vec<std::ffi::OsString>) -> Result<()> {
    let (dir, signer_id, public_key) = parse_enroll_flags(&values)?;
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("enrolling an owner grant key requires a terminal");
    }
    let _lock = super::super::private_identity::prepare(&dir)?;
    println!("Signer id: {signer_id}");
    println!("Public key: {public_key}");
    println!("Type enroll to store this owner grant key on this device.");
    std::io::stdout().flush()?;
    let mut line = [0u8; 16];
    let read = std::io::stdin()
        .read(&mut line)
        .map_err(|_| anyhow::anyhow!("owner grant confirmation unavailable"))?;
    let text = std::str::from_utf8(&line[..read])
        .map_err(|_| anyhow::anyhow!("owner grant confirmation refused"))?;
    if !confirmation_line_accepted(text) {
        bail!("owner grant confirmation refused");
    }
    install(&dir, &signer_id, &public_key)?;
    println!("Owner grant key stored. Approvals without its signature are refused.");
    Ok(())
}

fn parse_enroll_flags(values: &[std::ffi::OsString]) -> Result<(PathBuf, String, String)> {
    let mut dir = PathBuf::from("./fintetherd-data");
    let mut signer_id = None;
    let mut public_key = None;
    let mut index = 0;
    while index < values.len() {
        let flag = values[index]
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("unsupported enroll-owner-grant-key arguments"))?;
        let next = || {
            values
                .get(index + 1)
                .and_then(|value| value.to_str())
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("unsupported enroll-owner-grant-key arguments"))
        };
        match flag {
            "--data-dir" => {
                dir = PathBuf::from(next()?);
                index += 2;
            }
            "--signer-id" => {
                signer_id = Some(next()?);
                index += 2;
            }
            "--public-key" => {
                public_key = Some(next()?);
                index += 2;
            }
            _ => bail!("unsupported enroll-owner-grant-key arguments"),
        }
    }
    let signer_id =
        signer_id.ok_or_else(|| anyhow::anyhow!("unsupported enroll-owner-grant-key arguments"))?;
    let public_key = public_key
        .ok_or_else(|| anyhow::anyhow!("unsupported enroll-owner-grant-key arguments"))?;
    if parse_stored(&Stored {
        signer_id: signer_id.clone(),
        public_key_hex: public_key.clone(),
    })
    .is_none()
    {
        bail!("owner grant signer id or public key is not usable");
    }
    Ok((dir, signer_id, public_key))
}

fn parse_stored(stored: &Stored) -> Option<OwnerGrantSigner> {
    if !fintether_protocol::owner_read::owner_grant_fields_well_formed(
        Some(&"ab".repeat(64)),
        Some(&stored.signer_id),
    ) {
        return None;
    }
    if stored.public_key_hex.len() != 64
        || !stored
            .public_key_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let raw = hex::decode(&stored.public_key_hex).ok()?;
    let raw = <[u8; 32]>::try_from(raw).ok()?;
    let key = VerifyingKey::from_bytes(&raw).ok()?;
    Some(OwnerGrantSigner {
        signer_id: stored.signer_id.clone(),
        key,
    })
}

fn sync_dir(dir: &Path) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|_| anyhow::anyhow!("owner grant signer unavailable"))
}

struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_accepts_only_the_exact_enroll_line() {
        assert!(confirmation_line_accepted("enroll"));
        assert!(confirmation_line_accepted("enroll\n"));
        assert!(confirmation_line_accepted("enroll\r\n"));
        assert!(!confirmation_line_accepted("enroll\n\n"));
        assert!(!confirmation_line_accepted(" enroll\n"));
        assert!(!confirmation_line_accepted("Enroll\n"));
        assert!(!confirmation_line_accepted("enroll \n"));
    }
}
