//! Immutable initial pairing-pin bundle, not a pairing/owner authentication API.
//! A caller must obtain explicit local consent and a complete valid HTTPS
//! confirmation first. This module never imports legacy tokens or auto-repairs
//! identity. Key rotation/confirmed repair needs a separate explicit transition.
use ed25519_dalek::VerifyingKey;
use fintether_protocol::Principal;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

const MAX_BYTES: usize = 16_384;
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PairingStateError {
    #[error("invalid pairing identity or pin record")]
    Invalid,
    #[error("pairing storage must be private and regular")]
    InsecureStorage,
    /// The string is the OS failure. Callers match the variant, not the text.
    #[error("pairing storage unavailable")]
    Storage(String),
    #[error("already paired; explicit confirmed repair or unpair is required")]
    AlreadyPaired,
    #[error("pairing storage requires platform-specific private permissions")]
    UnsupportedPlatform,
}
type Result<T> = std::result::Result<T, PairingStateError>;

fn storage(step: &str, err: impl std::fmt::Display) -> PairingStateError {
    PairingStateError::Storage(format!("{step}: {err:#}"))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskRecord {
    version: u32,
    gateway_origin: String,
    device_id: String,
    device_public_key: String,
    owner: Principal,
    gateway_public_key: String,
    device_token: String,
    enrolled_at_ms: i64,
}
// Deliberately no Debug, Serialize or Deserialize on the public secret-bearing
// type. There is no field setter or implicit legacy/environment fallback.
pub struct PairingPins {
    record: DiskRecord,
}
impl PairingPins {
    pub fn new(
        gateway_origin: String,
        device_id: String,
        device_public_key: String,
        owner: Principal,
        gateway_public_key: String,
        device_token: String,
        enrolled_at_ms: i64,
    ) -> Result<Self> {
        let gateway_origin = canonical_origin(&gateway_origin)?;
        let record = DiskRecord {
            version: 1,
            gateway_origin,
            device_id,
            device_public_key,
            owner,
            gateway_public_key,
            device_token,
            enrolled_at_ms,
        };
        validate(&record)?;
        Ok(Self { record })
    }
    pub fn gateway_origin(&self) -> &str {
        &self.record.gateway_origin
    }
    pub fn device_id(&self) -> &str {
        &self.record.device_id
    }
    pub fn device_public_key(&self) -> &str {
        &self.record.device_public_key
    }
    pub fn owner(&self) -> &Principal {
        &self.record.owner
    }
    pub fn gateway_public_key(&self) -> &str {
        &self.record.gateway_public_key
    }
    pub fn device_token(&self) -> &str {
        &self.record.device_token
    }
    pub fn enrolled_at_ms(&self) -> i64 {
        self.record.enrolled_at_ms
    }
    /// Initial, no-clobber publication ONLY. Never replace a prior identity or
    /// repair corrupt state as a side effect of reading/pairing.
    pub fn publish_new(&self, path: impl AsRef<Path>) -> Result<()> {
        publish(path.as_ref(), &self.record)
    }
    /// Caller MUST verify a fresh application-signed unpair/revoke control and
    /// hold the data-directory operation lock. Never call for a bare close.
    pub fn clear_after_authenticated_removal(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let current = read(path)?;
        if serde_json::to_vec(&current).map_err(|err| storage("encode", err))?
            != serde_json::to_vec(&self.record).map_err(|err| storage("encode", err))?
        {
            return Err(PairingStateError::Invalid);
        }
        clear(path)
    }
    pub fn load(path: impl AsRef<Path>, expected_device_public_key: &str) -> Result<Self> {
        let record = read(path.as_ref())?;
        validate(&record)?;
        if record.device_public_key != expected_device_public_key {
            return Err(PairingStateError::Invalid);
        }
        Ok(Self { record })
    }
}
fn canonical_origin(origin: &str) -> Result<String> {
    let url = url::Url::parse(origin).map_err(|_| PairingStateError::Invalid)?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(PairingStateError::Invalid);
    }
    Ok(url.origin().ascii_serialization())
}
fn key(hex_key: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_key).map_err(|_| PairingStateError::Invalid)?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| PairingStateError::Invalid)?;
    let public = VerifyingKey::from_bytes(&bytes).map_err(|_| PairingStateError::Invalid)?;
    if public.is_weak() || hex::encode(bytes) != hex_key {
        return Err(PairingStateError::Invalid);
    }
    Ok(public)
}
fn validate(record: &DiskRecord) -> Result<()> {
    if record.version != 1
        || canonical_origin(&record.gateway_origin)? != record.gateway_origin
        || fintether_protocol::device_id_from_public(&key(&record.device_public_key)?)
            != record.device_id
        || key(&record.gateway_public_key).is_err()
    {
        return Err(PairingStateError::Invalid);
    }
    for value in [
        &record.owner.tenant_id,
        &record.owner.issuer,
        &record.owner.subject,
    ] {
        if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
            return Err(PairingStateError::Invalid);
        }
    }
    let issuer = url::Url::parse(&record.owner.issuer).map_err(|_| PairingStateError::Invalid)?;
    if issuer.scheme() != "https"
        || !issuer.has_host()
        || !issuer.username().is_empty()
        || issuer.password().is_some()
        || issuer.query().is_some()
        || issuer.fragment().is_some()
    {
        return Err(PairingStateError::Invalid);
    }
    if record.device_token.is_empty()
        || record.device_token.len() > 4096
        || !record.device_token.bytes().all(|b| b.is_ascii_graphic())
        || !(0..=9_007_199_254_740_991).contains(&record.enrolled_at_ms)
    {
        return Err(PairingStateError::Invalid);
    }
    Ok(())
}
#[cfg(unix)]
fn parent(path: &Path) -> Result<&Path> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = path.parent().ok_or(PairingStateError::InsecureStorage)?;
    let metadata =
        std::fs::symlink_metadata(parent).map_err(|_| PairingStateError::InsecureStorage)?;
    if !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(PairingStateError::InsecureStorage);
    }
    Ok(parent)
}
#[cfg(unix)]
fn publish(path: &Path, record: &DiskRecord) -> Result<()> {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::OpenOptionsExt,
    };
    let parent = parent(path)?;
    let bytes = serde_json::to_vec(record).map_err(|_| PairingStateError::Invalid)?;
    if bytes.len() > MAX_BYTES {
        return Err(PairingStateError::Invalid);
    }
    let temp = parent.join(format!(".pairing-{}.tmp", ulid::Ulid::new()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|err| storage("open", err))?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(temp);
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|err| storage("write", err))?;
    fs::hard_link(&cleanup.0, path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            PairingStateError::AlreadyPaired
        } else {
            storage("hard_link", error)
        }
    })?;
    drop(file);
    drop(cleanup);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|err| storage("sync_directory", err))
}
#[cfg(unix)]
fn read(path: &Path) -> Result<DiskRecord> {
    use std::{
        fs::OpenOptions,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    parent(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| PairingStateError::InsecureStorage)?;
    let metadata = file.metadata().map_err(|err| storage("metadata", err))?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(PairingStateError::InsecureStorage);
    }
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| storage("read", err))?;
    if bytes.len() > MAX_BYTES {
        return Err(PairingStateError::Invalid);
    }
    serde_json::from_slice(&bytes).map_err(|_| PairingStateError::Invalid)
}
#[cfg(windows)]
fn is_reparse(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    /// `FILE_ATTRIBUTE_REPARSE_POINT`.
    const REPARSE: u32 = 0x400;
    metadata.file_attributes() & REPARSE != 0
}

#[cfg(windows)]
fn private_dir(path: &Path) -> Result<()> {
    match fintether_runtime::ensure_private_file(path) {
        Ok(()) => Ok(()),
        Err(err)
            if err
                .downcast_ref::<fintether_runtime::NotPrivate>()
                .is_some() =>
        {
            Err(PairingStateError::InsecureStorage)
        }
        Err(err) => Err(storage("directory", err)),
    }
}

#[cfg(windows)]
fn parent(path: &Path) -> Result<&Path> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or(PairingStateError::InsecureStorage)?;
    let metadata =
        std::fs::symlink_metadata(parent).map_err(|_| PairingStateError::InsecureStorage)?;
    if !metadata.is_dir() || is_reparse(&metadata) {
        return Err(PairingStateError::InsecureStorage);
    }
    private_dir(parent)?;
    Ok(parent)
}

#[cfg(windows)]
fn publish(path: &Path, record: &DiskRecord) -> Result<()> {
    let parent = parent(path)?;
    let bytes = serde_json::to_vec(record).map_err(|_| PairingStateError::Invalid)?;
    if bytes.len() > MAX_BYTES {
        return Err(PairingStateError::Invalid);
    }
    let temp = parent.join(format!(".pairing-{}.tmp", ulid::Ulid::new()));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fintether_runtime::write_private_bytes(&temp, &bytes).map_err(|err| storage("write", err))?;
    let cleanup = Cleanup(temp);
    std::fs::hard_link(&cleanup.0, path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            PairingStateError::AlreadyPaired
        } else {
            storage("hard_link", error)
        }
    })?;
    drop(cleanup);
    fintether_runtime::sync_directory(parent).map_err(|err| storage("sync_directory", err))
}

#[cfg(windows)]
fn read(path: &Path) -> Result<DiskRecord> {
    parent(path)?;
    let bytes = fintether_runtime::read_private_bytes(path, MAX_BYTES + 1).map_err(|err| {
        if err
            .downcast_ref::<fintether_runtime::NotPrivate>()
            .is_some()
        {
            PairingStateError::InsecureStorage
        } else {
            storage("read", err)
        }
    })?;
    if bytes.len() > MAX_BYTES {
        return Err(PairingStateError::Invalid);
    }
    serde_json::from_slice(&bytes).map_err(|_| PairingStateError::Invalid)
}

#[cfg(not(any(unix, windows)))]
fn publish(_: &Path, _: &DiskRecord) -> Result<()> {
    Err(PairingStateError::UnsupportedPlatform)
}
#[cfg(not(any(unix, windows)))]
fn read(_: &Path) -> Result<DiskRecord> {
    Err(PairingStateError::UnsupportedPlatform)
}

#[cfg(unix)]
fn clear(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = parent(path)?;
    std::fs::remove_file(path).map_err(|err| storage("remove", err))?;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|err| storage("sync_directory", err))
}
#[cfg(windows)]
fn clear(path: &Path) -> Result<()> {
    let dir = parent(path)?;
    std::fs::remove_file(path).map_err(|err| storage("remove", err))?;
    fintether_runtime::sync_directory(dir).map_err(|err| storage("sync_directory", err))
}
#[cfg(not(any(unix, windows)))]
fn clear(_: &Path) -> Result<()> {
    Err(PairingStateError::UnsupportedPlatform)
}
