//! Private device.key storage on Windows. A loose or foreign DACL is refused
//! and left unchanged. The lock is not inherited by programs this process starts.
use anyhow::{bail, Result};
use ed25519_dalek::SigningKey;
use fintether_runtime::private_fs::{self, PrivateError};
use fintether_testkit::FileKeyStore;
use std::{fs, io::Read, path::Path};

pub(super) struct PairingLock {
    _lock: private_fs::PrivateLock,
}

fn unavailable() -> anyhow::Error {
    anyhow::anyhow!("private device identity storage unavailable")
}

fn map_private(err: PrivateError) -> anyhow::Error {
    match err {
        PrivateError::Busy => LockHeld.into(),
        PrivateError::Insecure => anyhow::anyhow!("device identity must be a private regular file"),
        PrivateError::Unavailable => unavailable(),
    }
}

/// Ensures `dir` exists with an owner-and-SYSTEM DACL. Does not take the pairing lock.
pub(super) fn ensure_private_data_dir(dir: &Path) -> Result<()> {
    private_fs::ensure_dir(dir).map_err(|err| match err {
        PrivateError::Insecure => {
            anyhow::anyhow!("device directory must be private and not a symlink")
        }
        _ => unavailable(),
    })
}

pub(super) fn prepare(dir: &Path) -> Result<PairingLock> {
    ensure_private_data_dir(dir)?;
    let lock = private_fs::lock_exclusive(&dir.join(".pairing.lock")).map_err(map_private)?;
    Ok(PairingLock { _lock: lock })
}

/// `prepare` found the directory's lock held by another open file.
#[derive(Debug)]
pub(super) struct LockHeld;
impl std::fmt::Display for LockHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another pairing operation is active")
    }
}
impl std::error::Error for LockHeld {}

fn existing(path: &Path) -> Result<Option<FileKeyStore>> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unavailable()),
        Ok(_) => private_fs::check_file(path).map_err(map_private)?,
    }
    let mut file = fs::File::open(path).map_err(|_| unavailable())?;
    let mut data = Vec::new();
    file.take(33)
        .read_to_end(&mut data)
        .map_err(|_| unavailable())?;
    let raw: [u8; 32] = data.try_into().map_err(|_| unavailable())?;
    Ok(Some(FileKeyStore {
        signing: SigningKey::from_bytes(&raw),
        path: path.to_path_buf(),
    }))
}

pub(super) fn load_or_generate(dir: &Path) -> Result<FileKeyStore> {
    let path = dir.join("device.key");
    if let Some(key) = existing(&path)? {
        return Ok(key);
    }
    let signing = SigningKey::generate(&mut rand::rngs::OsRng);
    let temp = dir.join(format!(".device-key-{:032x}.tmp", rand::random::<u128>()));
    private_fs::write_file(&temp, &signing.to_bytes()).map_err(map_private)?;
    match fs::hard_link(&temp, &path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(unavailable()),
    }
    let _ = fs::remove_file(&temp);
    private_fs::sync_dir(dir).map_err(|_| unavailable())?;
    existing(&path)?.ok_or_else(unavailable)
}

#[allow(dead_code)]
pub(super) fn rotate_revoked(dir: &Path) -> Result<FileKeyStore> {
    let old = dir.join("device.key");
    let _ = existing(&old)?.ok_or_else(unavailable)?;
    let backup = dir.join(format!("device.key.revoked-{}", super::now_ms()?));
    fs::hard_link(&old, &backup).map_err(|_| unavailable())?;
    fs::remove_file(&old).map_err(|_| unavailable())?;
    private_fs::sync_dir(dir).map_err(|_| unavailable())?;
    load_or_generate(dir)
}

/// Connect never generates/replaces identity or repairs missing pairing state.
#[allow(dead_code)]
pub(super) fn load_existing(dir: &Path) -> Result<FileKeyStore> {
    existing(&dir.join("device.key"))?.ok_or_else(unavailable)
}

/// `Ok(None)` when `device.key` is absent. A present but unreadable key is `Err`.
pub(super) fn open_device_key(dir: &Path) -> Result<Option<FileKeyStore>> {
    existing(&dir.join("device.key"))
}

/// Caller holds the per-directory lock. Reserve locally before dialing.
#[allow(dead_code)]
pub(super) fn reserve_connection_count(dir: &Path) -> Result<u64> {
    let path = dir.join("connection.count");
    let old = match fs::symlink_metadata(&path) {
        Ok(_) => {
            private_fs::check_file(&path).map_err(map_private)?;
            let mut bytes = Vec::new();
            fs::File::open(&path)
                .and_then(|mut file| file.take(32).read_to_end(&mut bytes))
                .map_err(|_| unavailable())?;
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok())
                .ok_or_else(unavailable)?
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
        Err(_) => return Err(unavailable()),
    };
    let next = old
        .checked_add(1)
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or_else(unavailable)?;
    let temp = dir.join(format!(
        ".connection-count-{:032x}.tmp",
        rand::random::<u128>()
    ));
    private_fs::write_file(&temp, format!("{next}\n").as_bytes()).map_err(map_private)?;
    let renamed = fs::rename(&temp, &path);
    if renamed.is_err() {
        let _ = fs::remove_file(&temp);
        return Err(unavailable());
    }
    private_fs::sync_dir(dir).map_err(|_| unavailable())?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_key_is_stable_and_a_second_lock_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("private");
        let _lock = prepare(&dir).unwrap();
        let first = load_or_generate(&dir).unwrap();
        let before = fs::read(&first.path).unwrap();
        let second = load_or_generate(&dir).unwrap();
        assert_eq!(before.len(), 32);
        assert_eq!(fs::read(&second.path).unwrap(), before);
        assert!(prepare(&dir).is_err());
    }

    #[test]
    fn a_loose_key_is_not_repaired() {
        let root = tempfile::tempdir().unwrap();
        let loose = root.path().join("loose");
        fs::create_dir(&loose).unwrap();
        fs::write(loose.join("device.key"), [7u8; 32]).unwrap();
        assert!(load_or_generate(&loose).is_err());
        assert_eq!(fs::read(loose.join("device.key")).unwrap(), [7u8; 32]);
    }
}
