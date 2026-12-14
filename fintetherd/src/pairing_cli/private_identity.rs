//! Private, no-clobber raw32-byte device.key storage for interactive pairing.
use anyhow::{bail, Result};
use ed25519_dalek::SigningKey;
use fintether_testkit::FileKeyStore;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Exclusive flock on `dir/.pairing.lock`; fails closed if another holder
/// exists.
pub(super) struct PairingLock {
    file: File,
}

impl Drop for PairingLock {
    /// A spawned child shares this open file description until it execs, so
    /// closing alone can leave the lock held. Unlock the description first.
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl std::ops::Deref for PairingLock {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

fn unavailable() -> anyhow::Error {
    anyhow::anyhow!("private device identity storage unavailable")
}
fn private(file: &File) -> Result<()> {
    let m = file.metadata().map_err(|_| unavailable())?;
    if !m.is_file() || m.permissions().mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() }
    {
        bail!("device identity must be a private regular file");
    }
    Ok(())
}
/// Ensures `dir` exists with owner-only permissions. Does not take the pairing lock.
pub(super) fn ensure_private_data_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| unavailable())?,
        Err(_) => return Err(unavailable()),
    }
    let m = fs::symlink_metadata(dir).map_err(|_| unavailable())?;
    if !m.is_dir() || m.permissions().mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
        bail!("device directory must be private and not a symlink");
    }
    Ok(())
}

pub(super) fn prepare(dir: &Path) -> Result<PairingLock> {
    ensure_private_data_dir(dir)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join(".pairing.lock"))
        .map_err(|_| unavailable())?;
    private(&file)?;
    use std::os::fd::AsRawFd;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(LockHeld.into());
        }
        bail!("another pairing operation is active");
    }
    Ok(PairingLock { file })
}

/// `prepare` found the directory's lock held by another open file description.
#[derive(Debug)]
pub(super) struct LockHeld;
impl std::fmt::Display for LockHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another pairing operation is active")
    }
}
impl std::error::Error for LockHeld {}
fn existing(path: &Path) -> Result<Option<FileKeyStore>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unavailable()),
    };
    private(&file)?;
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
fn sync_dir(dir: &Path) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| unavailable())
}
pub(super) fn load_or_generate(dir: &Path) -> Result<FileKeyStore> {
    let path = dir.join("device.key");
    if let Some(key) = existing(&path)? {
        return Ok(key);
    }
    let signing = SigningKey::generate(&mut rand::rngs::OsRng);
    let temp = dir.join(format!(".device-key-{:032x}.tmp", rand::random::<u128>()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|_| unavailable())?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(temp);
    file.write_all(&signing.to_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| unavailable())?;
    match fs::hard_link(&cleanup.0, &path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(unavailable()),
    };
    drop(file);
    drop(cleanup);
    sync_dir(dir)?;
    existing(&path)?.ok_or_else(unavailable)
}
pub(super) fn rotate_revoked(dir: &Path) -> Result<FileKeyStore> {
    let old = dir.join("device.key");
    let _ = existing(&old)?.ok_or_else(unavailable)?;
    let backup = dir.join(format!("device.key.revoked-{}", super::now_ms()?));
    fs::hard_link(&old, backup).map_err(|_| unavailable())?;
    fs::remove_file(old).map_err(|_| unavailable())?;
    sync_dir(dir)?;
    load_or_generate(dir)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_key_is_stable_private_and_never_truncated() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("private");
        let _lock = prepare(&dir).unwrap();
        let first = load_or_generate(&dir).unwrap();
        let before = fs::read(&first.path).unwrap();
        let second = load_or_generate(&dir).unwrap();
        assert_eq!(before.len(), 32);
        assert!(fs::read(second.path).unwrap() == before);
        assert_eq!(
            fs::metadata(first.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(prepare(&dir).is_err());
    }
    #[test]
    fn broad_symlink_or_corrupt_key_is_not_repaired() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("private");
        let _lock = prepare(&dir).unwrap();
        let key = load_or_generate(&dir).unwrap();
        fs::set_permissions(&key.path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_generate(&dir).is_err());
        fs::set_permissions(&key.path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&key.path, b"bad").unwrap();
        assert!(load_or_generate(&dir).is_err());
        assert!(fs::read(&key.path).unwrap() == b"bad");
        fs::remove_file(&key.path).unwrap();
        std::os::unix::fs::symlink(root.path().join("missing"), key.path).unwrap();
        assert!(load_or_generate(&dir).is_err());
    }
    /// A child forked or spawned from the daemon shares the lock's open file
    /// description until it execs. Releasing in that window must still free
    /// the directory for the next operation.
    #[test]
    fn release_frees_the_lock_while_a_child_still_shares_it() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("private");
        let lock = prepare(&dir).unwrap();
        // The child only sleeps and exits, which is async-signal-safe in a
        // multi-threaded test process.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe {
                libc::sleep(30);
                libc::_exit(0);
            }
        }
        drop(lock);
        let retaken = prepare(&dir);
        let second_refused = prepare(&dir).is_err();
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        assert!(
            retaken.is_ok(),
            "released lock still held through the child"
        );
        assert!(second_refused, "second holder was not refused");
    }
    /// The F-16 spawn-window probe: re-take a lock in a loop while other
    /// threads spawn short-lived children. Run with `--ignored`.
    #[test]
    #[ignore = "stress probe for F-16; run explicitly"]
    fn retake_never_fails_while_children_spawn() {
        let root = tempfile::tempdir().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spawners: Vec<_> = (0..3)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = std::process::Command::new("/bin/true").status();
                    }
                })
            })
            .collect();
        let mut refused = 0;
        for i in 0..1_000_000 {
            let dir = root.path().join(format!("d{}", i % 64));
            match prepare(&dir) {
                Ok(lock) => drop(lock),
                Err(_) => refused += 1,
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for spawner in spawners {
            spawner.join().unwrap();
        }
        assert_eq!(refused, 0, "spurious refusals while children spawned");
    }
}

/// Connect never generates/replaces identity or repairs missing pairing state.
pub(super) fn load_existing(dir: &Path) -> Result<FileKeyStore> {
    existing(&dir.join("device.key"))?.ok_or_else(unavailable)
}

/// `Ok(None)` when `device.key` is absent. A present but unreadable key is `Err`.
pub(super) fn open_device_key(dir: &Path) -> Result<Option<FileKeyStore>> {
    existing(&dir.join("device.key"))
}
/// Caller holds the per-directory flock. Reserve locally before dialing; a
/// refused peer may spend a counter but can never lower it or rewrite pins.
pub(super) fn reserve_connection_count(dir: &Path) -> Result<u64> {
    let path = dir.join("connection.count");
    let old = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => {
            private(&file)?;
            let mut bytes = Vec::new();
            file.take(32)
                .read_to_end(&mut bytes)
                .map_err(|_| unavailable())?;
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .ok_or_else(unavailable)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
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
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|_| unavailable())?;
    let operation = (|| {
        file.write_all(format!("{next}\n").as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|_| unavailable())?;
        fs::rename(&temp, &path).map_err(|_| unavailable())?;
        sync_dir(dir)
    })();
    let _ = fs::remove_file(temp);
    operation?;
    Ok(next)
}
#[cfg(test)]
mod connection_counter_tests {
    use super::*;
    #[test]
    fn counter_is_private_monotonic_and_corrupt_state_is_not_repaired() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("private");
        let _lock = prepare(&dir).unwrap();
        assert_eq!(reserve_connection_count(&dir).unwrap(), 1);
        assert_eq!(reserve_connection_count(&dir).unwrap(), 2);
        let path = dir.join("connection.count");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(&path, b"corrupt").unwrap();
        assert!(reserve_connection_count(&dir).is_err());
        assert!(fs::read(path).unwrap() == b"corrupt");
    }
}
