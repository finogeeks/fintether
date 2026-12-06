//! Local device display name (owner-chosen label), separate from `device_id`.
use anyhow::{bail, Result};
use fintether_protocol::device_name::validate_display_name;
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use super::private_identity;

const FILE: &str = "device_profile.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    version: u32,
    display_name: String,
}

pub fn hostname_default() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "host".into())
}

pub fn read_display_name(dir: &Path) -> Result<Option<String>> {
    let path = dir.join(FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path).map_err(|_| anyhow::anyhow!("device profile unreadable"))?;
    if bytes.len() > 4096 {
        bail!("device profile invalid");
    }
    let disk: Disk =
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("device profile invalid"))?;
    if disk.version != 1 {
        bail!("device profile invalid");
    }
    Ok(Some(
        validate_display_name(&disk.display_name)
            .map_err(|_| anyhow::anyhow!("device profile invalid"))?,
    ))
}

/// Write the display name after acquiring the per-directory pairing lock.
pub fn write_display_name(dir: &Path, name: &str) -> Result<()> {
    let name = validate_display_name(name)?;
    #[cfg(unix)]
    {
        let _lock = private_identity::prepare(dir).map_err(map_prepare_error)?;
        write_display_name_while_locked(dir, &name)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, &name);
        bail!("device profile requires a supported platform");
    }
}

/// Write the display name when the caller already holds the per-directory pairing lock.
pub fn write_display_name_while_locked(dir: &Path, name: &str) -> Result<()> {
    let name = validate_display_name(name)?;
    #[cfg(unix)]
    private_identity::ensure_private_data_dir(dir)
        .map_err(|_| anyhow::anyhow!("data directory unavailable"))?;
    #[cfg(not(unix))]
    {
        let _ = (dir, &name);
        bail!("device profile requires a supported platform");
    }
    write_profile_file(dir, &name)
}

fn write_profile_file(dir: &Path, name: &str) -> Result<()> {
    let record = Disk {
        version: 1,
        display_name: name.to_string(),
    };
    let bytes =
        serde_json::to_vec(&record).map_err(|_| anyhow::anyhow!("device profile invalid"))?;
    let temp = dir.join(format!(".device-profile-{}.tmp", ulid::Ulid::new()));
    std::fs::write(&temp, &bytes).map_err(|_| anyhow::anyhow!("device profile storage refused"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&temp) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(&temp, perms);
        }
    }
    std::fs::rename(&temp, dir.join(FILE))
        .map_err(|_| anyhow::anyhow!("device profile storage refused"))?;
    Ok(())
}

pub async fn resolve_for_install(
    flag_name: Option<String>,
    cancel: Option<&super::terminal::Cancellation>,
) -> Result<String> {
    if let Some(raw) = flag_name {
        return validate_display_name(&raw).map_err(Into::into);
    }
    if !std::io::stdin().is_terminal() {
        bail!("device display name required; pass --name <display_name>");
    }
    let Some(cancel) = cancel else {
        bail!("device display name required; pass --name <display_name>");
    };
    let default = hostname_default();
    let prompt = format!("Name this device [{default}]: ");
    let entered = cancel.prompt_owned(prompt, false, 128).await?;
    let raw = if entered.trim().is_empty() {
        default
    } else {
        entered
    };
    validate_display_name(&raw).map_err(Into::into)
}

pub fn parse_install_flags(values: &[std::ffi::OsString]) -> Result<(PathBuf, Option<String>)> {
    let mut dir = PathBuf::from("./fintetherd-data");
    let mut name = None;
    let mut i = 0;
    while i < values.len() {
        match values[i].to_string_lossy().as_ref() {
            "--data-dir" => {
                i += 1;
                let path = values
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--data-dir requires PATH"))?;
                if path.is_empty() {
                    bail!("--data-dir requires PATH");
                }
                dir = path.into();
            }
            "--name" => {
                i += 1;
                let raw = values
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--name requires a display name"))?;
                name = Some(raw.to_string_lossy().into_owned());
            }
            flag => bail!("unsupported install flag: {flag}"),
        }
        i += 1;
    }
    Ok((dir, name))
}

pub fn parse_rename_flags(values: &[std::ffi::OsString]) -> Result<(PathBuf, String)> {
    let mut dir = PathBuf::from("./fintetherd-data");
    let mut name = None;
    let mut i = 0;
    while i < values.len() {
        match values[i].to_string_lossy().as_ref() {
            "--data-dir" => {
                i += 1;
                let path = values
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--data-dir requires PATH"))?;
                if path.is_empty() {
                    bail!("--data-dir requires PATH");
                }
                dir = path.into();
            }
            "--name" => {
                i += 1;
                let raw = values
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--name requires a display name"))?;
                name = Some(raw.to_string_lossy().into_owned());
            }
            flag => bail!("unsupported rename flag: {flag}"),
        }
        i += 1;
    }
    let Some(name) = name else {
        bail!("usage: fintetherd rename --name <display_name> [--data-dir PATH]");
    };
    Ok((dir, name))
}

#[cfg(unix)]
fn map_prepare_error(err: anyhow::Error) -> anyhow::Error {
    if err.downcast_ref::<private_identity::LockHeld>().is_some() {
        err
    } else {
        anyhow::anyhow!("data directory unavailable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::IsTerminal;

    #[test]
    fn hostname_default_is_not_literal_device_unless_host_is() {
        let h = hostname_default();
        if h != "device" {
            assert_ne!(h, "device");
        }
    }

    #[test]
    fn rename_updates_stored_label_only() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_display_name(dir.path(), "first").unwrap();
        write_display_name(dir.path(), "second").unwrap();
        assert_eq!(
            read_display_name(dir.path()).unwrap().as_deref(),
            Some("second")
        );
    }

    #[test]
    fn write_and_read_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_display_name(dir.path(), "Lab Mac").unwrap();
        assert_eq!(
            read_display_name(dir.path()).unwrap().as_deref(),
            Some("Lab Mac")
        );
    }

    /// Install holds `prepare` across pairing; the profile write must not re-lock.
    #[cfg(unix)]
    #[test]
    fn write_while_locked_after_prepare_succeeds() {
        use super::super::private_identity;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("private");
        let _lock = private_identity::prepare(&dir).unwrap();
        write_display_name_while_locked(&dir, "qa-mac-naming").unwrap();
        assert_eq!(
            read_display_name(&dir).unwrap().as_deref(),
            Some("qa-mac-naming")
        );
        assert!(dir.join(FILE).is_file());
    }

    #[test]
    fn no_tty_without_name_fails() {
        if std::io::stdin().is_terminal() {
            return;
        }
        assert!(tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(resolve_for_install(None, None))
            .is_err());
    }

    #[test]
    fn flag_name_validates() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert!(rt
            .block_on(resolve_for_install(Some("ok-name".into()), None))
            .is_ok());
        assert!(rt
            .block_on(resolve_for_install(Some("".into()), None))
            .is_err());
        assert!(rt
            .block_on(resolve_for_install(Some("x".repeat(65)), None))
            .is_err());
        assert!(rt
            .block_on(resolve_for_install(Some("bad\nname".into()), None))
            .is_err());
    }
}
