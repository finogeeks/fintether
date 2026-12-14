//! Local device posture and the hardware-backed key status.
//! Hardware backing is defined and not available in this release.
use anyhow::{bail, Result};
use fintether_protocol::{DevicePosture, HardwareDeviceKey, TOOL_ARGUMENTS_ARE_PLAINTEXT};
use std::path::{Path, PathBuf};

pub(super) async fn device_posture(values: Vec<std::ffi::OsString>) -> Result<()> {
    let dir = data_dir(&values)?;
    let report = posture(&dir)?;
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

pub(super) async fn hardware_device_key(values: Vec<std::ffi::OsString>) -> Result<()> {
    let _dir = data_dir(&values)?;
    println!(
        "{}",
        serde_json::to_string(&HardwareDeviceKey::unavailable())?
    );
    Ok(())
}

pub(super) fn posture(dir: &Path) -> Result<DevicePosture> {
    let key = super::private_identity::open_device_key(dir)?;
    let (device_id, public_key, key_backing) = match key {
        Some(key) => {
            let public = key.signing.verifying_key();
            (
                Some(fintether_protocol::device_id_from_public(&public)),
                Some(hex::encode(public.as_bytes())),
                "file".to_owned(),
            )
        }
        None => (None, None, "absent".to_owned()),
    };
    let owner_grant_signer = enrolled_owner_signer(dir)?;
    Ok(DevicePosture {
        device_id,
        key_backing,
        public_key,
        hardware_key_available: false,
        owner_grant_signer,
        payload_encryption: false,
        plaintext_tool_payloads: true,
        plaintext_disclosure: TOOL_ARGUMENTS_ARE_PLAINTEXT.to_owned(),
        measured_at: super::now_ms()?,
    })
}

#[cfg(unix)]
fn enrolled_owner_signer(dir: &Path) -> Result<Option<String>> {
    super::connection::owner_grant_signer_id(dir)
}

#[cfg(not(unix))]
fn enrolled_owner_signer(_dir: &Path) -> Result<Option<String>> {
    Ok(None)
}

fn data_dir(values: &[std::ffi::OsString]) -> Result<PathBuf> {
    let mut dir = PathBuf::from("./fintetherd-data");
    let mut index = 0;
    while index < values.len() {
        let flag = values[index]
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("unsupported device posture arguments"))?;
        match flag {
            "--data-dir" => {
                let next = values
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("unsupported device posture arguments"))?;
                dir = PathBuf::from(next);
                index += 2;
            }
            _ => bail!("unsupported device posture arguments"),
        }
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_key_is_absent_and_payloads_stay_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let report = posture(dir.path()).unwrap();
        assert_eq!(report.key_backing, "absent");
        assert!(report.device_id.is_none());
        assert!(!report.hardware_key_available);
        assert!(!report.payload_encryption);
        assert!(report.plaintext_tool_payloads);
        assert_eq!(report.plaintext_disclosure, TOOL_ARGUMENTS_ARE_PLAINTEXT);
        assert!(report.owner_grant_signer.is_none());
        let hardware = HardwareDeviceKey::unavailable();
        assert!(!hardware.available);
        assert_eq!(hardware.live_device_key, "file");
    }

    #[cfg(unix)]
    #[test]
    fn file_key_and_enrolled_signer_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key = super::super::private_identity::load_or_generate(dir.path()).unwrap();
        let public = hex::encode(key.signing.verifying_key().as_bytes());
        super::super::connection::install_owner_grant_signer_for_test(
            dir.path(),
            "owner-key",
            &public,
        )
        .unwrap();
        let report = posture(dir.path()).unwrap();
        assert_eq!(report.key_backing, "file");
        assert_eq!(report.public_key.as_deref(), Some(public.as_str()));
        assert_eq!(report.owner_grant_signer.as_deref(), Some("owner-key"));
        assert!(!report.payload_encryption);
    }
}
