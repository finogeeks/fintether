//! Local device display name; published when `fintetherd connect` opens its next session.
use super::device_profile;
use super::private_identity;
use anyhow::{bail, Result};
use std::ffi::OsString;

pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let (dir, name) = device_profile::parse_rename_flags(&values)?;
    if std::fs::symlink_metadata(dir.join("pairing.json")).is_err() {
        bail!("not paired; run fintetherd install first");
    }
    let previous = device_profile::read_display_name(&dir)?;
    let _lock = private_identity::prepare(&dir).map_err(|e| {
        if e.downcast_ref::<private_identity::LockHeld>().is_some() {
            e
        } else {
            anyhow::anyhow!("data directory unavailable")
        }
    })?;
    device_profile::write_display_name_while_locked(&dir, &name)?;
    let name = device_profile::read_display_name(&dir)?.unwrap_or(name);
    if previous.as_deref() == Some(name.as_str()) {
        println!("Display name unchanged.");
        return Ok(());
    }
    println!(
        "Display name set to {name}. Restart fintetherd connect so the next hello publishes it to the gateway."
    );
    Ok(())
}
