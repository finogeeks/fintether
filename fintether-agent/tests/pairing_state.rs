use ed25519_dalek::SigningKey;
use fintether_agent::pairing_state::{PairingPins, PairingStateError};
use fintether_protocol::{device_id_from_public, Principal};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
#[cfg(unix)]
fn dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
    d
}
fn device() -> String {
    hex::encode(SigningKey::from_bytes(&[31; 32]).verifying_key().as_bytes())
}
fn gateway() -> String {
    hex::encode(SigningKey::from_bytes(&[32; 32]).verifying_key().as_bytes())
}
fn pins(subject: &str) -> PairingPins {
    PairingPins::new(
        "https://PAIR.example:443/".into(),
        device_id_from_public(&SigningKey::from_bytes(&[31; 32]).verifying_key()),
        device(),
        Principal {
            tenant_id: "default".into(),
            issuer: "https://pair.example/identity/local".into(),
            subject: subject.into(),
        },
        gateway(),
        "test-only-handle-not-a-real-credential".into(),
        1_700_000_000_000,
    )
    .unwrap()
}
#[cfg(unix)]
#[test]
fn one_private_bundle_roundtrips_exact_principal_pin_and_handle_bound_to_local_device_key() {
    let d = dir();
    let p = d.path().join("pairing.json");
    pins("immutable-owner").publish_new(&p).unwrap();
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let loaded = PairingPins::load(&p, &device()).unwrap();
    assert_eq!(loaded.gateway_origin(), "https://pair.example");
    assert_eq!(loaded.owner().subject, "immutable-owner");
    assert_eq!(loaded.owner().issuer, "https://pair.example/identity/local");
    assert_eq!(loaded.gateway_public_key(), gateway());
    assert_eq!(loaded.device_public_key(), device());
    assert_eq!(
        loaded.device_token(),
        "test-only-handle-not-a-real-credential"
    );
    assert_eq!(loaded.enrolled_at_ms(), 1_700_000_000_000);
    assert!(PairingPins::load(&p, &gateway()).is_err());
}
#[cfg(unix)]
#[test]
fn races_publish_one_complete_owner_bundle_without_overwrite_or_temporary_file_leaks() {
    let d = dir();
    let path = d.path().join("pairing.json");
    let b = std::sync::Arc::new(std::sync::Barrier::new(2));
    let handles: Vec<_> = ["owner-a", "owner-b"]
        .into_iter()
        .map(|owner| {
            let path = path.clone();
            let b = b.clone();
            std::thread::spawn(move || {
                b.wait();
                pins(owner).publish_new(path)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(PairingStateError::AlreadyPaired)))
            .count(),
        1
    );
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        pins("owner-c").publish_new(&path),
        Err(PairingStateError::AlreadyPaired)
    ));
    assert!(fs::read(&path).unwrap() == before);
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    assert!(PairingPins::load(path, &device()).is_ok());
}
#[cfg(unix)]
#[test]
fn symlink_broad_corrupt_unknown_version_and_oversized_state_fail_closed_without_repair() {
    let d = dir();
    let path = d.path().join("pairing.json");
    pins("owner").publish_new(&path).unwrap();
    let link = d.path().join("alias");
    symlink(&path, &link).unwrap();
    assert!(PairingPins::load(&link, &device()).is_err());
    assert!(pins("other").publish_new(&link).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(PairingPins::load(&path, &device()).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let original = fs::read(&path).unwrap();
    let mut data: serde_json::Value = serde_json::from_slice(&original).unwrap();
    data["version"] = serde_json::json!(999);
    fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    assert!(PairingPins::load(&path, &device()).is_err());
    fs::write(&path, b"truncated").unwrap();
    assert!(PairingPins::load(&path, &device()).is_err());
    assert!(pins("other").publish_new(&path).is_err());
    assert!(fs::read(&path).unwrap() == b"truncated");
    fs::write(&path, vec![b' '; 16385]).unwrap();
    assert!(PairingPins::load(&path, &device()).is_err());
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(PairingPins::load(&path, &device()).is_err());
    assert!(pins("other").publish_new(d.path().join("new")).is_err());
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
}
#[test]
fn plaintext_credentials_urls_context_switches_weak_keys_and_device_id_mismatch_are_refused() {
    let owner = Principal {
        tenant_id: "default".into(),
        issuer: "https://pair.example/identity/local".into(),
        subject: "immutable".into(),
    };
    let id = device_id_from_public(&SigningKey::from_bytes(&[31; 32]).verifying_key());
    for origin in [
        "http://localhost",
        "https://u:p@pair.example",
        "https://pair.example/path",
        "https://pair.example/?query",
        "https://pair.example/#fragment",
    ] {
        assert!(PairingPins::new(
            origin.into(),
            id.clone(),
            device(),
            owner.clone(),
            gateway(),
            "test-only-handle".into(),
            1
        )
        .is_err());
    }
    assert!(PairingPins::new(
        "https://pair.example".into(),
        "other-device".into(),
        device(),
        owner.clone(),
        gateway(),
        "test-only-handle".into(),
        1
    )
    .is_err());
    assert!(PairingPins::new(
        "https://pair.example".into(),
        id.clone(),
        device(),
        owner.clone(),
        "00".repeat(32),
        "test-only-handle".into(),
        1
    )
    .is_err());
    assert!(PairingPins::new(
        "https://pair.example".into(),
        id,
        device(),
        owner,
        gateway(),
        "bad\nhandle".into(),
        1
    )
    .is_err());
}

#[cfg(windows)]
fn dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fintether_runtime::apply_private_dacl(d.path()).unwrap();
    d
}

#[cfg(windows)]
#[test]
fn one_private_bundle_roundtrips_on_windows() {
    let d = dir();
    let p = d.path().join("pairing.json");
    pins("immutable-owner").publish_new(&p).unwrap();
    fintether_runtime::ensure_private_file(&p).unwrap();
    let loaded = PairingPins::load(&p, &device()).unwrap();
    assert_eq!(loaded.owner().subject, "immutable-owner");
    assert_eq!(
        loaded.device_token(),
        "test-only-handle-not-a-real-credential"
    );
    let bytes = fs::read(&p).unwrap();
    fs::remove_file(&p).unwrap();
    fs::write(&p, &bytes).unwrap();
    assert!(matches!(
        PairingPins::load(&p, &device()),
        Err(PairingStateError::InsecureStorage)
    ));
}

#[cfg(windows)]
#[test]
fn loose_data_directory_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let err = pins("owner")
        .publish_new(d.path().join("pairing.json"))
        .unwrap_err();
    assert_eq!(err, PairingStateError::InsecureStorage);
}
