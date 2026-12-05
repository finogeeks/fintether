//! Stable opaque root identities on platforms without unix dev/ino.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAP_FILE: &str = "workspace-root-ids.json";

#[derive(Debug, Default, Serialize, Deserialize)]
struct RootIdMap {
    roots: HashMap<String, String>,
}

pub struct RootIdStore {
    path: PathBuf,
    map: RootIdMap,
}

impl RootIdStore {
    pub fn open(data_dir: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join(MAP_FILE);
        let map = if path.is_file() {
            let text = fs::read_to_string(&path)?;
            serde_json::from_str(&text).unwrap_or_default()
        } else {
            RootIdMap::default()
        };
        Ok(Self { path, map })
    }

    pub fn id_for(&mut self, root: &Path) -> std::io::Result<String> {
        let key = fs::canonicalize(root)?.to_string_lossy().replace('\\', "/");
        if let Some(id) = self.map.roots.get(&key) {
            return Ok(id.clone());
        }
        let id = format!("local-root:{}", hex::encode(rand::random::<[u8; 16]>()));
        self.map.roots.insert(key, id.clone());
        self.save()?;
        Ok(id)
    }

    fn save(&self) -> std::io::Result<()> {
        let text = serde_json::to_string(&self.map).map_err(std::io::Error::other)?;
        let parent = self
            .path
            .parent()
            .ok_or_else(|| std::io::Error::other("root id store has no parent directory"))?;
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!("{MAP_FILE}.new"));
        if tmp.exists() {
            fs::remove_file(&tmp)?;
        }
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        sync_parent_dir(parent)
    }
}

fn sync_parent_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let d = OpenOptions::new().read(true).open(dir)?;
        d.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_root_id_is_not_path_sha256_and_survives_reload() -> std::io::Result<()> {
        use sha2::Digest;
        let tmp = tempfile::TempDir::new()?;
        let root = tmp.path().join("workspace");
        fs::create_dir_all(&root)?;
        let path = fs::canonicalize(&root)?;
        let mut store = RootIdStore::open(tmp.path())?;
        let id1 = store.id_for(&path)?;
        assert!(!id1.starts_with("path-sha256:"));
        let digest = hex::encode(sha2::Sha256::digest(path.to_string_lossy().as_bytes()));
        assert_ne!(id1, format!("path-sha256:{digest}"));
        drop(store);
        let mut reloaded = RootIdStore::open(tmp.path())?;
        let id2 = reloaded.id_for(&path)?;
        assert_eq!(id1, id2);
        Ok(())
    }
}
