//! Cloudflare R2 (S3-compatible) implementation of `pwvault_core::backup::BackupBackend`,
//! plus loading of `~/.config/pwvault/backup.toml`. Shared by the CLI and the daemon so
//! the network dependency stays out of `pwvault-core`.

use std::path::PathBuf;

use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::path::Path as ObjPath;
use object_store::ObjectStore;
use pwvault_core::backup::BackupBackend;
use pwvault_core::Error;
use serde::Deserialize;

#[derive(Deserialize)]
struct Config {
    r2: R2Config,
}

#[derive(Deserialize)]
struct R2Config {
    account_id: String,
    access_key_id: String,
    secret_access_key: String,
    bucket: String,
}

fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("PWVAULT_BACKUP_CONFIG") {
        return PathBuf::from(p);
    }
    let root = pwvault_core::paths::default_root().unwrap_or_else(|_| PathBuf::from("."));
    root.join("backup.toml")
}

/// Load `~/.config/pwvault/backup.toml` (env vars override individual fields).
fn load_config() -> anyhow::Result<R2Config> {
    let path = config_path();
    // Refuse group/world-accessible R2 credentials on unix.
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(&path) {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            anyhow::bail!(
                "{} is group/world-accessible; run: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
    let text = std::fs::read_to_string(&path).map_err(|_| {
        anyhow::anyhow!(
            "no backup config at {} — create it with an [r2] section",
            path.display()
        )
    })?;
    // Generic error: never echo the (possibly secret-bearing) offending line.
    let mut cfg: Config = toml::from_str(&text)
        .map_err(|_| anyhow::anyhow!("backup.toml is malformed (check the [r2] section)"))?;
    if let Ok(v) = std::env::var("PWVAULT_R2_ACCESS_KEY_ID") {
        cfg.r2.access_key_id = v;
    }
    if let Ok(v) = std::env::var("PWVAULT_R2_SECRET_ACCESS_KEY") {
        cfg.r2.secret_access_key = v;
    }
    Ok(cfg.r2)
}

/// R2 (S3-compatible) backend. Blocks on `object_store` async calls via a
/// current-thread runtime, so it is safe to use from sync code and from a
/// `spawn_blocking` task in the daemon.
pub struct R2Backend {
    store: AmazonS3,
    rt: tokio::runtime::Runtime,
}

impl R2Backend {
    pub fn from_config() -> anyhow::Result<Self> {
        let c = load_config()?;
        let endpoint = format!("https://{}.r2.cloudflarestorage.com", c.account_id);
        let store = AmazonS3Builder::new()
            .with_region("auto")
            .with_bucket_name(c.bucket)
            .with_endpoint(endpoint)
            .with_access_key_id(c.access_key_id)
            .with_secret_access_key(c.secret_access_key)
            .with_virtual_hosted_style_request(false)
            .build()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self { store, rt })
    }
}

fn to_err(e: impl std::fmt::Display) -> Error {
    Error::Backup(e.to_string())
}

impl BackupBackend for R2Backend {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = ObjPath::from(key);
        let payload = object_store::PutPayload::from(bytes.to_vec());
        self.rt
            .block_on(async { self.store.put(&path, payload).await })
            .map(|_| ())
            .map_err(to_err)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, Error> {
        let path = ObjPath::from(key);
        self.rt.block_on(async {
            let r = self.store.get(&path).await.map_err(to_err)?;
            let bytes = r.bytes().await.map_err(to_err)?;
            Ok(bytes.to_vec())
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, Error> {
        use futures::StreamExt;
        let p = ObjPath::from(prefix);
        self.rt.block_on(async {
            let mut stream = self.store.list(Some(&p));
            let mut keys = Vec::new();
            while let Some(meta) = stream.next().await {
                keys.push(meta.map_err(to_err)?.location.to_string());
            }
            Ok(keys)
        })
    }

    fn delete(&self, key: &str) -> Result<(), Error> {
        let path = ObjPath::from(key);
        self.rt
            .block_on(async { self.store.delete(&path).await })
            .map(|_| ())
            .map_err(to_err)
    }
}
