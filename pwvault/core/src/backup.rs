//! Backup orchestration over an abstract, network-free `BackupBackend`.
//! The vault files are already age-encrypted, so a backend only ever sees ciphertext.

use crate::error::Error;
use crate::vault::{write_atomic, VaultStore, IDENTITY_FILE, RECIPIENTS_FILE, VAULT_FILE};

/// The three self-contained files that make up a restorable vault.
const BACKUP_FILES: [&str; 3] = [IDENTITY_FILE, RECIPIENTS_FILE, VAULT_FILE];

/// A blob store (e.g. Cloudflare R2). Implementations live outside `core`.
pub trait BackupBackend {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error>;
    fn get(&self, key: &str) -> Result<Vec<u8>, Error>;
    /// Full object keys under `prefix`.
    fn list(&self, prefix: &str) -> Result<Vec<String>, Error>;
    fn delete(&self, key: &str) -> Result<(), Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub struct BackupSummary {
    pub timestamp: String,
    pub pruned: usize,
}

fn user_prefix(user: &str) -> String {
    format!("pwvault/{user}/")
}

fn object_key(user: &str, ts: &str, file: &str) -> String {
    format!("pwvault/{user}/{ts}/{file}")
}

/// Reject user names that could escape the vault directory or the object prefix
/// (path traversal via `../`, separators, etc.).
fn validate_user(user: &str) -> Result<(), Error> {
    let ok = !user.is_empty()
        && user != "."
        && user != ".."
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(Error::Backup(format!("invalid user name: {user:?}")))
    }
}

/// Upload the user's vault files under `timestamp`, then prune to the newest `keep`.
pub fn backup_user(
    store: &VaultStore,
    user: &str,
    backend: &dyn BackupBackend,
    timestamp: &str,
    keep: usize,
) -> Result<BackupSummary, Error> {
    validate_user(user)?;
    // Never prune below 1: keep=0 would delete the backup we just uploaded.
    let keep = keep.max(1);
    let dir = store.user_dir(user);
    if !dir.join(VAULT_FILE).exists() {
        return Err(Error::VaultNotFound(user.to_string()));
    }
    for file in BACKUP_FILES {
        let bytes = std::fs::read(dir.join(file))?;
        backend.put(&object_key(user, timestamp, file), &bytes)?;
    }
    let pruned = prune(user, backend, keep)?;
    Ok(BackupSummary {
        timestamp: timestamp.to_string(),
        pruned,
    })
}

/// Distinct backup timestamps for `user`, newest first (timestamps sort lexicographically).
pub fn list_backups(backend: &dyn BackupBackend, user: &str) -> Result<Vec<String>, Error> {
    let prefix = user_prefix(user);
    let keys = backend.list(&prefix)?;
    let mut timestamps: Vec<String> = keys
        .iter()
        .filter_map(|k| {
            k.strip_prefix(&prefix)
                .and_then(|rest| rest.split('/').next())
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .collect();
    timestamps.sort();
    timestamps.dedup();
    timestamps.reverse();
    Ok(timestamps)
}

fn prune(user: &str, backend: &dyn BackupBackend, keep: usize) -> Result<usize, Error> {
    let timestamps = list_backups(backend, user)?; // newest first
    if timestamps.len() <= keep {
        return Ok(0);
    }
    let mut pruned = 0;
    for ts in &timestamps[keep..] {
        for file in BACKUP_FILES {
            backend.delete(&object_key(user, ts, file))?;
        }
        pruned += 1;
    }
    Ok(pruned)
}

/// Download a backup (the given timestamp, or the latest) into the user's vault dir.
/// Refuses to overwrite an existing local vault unless `force`. Returns the timestamp used.
pub fn restore_user(
    store: &VaultStore,
    user: &str,
    backend: &dyn BackupBackend,
    timestamp: Option<&str>,
    force: bool,
) -> Result<String, Error> {
    validate_user(user)?;
    let dir = store.user_dir(user);
    if dir.join(VAULT_FILE).exists() && !force {
        return Err(Error::VaultExists(user.to_string()));
    }
    let ts = match timestamp {
        Some(t) => t.to_string(),
        None => list_backups(backend, user)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::Backup(format!("no backups found for user '{user}'")))?,
    };
    std::fs::create_dir_all(&dir)?;
    // Harden the recreated dir to 0700, matching VaultStore::init (write_atomic
    // already sets each file to 0600).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    for file in BACKUP_FILES {
        let bytes = backend.get(&object_key(user, &ts, file))?;
        write_atomic(&dir.join(file), &bytes)?;
    }
    Ok(ts)
}

/// Result of backing up one user within a bulk backup.
pub struct UserBackupResult {
    pub user: String,
    pub result: Result<BackupSummary, Error>,
}

/// Back up every on-disk user under `timestamp`. Per-user failures are captured
/// (one bad vault does not abort the rest); only a failure to *list* users is
/// returned as `Err`. Used by the daemon's scheduled auto-backup.
pub fn backup_all_users(
    store: &VaultStore,
    backend: &dyn BackupBackend,
    timestamp: &str,
    keep: usize,
) -> Result<Vec<UserBackupResult>, Error> {
    let users = store.list_users()?;
    Ok(users
        .into_iter()
        .map(|user| {
            let result = backup_user(store, &user, backend, timestamp, keep);
            UserBackupResult { user, result }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// In-memory backend for deterministic tests.
    #[derive(Default)]
    struct FakeBackend {
        objects: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl BackupBackend for FakeBackend {
        fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), bytes.to_vec());
            Ok(())
        }
        fn get(&self, key: &str) -> Result<Vec<u8>, Error> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| Error::Backup(format!("missing key {key}")))
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>, Error> {
            Ok(self
                .objects
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
        fn delete(&self, key: &str) -> Result<(), Error> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
    }

    fn init_vault(root: &std::path::Path, user: &str) {
        use age::secrecy::SecretString;
        let store = VaultStore::new(root);
        store
            .init(user, &SecretString::new("master".into()), false)
            .unwrap();
    }

    #[test]
    fn backup_then_restore_roundtrip_unlocks() {
        use age::secrecy::SecretString;
        let src = tempfile::TempDir::new().unwrap();
        init_vault(src.path(), "alice");
        let src_store = VaultStore::new(src.path());
        let be = FakeBackend::default();

        backup_user(&src_store, "alice", &be, "2026-07-07T10-00-00Z", 30).unwrap();

        // Restore into a fresh root and confirm the vault unlocks with the master password.
        let dst = tempfile::TempDir::new().unwrap();
        let dst_store = VaultStore::new(dst.path());
        let ts = restore_user(&dst_store, "alice", &be, None, false).unwrap();
        assert_eq!(ts, "2026-07-07T10-00-00Z");
        assert!(dst_store
            .unlock("alice", &SecretString::new("master".into()))
            .is_ok());
    }

    #[test]
    fn retention_keeps_newest_n() {
        let src = tempfile::TempDir::new().unwrap();
        init_vault(src.path(), "alice");
        let store = VaultStore::new(src.path());
        let be = FakeBackend::default();

        for ts in [
            "2026-07-01T00-00-00Z",
            "2026-07-02T00-00-00Z",
            "2026-07-03T00-00-00Z",
        ] {
            backup_user(&store, "alice", &be, ts, 2).unwrap();
        }
        let remaining = list_backups(&be, "alice").unwrap();
        assert_eq!(
            remaining,
            vec!["2026-07-03T00-00-00Z", "2026-07-02T00-00-00Z"]
        );
    }

    #[test]
    fn restore_refuses_clobber_without_force() {
        let root = tempfile::TempDir::new().unwrap();
        init_vault(root.path(), "alice");
        let store = VaultStore::new(root.path());
        let be = FakeBackend::default();
        backup_user(&store, "alice", &be, "2026-07-07T10-00-00Z", 30).unwrap();

        // vault already exists locally → refuse
        assert!(matches!(
            restore_user(&store, "alice", &be, None, false),
            Err(Error::VaultExists(_))
        ));
        // with force → ok
        assert!(restore_user(&store, "alice", &be, None, true).is_ok());
    }

    #[test]
    fn list_newest_first_and_missing_errors() {
        let root = tempfile::TempDir::new().unwrap();
        init_vault(root.path(), "alice");
        let store = VaultStore::new(root.path());
        let be = FakeBackend::default();
        backup_user(&store, "alice", &be, "2026-07-01T00-00-00Z", 30).unwrap();
        backup_user(&store, "alice", &be, "2026-07-05T00-00-00Z", 30).unwrap();
        assert_eq!(
            list_backups(&be, "alice").unwrap()[0],
            "2026-07-05T00-00-00Z"
        );

        // restoring an unknown timestamp fails at get()
        let dst = tempfile::TempDir::new().unwrap();
        let dst_store = VaultStore::new(dst.path());
        assert!(restore_user(&dst_store, "alice", &be, Some("nope"), false).is_err());
    }

    #[test]
    fn keep_zero_retains_current_backup() {
        let root = tempfile::TempDir::new().unwrap();
        init_vault(root.path(), "alice");
        let store = VaultStore::new(root.path());
        let be = FakeBackend::default();
        backup_user(&store, "alice", &be, "2026-07-07T10-00-00Z", 0).unwrap();
        // keep=0 is clamped to 1: the just-uploaded backup survives.
        assert_eq!(
            list_backups(&be, "alice").unwrap(),
            vec!["2026-07-07T10-00-00Z"]
        );
    }

    #[test]
    fn backup_all_users_backs_up_every_user() {
        let root = tempfile::TempDir::new().unwrap();
        init_vault(root.path(), "alice");
        init_vault(root.path(), "bob");
        let store = VaultStore::new(root.path());
        let be = FakeBackend::default();
        let results = backup_all_users(&store, &be, "2026-07-07T10-00-00Z", 30).unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|r| r.result.is_ok()));
        let mut users: Vec<&str> = results.iter().map(|r| r.user.as_str()).collect();
        users.sort();
        assert_eq!(users, vec!["alice", "bob"]);
        assert_eq!(list_backups(&be, "alice").unwrap().len(), 1);
        assert_eq!(list_backups(&be, "bob").unwrap().len(), 1);
    }

    #[test]
    fn invalid_user_rejected() {
        let root = tempfile::TempDir::new().unwrap();
        let store = VaultStore::new(root.path());
        let be = FakeBackend::default();
        assert!(matches!(
            backup_user(&store, "../evil", &be, "ts", 3),
            Err(Error::Backup(_))
        ));
        assert!(matches!(
            restore_user(&store, "a/b", &be, None, true),
            Err(Error::Backup(_))
        ));
    }
}
