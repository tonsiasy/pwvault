use std::fs;
use std::path::{Path, PathBuf};

use age::secrecy::SecretString;

use crate::crypto::{self, Identity};
use crate::error::Error;
use crate::model::Vault;

pub(crate) const IDENTITY_FILE: &str = "identity.age";
pub(crate) const RECIPIENTS_FILE: &str = "recipients.txt";
pub(crate) const VAULT_FILE: &str = "vault.age";

/// Filesystem-backed store rooted at a config directory (e.g. `~/.config/pwvault`).
pub struct VaultStore {
    root: PathBuf,
}

/// A decrypted vault plus everything needed to re-encrypt it on save.
pub struct UnlockedVault {
    pub vault: Vault,
    identity: Identity,
    recipients: Vec<age::x25519::Recipient>,
}

impl VaultStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn open_default() -> Result<Self, Error> {
        Ok(Self::new(crate::paths::default_root()?))
    }

    pub(crate) fn user_dir(&self, user: &str) -> PathBuf {
        self.root.join("users").join(user)
    }

    pub fn exists(&self, user: &str) -> bool {
        self.user_dir(user).join(VAULT_FILE).exists()
    }

    pub fn list_users(&self) -> Result<Vec<String>, Error> {
        let users_dir = self.root.join("users");
        if !users_dir.exists() {
            return Ok(Vec::new());
        }
        let mut users = Vec::new();
        for entry in fs::read_dir(&users_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    users.push(name.to_string());
                }
            }
        }
        users.sort();
        Ok(users)
    }

    /// Permanently delete a user's vault directory (identity, recipients, vault).
    /// Destructive; used by `migrate --force` to replace an existing vault. Idempotent.
    pub fn remove_user(&self, user: &str) -> Result<(), Error> {
        let dir = self.user_dir(user);
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(())
    }

    /// Create a new user vault. If `recovery` is true, returns the recovery
    /// identity secret string (to be shown to the user exactly once).
    pub fn init(
        &self,
        user: &str,
        passphrase: &SecretString,
        recovery: bool,
    ) -> Result<Option<SecretString>, Error> {
        if self.exists(user) {
            return Err(Error::VaultExists(user.to_string()));
        }
        let dir = self.user_dir(user);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }

        let identity = Identity::generate();
        let mut recipients = vec![identity.recipient()];
        let mut recovery_secret = None;
        if recovery {
            let rec = Identity::generate();
            recipients.push(rec.recipient());
            recovery_secret = Some(rec.0.to_string());
        }

        // Write identity.age (passphrase-encrypted secret key).
        let id_bytes = crypto::encrypt_identity(&identity, passphrase)?;
        write_atomic(&dir.join(IDENTITY_FILE), &id_bytes)?;

        // Write recipients.txt (public, one per line).
        let recip_txt = recipients
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        write_atomic(&dir.join(RECIPIENTS_FILE), recip_txt.as_bytes())?;

        // Write empty vault.age.
        let vault = Vault::new(user);
        let ct = crypto::encrypt_to_recipients(&vault.to_json()?, &recipients)?;
        write_atomic(&dir.join(VAULT_FILE), &ct)?;

        Ok(recovery_secret)
    }

    /// Unlock a user's vault with the master passphrase.
    pub fn unlock(&self, user: &str, passphrase: &SecretString) -> Result<UnlockedVault, Error> {
        let dir = self.user_dir(user);
        if !dir.join(VAULT_FILE).exists() {
            return Err(Error::VaultNotFound(user.to_string()));
        }
        let id_bytes = fs::read(dir.join(IDENTITY_FILE))?;
        let identity = crypto::decrypt_identity(&id_bytes, passphrase)?;

        let recip_txt = fs::read_to_string(dir.join(RECIPIENTS_FILE))?;
        let recipients = recip_txt
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(crypto::parse_recipient)
            .collect::<Result<Vec<_>, _>>()?;

        let ct = fs::read(dir.join(VAULT_FILE))?;
        let json = crypto::decrypt_with_identity(&ct, &identity)?;
        let vault = Vault::from_json(&json)?;

        Ok(UnlockedVault {
            vault,
            identity,
            recipients,
        })
    }

    /// Re-encrypt and persist an unlocked vault.
    pub fn save(&self, user: &str, unlocked: &UnlockedVault) -> Result<(), Error> {
        let dir = self.user_dir(user);
        let ct = crypto::encrypt_to_recipients(&unlocked.vault.to_json()?, &unlocked.recipients)?;
        write_atomic(&dir.join(VAULT_FILE), &ct)?;
        Ok(())
    }
}

impl UnlockedVault {
    /// Verify the vault can still be decrypted with this identity (used in tests/restore).
    pub fn identity_recipient(&self) -> age::x25519::Recipient {
        self.identity.recipient()
    }
}

/// Write bytes atomically (temp file in same dir + rename) with `0600` perms on unix.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::Corrupt("no parent dir".into()))?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f")
    ));
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Entry};
    use tempfile::TempDir;

    fn pass(s: &str) -> SecretString {
        SecretString::new(s.to_string())
    }

    #[test]
    fn init_unlock_save_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        store.init("wangtong", &pass("master"), false).unwrap();

        let mut unlocked = store.unlock("wangtong", &pass("master")).unwrap();
        unlocked
            .vault
            .add(Entry::new("gmail", Category::Login))
            .unwrap();
        store.save("wangtong", &unlocked).unwrap();

        let reloaded = store.unlock("wangtong", &pass("master")).unwrap();
        assert!(reloaded.vault.get("gmail").is_some());
    }

    #[test]
    fn wrong_master_password_rejected() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        store.init("u", &pass("right"), false).unwrap();
        assert!(matches!(
            store.unlock("u", &pass("wrong")),
            Err(Error::InvalidPassword)
        ));
    }

    #[test]
    fn recovery_identity_can_unlock() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        let recovery = store.init("u", &pass("master"), true).unwrap().unwrap();

        let recovery_id =
            Identity::from_secret_str(age::secrecy::ExposeSecret::expose_secret(&recovery))
                .unwrap();
        let ct = std::fs::read(tmp.path().join("users").join("u").join(VAULT_FILE)).unwrap();
        let json = crypto::decrypt_with_identity(&ct, &recovery_id).unwrap();
        let vault = Vault::from_json(&json).unwrap();
        assert_eq!(vault.username, "u");
    }

    #[test]
    fn double_init_errors() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        store.init("u", &pass("m"), false).unwrap();
        assert!(matches!(
            store.init("u", &pass("m"), false),
            Err(Error::VaultExists(_))
        ));
    }

    #[test]
    fn remove_user_deletes_vault() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        store.init("u", &pass("m"), false).unwrap();
        assert!(store.exists("u"));
        store.remove_user("u").unwrap();
        assert!(!store.exists("u"));
        // Idempotent: removing a non-existent user is a no-op.
        store.remove_user("u").unwrap();
    }

    #[test]
    fn list_users_returns_sorted() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        store.init("bob", &pass("m"), false).unwrap();
        store.init("alice", &pass("m"), false).unwrap();
        assert_eq!(store.list_users().unwrap(), vec!["alice", "bob"]);
    }
}
