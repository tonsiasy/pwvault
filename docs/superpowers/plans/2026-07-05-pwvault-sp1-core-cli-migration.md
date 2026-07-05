# pwvault SP1 — Core Library + Minimal CLI + Migration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a headless-first Rust `core` library + `pw` CLI that stores financial-account credentials in an age-encrypted vault (identity/recipient model) and migrates the existing `.pwdb` file into it.

**Architecture:** A new `pwvault/` Cargo workspace with two crates — `core` (pure logic: model, age crypto, vault store, TOTP, password gen, legacy migration; no UI/network deps) and `cli` (thin, stateless `pw` binary embedding `core`, prompting the master password per command). Each user has three files under `~/.config/pwvault/users/<name>/`: `identity.age` (X25519 identity, passphrase-encrypted), `recipients.txt` (public recipients), `vault.age` (JSON DB encrypted to those recipients).

**Tech Stack:** Rust 2021; `age` (X25519 + passphrase), `serde`/`serde_json`, `uuid`, `chrono`, `thiserror`, `zeroize`, `rand`, `totp-rs`; migration via RustCrypto (`pbkdf2`, `sha2`, `aes`, `ctr`, `aes-gcm`); CLI via `clap`, `rpassword`, `anyhow`; tests via `tempfile`, `assert_cmd`, `predicates`.

**Spec:** `docs/superpowers/specs/2026-07-05-pwvault-core-cli-migration-design.md`

---

## File Structure

```
pwvault/
├── Cargo.toml                 # [workspace] members = ["core", "cli"]
├── core/
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs             # module wiring + re-exports
│       ├── error.rs           # Error (thiserror)
│       ├── model.rs           # Vault, Entry, Field, Category, FieldKind, SCHEMA_VERSION
│       ├── paths.rs           # config-dir resolution
│       ├── crypto.rs          # Identity, passphrase + recipient encrypt/decrypt
│       ├── vault.rs           # VaultStore, UnlockedVault (init/unlock/save/list_users)
│       ├── totp.rs            # RFC 6238 current-code generation
│       ├── password.rs        # CSPRNG password generation
│       └── migrate.rs         # legacy .pwdb decode + map to Vault
└── cli/
    ├── Cargo.toml
    └── src/
        ├── main.rs            # clap parse + dispatch
        ├── input.rs           # master-password prompt / --password-stdin
        └── output.rs          # plain + --json formatting helpers
```

Responsibilities are split so each file holds one concern and stays small. The existing Tauri crate at the repo root is **left untouched** in SP1.

---

## Task 0: Workspace scaffold + dependency pinning

**Files:**
- Create: `pwvault/Cargo.toml`, `pwvault/core/Cargo.toml`, `pwvault/core/src/lib.rs`, `pwvault/cli/Cargo.toml`, `pwvault/cli/src/main.rs`

- [ ] **Step 1: Create the workspace manifest**

`pwvault/Cargo.toml`:
```toml
[workspace]
resolver = "2"
members = ["core", "cli"]

[workspace.package]
edition = "2021"
license = "MIT"
```

- [ ] **Step 2: Create the core crate manifest**

`pwvault/core/Cargo.toml`:
```toml
[package]
name = "pwvault-core"
version = "0.1.0"
edition.workspace = true
license.workspace = true

[dependencies]
age = "0.10"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
uuid = { version = "1", features = ["v4", "serde"] }
chrono = { version = "0.4", features = ["serde"] }
thiserror = "1"
zeroize = "1"
rand = "0.8"
totp-rs = "5"
pbkdf2 = "0.12"
sha2 = "0.10"
aes = "0.8"
ctr = "0.9"
aes-gcm = "0.10"

[dev-dependencies]
tempfile = "3"
```

- [ ] **Step 3: Create the cli crate manifest**

`pwvault/cli/Cargo.toml`:
```toml
[package]
name = "pwvault-cli"
version = "0.1.0"
edition.workspace = true
license.workspace = true

[[bin]]
name = "pw"
path = "src/main.rs"

[dependencies]
pwvault-core = { path = "../core" }
age = "0.10"
clap = { version = "4", features = ["derive"] }
rpassword = "7"
anyhow = "1"
serde_json = "1"

[dev-dependencies]
assert_cmd = "2"
predicates = "3"
tempfile = "3"
```

- [ ] **Step 4: Create placeholder crate roots**

`pwvault/core/src/lib.rs`:
```rust
//! pwvault core library (SP1).
```

`pwvault/cli/src/main.rs`:
```rust
fn main() {
    println!("pw");
}
```

- [ ] **Step 5: Verify the workspace builds and dependency versions resolve**

Run: `cd pwvault && cargo build`
Expected: builds successfully. If `cargo` reports an incompatible version for any RustCrypto/`age` crate, run `cargo add <crate>` inside `pwvault/core` to let the resolver pick compatible patch versions (the `cipher`/`aead` trait-crate majors across `aes`, `ctr`, `aes-gcm` must agree). Record the resolved versions.

- [ ] **Step 6: Commit**

```bash
git add pwvault/
git commit -m "chore: scaffold pwvault workspace with core and cli crates"
```

---

## Task 1: Domain error type

**Files:**
- Create: `pwvault/core/src/error.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the failing test**

Append to `pwvault/core/src/error.rs`:
```rust
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid master password")]
    InvalidPassword,
    #[error("entry not found: {0}")]
    EntryNotFound(String),
    #[error("entry already exists: {0}")]
    EntryExists(String),
    #[error("vault not found for user: {0}")]
    VaultNotFound(String),
    #[error("vault already exists for user: {0}")]
    VaultExists(String),
    #[error("unsupported schema version: {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("corrupt data: {0}")]
    Corrupt(String),
    #[error("migration failed: {0}")]
    Migration(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Age(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_render() {
        assert_eq!(Error::InvalidPassword.to_string(), "invalid master password");
        assert_eq!(Error::EntryNotFound("gmail".into()).to_string(), "entry not found: gmail");
    }
}
```

- [ ] **Step 2: Wire the module and run the test to verify it fails then passes**

Set `pwvault/core/src/lib.rs`:
```rust
//! pwvault core library (SP1).
pub mod error;
pub use error::Error;
```

Run: `cd pwvault && cargo test -p pwvault-core error::`
Expected: compiles and PASSES (`error_messages_render`). If it fails to compile, fix imports before continuing.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/error.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add domain Error type"
```

---

## Task 2: Data model + serialization

**Files:**
- Create: `pwvault/core/src/model.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the failing test + model**

Create `pwvault/core/src/model.rs`:
```rust
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Bank,
    CreditCard,
    Brokerage,
    Login,
    Crypto,
    Other,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Secret,
    AccountNumber,
    RoutingNumber,
    Iban,
    Swift,
    CardNumber,
    Cvv,
    Pin,
    Expiry,
    CardholderName,
    SecurityQuestion,
    Custom,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub label: String,
    pub value: String,
    pub kind: FieldKind,
    pub secret: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: Uuid,
    pub name: String,
    pub category: Category,
    pub institution: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
    pub tags: Vec<String>,
    pub totp_secret: Option<String>,
    pub fields: Vec<Field>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Entry {
    /// Create a minimal entry with generated id and `now` timestamps.
    pub fn new(name: impl Into<String>, category: Category) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            category,
            institution: None,
            url: None,
            username: None,
            password: None,
            notes: None,
            tags: Vec::new(),
            totp_secret: None,
            fields: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Vault {
    pub schema_version: u32,
    pub username: String,
    pub entries: Vec<Entry>,
}

impl Vault {
    pub fn new(username: impl Into<String>) -> Self {
        Self { schema_version: SCHEMA_VERSION, username: username.into(), entries: Vec::new() }
    }

    /// Serialize to JSON bytes (the plaintext that gets age-encrypted).
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(self).map_err(|e| Error::Corrupt(e.to_string()))
    }

    /// Deserialize from JSON bytes, rejecting unknown future schema versions.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let vault: Vault = serde_json::from_slice(bytes).map_err(|e| Error::Corrupt(e.to_string()))?;
        if vault.schema_version > SCHEMA_VERSION {
            return Err(Error::UnsupportedSchemaVersion(vault.schema_version));
        }
        Ok(vault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip_preserves_vault() {
        let mut vault = Vault::new("wangtong");
        vault.entries.push(Entry::new("gmail", Category::Login));
        let bytes = vault.to_json().unwrap();
        let back = Vault::from_json(&bytes).unwrap();
        assert_eq!(vault, back);
    }

    #[test]
    fn future_schema_version_is_rejected() {
        let json = br#"{"schema_version":999,"username":"x","entries":[]}"#;
        assert!(matches!(Vault::from_json(json), Err(Error::UnsupportedSchemaVersion(999))));
    }
}
```

- [ ] **Step 2: Wire the module**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod model;
```

- [ ] **Step 3: Run tests**

Run: `cd pwvault && cargo test -p pwvault-core model::`
Expected: both tests PASS.

- [ ] **Step 4: Commit**

```bash
git add pwvault/core/src/model.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add financial-account data model with versioned JSON"
```

---

## Task 3: Vault entry operations (add/get/remove)

**Files:**
- Modify: `pwvault/core/src/model.rs`

- [ ] **Step 1: Write the failing test**

Add these methods inside `impl Vault` in `pwvault/core/src/model.rs`:
```rust
    /// Add an entry; rejects a duplicate name.
    pub fn add(&mut self, entry: Entry) -> Result<(), Error> {
        if self.entries.iter().any(|e| e.name == entry.name) {
            return Err(Error::EntryExists(entry.name));
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Remove an entry by name; errors if absent.
    pub fn remove(&mut self, name: &str) -> Result<(), Error> {
        let before = self.entries.len();
        self.entries.retain(|e| e.name != name);
        if self.entries.len() == before {
            return Err(Error::EntryNotFound(name.to_string()));
        }
        Ok(())
    }

    pub fn names(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.name.as_str()).collect()
    }
```

Add to the `tests` module in the same file:
```rust
    #[test]
    fn add_get_remove_entries() {
        let mut v = Vault::new("u");
        v.add(Entry::new("gmail", Category::Login)).unwrap();
        assert!(v.get("gmail").is_some());
        assert_eq!(v.names(), vec!["gmail"]);
        v.remove("gmail").unwrap();
        assert!(v.get("gmail").is_none());
    }

    #[test]
    fn duplicate_name_rejected() {
        let mut v = Vault::new("u");
        v.add(Entry::new("bank", Category::Bank)).unwrap();
        assert!(matches!(v.add(Entry::new("bank", Category::Bank)), Err(Error::EntryExists(_))));
    }

    #[test]
    fn remove_missing_errors() {
        let mut v = Vault::new("u");
        assert!(matches!(v.remove("nope"), Err(Error::EntryNotFound(_))));
    }
```

- [ ] **Step 2: Run tests**

Run: `cd pwvault && cargo test -p pwvault-core model::`
Expected: all five model tests PASS.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/model.rs
git commit -m "feat(core): add vault entry add/get/remove operations"
```

---

## Task 4: Config-path resolution

**Files:**
- Create: `pwvault/core/src/paths.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the failing test + implementation**

Create `pwvault/core/src/paths.rs`:
```rust
use std::path::PathBuf;

use crate::error::Error;

/// Default root: `$PWVAULT_HOME` if set, else `$HOME/.config/pwvault`
/// (or `%APPDATA%\pwvault` on Windows).
pub fn default_root() -> Result<PathBuf, Error> {
    if let Ok(dir) = std::env::var("PWVAULT_HOME") {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var("APPDATA")
            .map_err(|_| Error::Corrupt("APPDATA not set".into()))?;
        Ok([&appdata, "pwvault"].iter().collect())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let home = std::env::var("HOME").map_err(|_| Error::Corrupt("HOME not set".into()))?;
        Ok([&home, ".config", "pwvault"].iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_pwvault_home_override() {
        std::env::set_var("PWVAULT_HOME", "/tmp/pwvault-test-root");
        assert_eq!(default_root().unwrap(), PathBuf::from("/tmp/pwvault-test-root"));
        std::env::remove_var("PWVAULT_HOME");
    }
}
```

- [ ] **Step 2: Wire + run**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod paths;
```

Run: `cd pwvault && cargo test -p pwvault-core paths::`
Expected: PASS.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/paths.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add config-path resolution with PWVAULT_HOME override"
```

---

## Task 5: Identity + passphrase-encrypted identity file

**Files:**
- Create: `pwvault/core/src/crypto.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the identity + passphrase functions**

Create `pwvault/core/src/crypto.rs`:
```rust
use std::io::{Read, Write};
use std::str::FromStr;

use age::secrecy::{ExposeSecret, SecretString};

use crate::error::Error;

/// Wrapper around an age X25519 identity (secret key).
pub struct Identity(pub(crate) age::x25519::Identity);

impl Identity {
    pub fn generate() -> Self {
        Self(age::x25519::Identity::generate())
    }

    pub fn recipient(&self) -> age::x25519::Recipient {
        self.0.to_public()
    }

    /// Public recipient string, e.g. `age1...`.
    pub fn recipient_string(&self) -> String {
        self.recipient().to_string()
    }

    pub fn from_secret_str(s: &str) -> Result<Self, Error> {
        age::x25519::Identity::from_str(s)
            .map(Self)
            .map_err(|e| Error::Corrupt(format!("invalid identity: {e}")))
    }
}

/// Encrypt the identity secret key under a passphrase (age scrypt mode) → `identity.age` bytes.
pub fn encrypt_identity(id: &Identity, passphrase: &SecretString) -> Result<Vec<u8>, Error> {
    let secret = id.0.to_string(); // SecretString "AGE-SECRET-KEY-1..."
    let encryptor = age::Encryptor::with_user_passphrase(passphrase.clone());
    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out).map_err(|e| Error::Age(e.to_string()))?;
    writer
        .write_all(secret.expose_secret().as_bytes())
        .map_err(|e| Error::Age(e.to_string()))?;
    writer.finish().map_err(|e| Error::Age(e.to_string()))?;
    Ok(out)
}

/// Decrypt `identity.age` bytes with a passphrase. Wrong passphrase → `InvalidPassword`.
pub fn decrypt_identity(bytes: &[u8], passphrase: &SecretString) -> Result<Identity, Error> {
    let decryptor = age::Decryptor::new(bytes).map_err(|e| Error::Age(e.to_string()))?;
    let d = match decryptor {
        age::Decryptor::Passphrase(d) => d,
        _ => return Err(Error::Corrupt("expected passphrase-encrypted identity".into())),
    };
    let mut reader = d.decrypt(passphrase, None).map_err(|_| Error::InvalidPassword)?;
    let mut s = String::new();
    reader.read_to_string(&mut s).map_err(|e| Error::Age(e.to_string()))?;
    Identity::from_secret_str(s.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(s: &str) -> SecretString {
        SecretString::new(s.to_string())
    }

    #[test]
    fn identity_passphrase_roundtrip() {
        let id = Identity::generate();
        let pub_before = id.recipient_string();
        let bytes = encrypt_identity(&id, &pass("hunter2")).unwrap();
        let back = decrypt_identity(&bytes, &pass("hunter2")).unwrap();
        assert_eq!(pub_before, back.recipient_string());
    }

    #[test]
    fn wrong_passphrase_fails() {
        let id = Identity::generate();
        let bytes = encrypt_identity(&id, &pass("right")).unwrap();
        assert!(matches!(decrypt_identity(&bytes, &pass("wrong")), Err(Error::InvalidPassword)));
    }
}
```

- [ ] **Step 2: Wire + run**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod crypto;
```

Run: `cd pwvault && cargo test -p pwvault-core crypto::`
Expected: both PASS.
**If it fails to compile at `Encryptor::with_user_passphrase`**, check the pinned `age` version's signature on the type; the call is infallible in 0.10 (returns `Encryptor`). Adjust only if your resolved version differs.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/crypto.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add identity generation and passphrase-encrypted identity file"
```

---

## Task 6: Recipient encryption/decryption (vault body + recovery)

**Files:**
- Modify: `pwvault/core/src/crypto.rs`

- [ ] **Step 1: Write the recipient functions**

Add to `pwvault/core/src/crypto.rs`:
```rust
/// Encrypt plaintext to one or more X25519 recipients → `vault.age` bytes.
pub fn encrypt_to_recipients(
    plaintext: &[u8],
    recipients: &[age::x25519::Recipient],
) -> Result<Vec<u8>, Error> {
    let boxed: Vec<Box<dyn age::Recipient + Send>> = recipients
        .iter()
        .cloned()
        .map(|r| Box::new(r) as Box<dyn age::Recipient + Send>)
        .collect();

    // NOTE: in age 0.10 `with_recipients` returns `Option<Encryptor>` (None when the
    // recipients list is empty). If your resolved patch returns `Result`, replace
    // `.ok_or_else(...)` with `.map_err(|e| Error::Age(e.to_string()))?`. Run the test to confirm.
    let encryptor = age::Encryptor::with_recipients(boxed)
        .ok_or_else(|| Error::Age("no recipients".into()))?;

    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out).map_err(|e| Error::Age(e.to_string()))?;
    writer.write_all(plaintext).map_err(|e| Error::Age(e.to_string()))?;
    writer.finish().map_err(|e| Error::Age(e.to_string()))?;
    Ok(out)
}

/// Decrypt `vault.age` bytes with an identity. Failure (wrong identity) → `InvalidPassword`.
pub fn decrypt_with_identity(bytes: &[u8], id: &Identity) -> Result<Vec<u8>, Error> {
    let decryptor = age::Decryptor::new(bytes).map_err(|e| Error::Age(e.to_string()))?;
    let d = match decryptor {
        age::Decryptor::Recipients(d) => d,
        _ => return Err(Error::Corrupt("expected recipients-encrypted vault".into())),
    };
    let mut reader = d
        .decrypt(std::iter::once(&id.0 as &dyn age::Identity))
        .map_err(|_| Error::InvalidPassword)?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(|e| Error::Age(e.to_string()))?;
    Ok(out)
}

/// Parse a recipient public string (`age1...`).
pub fn parse_recipient(s: &str) -> Result<age::x25519::Recipient, Error> {
    age::x25519::Recipient::from_str(s.trim()).map_err(|e| Error::Corrupt(format!("bad recipient: {e}")))
}
```

Add to the `tests` module in `crypto.rs`:
```rust
    #[test]
    fn recipients_roundtrip_with_primary() {
        let id = Identity::generate();
        let ct = encrypt_to_recipients(b"top secret", &[id.recipient()]).unwrap();
        let pt = decrypt_with_identity(&ct, &id).unwrap();
        assert_eq!(pt, b"top secret");
    }

    #[test]
    fn recovery_recipient_can_also_decrypt() {
        let primary = Identity::generate();
        let recovery = Identity::generate();
        let ct = encrypt_to_recipients(b"top secret", &[primary.recipient(), recovery.recipient()]).unwrap();
        // Either identity decrypts.
        assert_eq!(decrypt_with_identity(&ct, &primary).unwrap(), b"top secret");
        assert_eq!(decrypt_with_identity(&ct, &recovery).unwrap(), b"top secret");
    }

    #[test]
    fn recipient_string_roundtrips() {
        let id = Identity::generate();
        let s = id.recipient_string();
        let r = parse_recipient(&s).unwrap();
        // Encrypt to the parsed recipient and decrypt with the identity.
        let ct = encrypt_to_recipients(b"x", &[r]).unwrap();
        assert_eq!(decrypt_with_identity(&ct, &id).unwrap(), b"x");
    }
```

- [ ] **Step 2: Run tests**

Run: `cd pwvault && cargo test -p pwvault-core crypto::`
Expected: all five crypto tests PASS. If the `with_recipients` return type note applies, fix that one line and re-run.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/crypto.rs
git commit -m "feat(core): add recipient encryption with recovery-recipient support"
```

---

## Task 7: VaultStore — init, unlock, save

**Files:**
- Create: `pwvault/core/src/vault.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the failing test + implementation**

Create `pwvault/core/src/vault.rs`:
```rust
use std::fs;
use std::path::{Path, PathBuf};

use age::secrecy::SecretString;

use crate::crypto::{self, Identity};
use crate::error::Error;
use crate::model::Vault;

const IDENTITY_FILE: &str = "identity.age";
const RECIPIENTS_FILE: &str = "recipients.txt";
const VAULT_FILE: &str = "vault.age";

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

    fn user_dir(&self, user: &str) -> PathBuf {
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

        Ok(UnlockedVault { vault, identity, recipients })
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
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let dir = path.parent().ok_or_else(|| Error::Corrupt("no parent dir".into()))?;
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
        unlocked.vault.add(Entry::new("gmail", Category::Login)).unwrap();
        store.save("wangtong", &unlocked).unwrap();

        let reloaded = store.unlock("wangtong", &pass("master")).unwrap();
        assert!(reloaded.vault.get("gmail").is_some());
    }

    #[test]
    fn wrong_master_password_rejected() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        store.init("u", &pass("right"), false).unwrap();
        assert!(matches!(store.unlock("u", &pass("wrong")), Err(Error::InvalidPassword)));
    }

    #[test]
    fn recovery_identity_can_unlock() {
        let tmp = TempDir::new().unwrap();
        let store = VaultStore::new(tmp.path());
        let recovery = store.init("u", &pass("master"), true).unwrap().unwrap();

        // Simulate losing the master password: rebuild identity file from the recovery key,
        // then confirm the recovery identity decrypts the vault body directly.
        let recovery_id = Identity::from_secret_str(
            age::secrecy::ExposeSecret::expose_secret(&recovery),
        )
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
        assert!(matches!(store.init("u", &pass("m"), false), Err(Error::VaultExists(_))));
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
```

- [ ] **Step 2: Wire + run**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod vault;
```

Run: `cd pwvault && cargo test -p pwvault-core vault::`
Expected: all five vault tests PASS.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/vault.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add VaultStore with init/unlock/save, recovery, atomic 0600 writes"
```

---

## Task 8: TOTP current-code generation

**Files:**
- Create: `pwvault/core/src/totp.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the failing test + implementation**

Create `pwvault/core/src/totp.rs`:
```rust
use totp_rs::{Algorithm, Secret, TOTP};

use crate::error::Error;

/// Generate the current 6-digit TOTP code (SHA1, 30s step) from a base32 secret.
pub fn current_code(base32_secret: &str) -> Result<String, Error> {
    let bytes = Secret::Encoded(base32_secret.to_string())
        .to_bytes()
        .map_err(|e| Error::Corrupt(format!("bad totp secret: {e:?}")))?;
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, bytes)
        .map_err(|e| Error::Corrupt(format!("bad totp params: {e}")))?;
    totp.generate_current()
        .map_err(|e| Error::Corrupt(format!("totp clock error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_six_digit_code() {
        // RFC 6238 test seed "12345678901234567890" in base32.
        let code = current_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn rejects_invalid_base32() {
        assert!(current_code("not valid base32!!!").is_err());
    }
}
```

- [ ] **Step 2: Wire + run**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod totp;
```

Run: `cd pwvault && cargo test -p pwvault-core totp::`
Expected: both PASS. If `TOTP::new`'s arity differs in your pinned `totp-rs`, adjust to the 5-arg `(algorithm, digits, skew, step, secret_bytes)` form documented for v5.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/totp.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add TOTP current-code generation"
```

---

## Task 9: Password generation

**Files:**
- Create: `pwvault/core/src/password.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the failing test + implementation**

Create `pwvault/core/src/password.rs`:
```rust
use rand::rngs::OsRng;
use rand::RngCore;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!#$%&*+-=?@^_";

/// Options for building the password alphabet.
pub struct GenOptions {
    pub length: usize,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self { length: 20, upper: true, digits: true, symbols: true }
    }
}

fn alphabet(opts: &GenOptions) -> Vec<u8> {
    let mut a = LOWER.to_vec();
    if opts.upper {
        a.extend_from_slice(UPPER);
    }
    if opts.digits {
        a.extend_from_slice(DIGITS);
    }
    if opts.symbols {
        a.extend_from_slice(SYMBOLS);
    }
    a
}

/// Generate a password using a CSPRNG with modulo-bias mitigation
/// (rejection sampling against the next power of two).
pub fn generate(opts: &GenOptions) -> String {
    let alphabet = alphabet(opts);
    let modulus = alphabet.len().next_power_of_two();
    let mut out = String::with_capacity(opts.length);
    let mut buf = [0u8; 1];
    while out.len() < opts.length {
        OsRng.fill_bytes(&mut buf);
        let idx = (buf[0] as usize) % modulus;
        if let Some(&c) = alphabet.get(idx) {
            out.push(c as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_length() {
        let pw = generate(&GenOptions { length: 32, ..Default::default() });
        assert_eq!(pw.chars().count(), 32);
    }

    #[test]
    fn lowercase_only_alphabet() {
        let opts = GenOptions { length: 200, upper: false, digits: false, symbols: false };
        let pw = generate(&opts);
        assert!(pw.bytes().all(|b| LOWER.contains(&b)));
    }

    #[test]
    fn digits_included_when_requested() {
        let opts = GenOptions { length: 500, upper: false, digits: true, symbols: false };
        let pw = generate(&opts);
        assert!(pw.bytes().all(|b| LOWER.contains(&b) || DIGITS.contains(&b)));
    }
}
```

- [ ] **Step 2: Wire + run**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod password;
```

Run: `cd pwvault && cargo test -p pwvault-core password::`
Expected: all three PASS.

- [ ] **Step 3: Commit**

```bash
git add pwvault/core/src/password.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add CSPRNG password generation with bias mitigation"
```

---

## Task 10: Legacy `.pwdb` migration + golden test

**Files:**
- Create: `pwvault/core/src/migrate.rs`
- Modify: `pwvault/core/src/lib.rs`

- [ ] **Step 1: Write the decoder + mapping**

Create `pwvault/core/src/migrate.rs`:
```rust
use std::collections::HashMap;

use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::Sha256;

use crate::error::Error;
use crate::model::{Category, Entry, Vault};

type Aes256Ctr = Ctr128BE<Aes256>;

const AAD_MESSAGE: &[u8] = b"Tauri PW Manager v0.0.1";
const PBKDF2_ITERS: u32 = 100_000;

#[derive(Deserialize)]
struct LegacyDb {
    username: String,
    credentials: HashMap<String, LegacyCred>,
}

#[derive(Deserialize)]
struct LegacyCred {
    username: String,
    password: String,
}

fn derive_master_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password, salt, PBKDF2_ITERS, &mut key);
    key
}

/// Decode + decrypt a legacy `.pwdb` blob into a new `Vault`.
/// `username`/`password` are the OLD master credentials.
pub fn migrate_legacy(bytes: &[u8], username: &str, password: &str) -> Result<Vault, Error> {
    // Layout: nonce(16) | wrapped_dek(32) | iv(12) | tag(16) | data(n)
    if bytes.len() < 16 + 32 + 12 + 16 {
        return Err(Error::Migration("legacy file too short".into()));
    }
    let nonce: [u8; 16] = bytes[0..16].try_into().unwrap();
    let wrapped_dek: [u8; 32] = bytes[16..48].try_into().unwrap();
    let blob = &bytes[48..];
    let iv: [u8; 12] = blob[0..12].try_into().unwrap();
    let tag = &blob[12..28];
    let data = &blob[28..];

    // Unwrap the DEK: AES-256-CTR (128-bit counter) with the PBKDF2 master key.
    let master_key = derive_master_key(password.as_bytes(), username.as_bytes());
    let mut dek = wrapped_dek;
    let mut ctr = Aes256Ctr::new((&master_key).into(), (&nonce).into());
    ctr.apply_keystream(&mut dek);

    // Decrypt the DB: AES-256-GCM. `aes-gcm` expects ciphertext with the tag appended.
    let mut msg = Vec::with_capacity(data.len() + tag.len());
    msg.extend_from_slice(data);
    msg.extend_from_slice(tag);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&dek));
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&iv), Payload { msg: &msg, aad: AAD_MESSAGE })
        .map_err(|_| Error::InvalidPassword)?;

    let legacy: LegacyDb =
        serde_json::from_slice(&plaintext).map_err(|e| Error::Migration(e.to_string()))?;

    let mut vault = Vault::new(&legacy.username);
    // Deterministic order for testability.
    let mut names: Vec<&String> = legacy.credentials.keys().collect();
    names.sort();
    for name in names {
        let cred = &legacy.credentials[name];
        let mut entry = Entry::new(name.clone(), Category::Login);
        entry.username = Some(cred.username.clone());
        entry.password = Some(cred.password.clone());
        vault.add(entry).map_err(|e| Error::Migration(e.to_string()))?;
    }
    Ok(vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reproduce the OLD encryption to synthesize a known-good `.pwdb` blob.
    fn build_legacy_blob(username: &str, password: &str, db_json: &[u8]) -> Vec<u8> {
        let master_key = derive_master_key(password.as_bytes(), username.as_bytes());
        // Fixed key material for determinism.
        let dek = [7u8; 32];
        let nonce = [3u8; 16];
        let iv = [5u8; 12];

        // Wrap the DEK with AES-256-CTR.
        let mut wrapped = dek;
        let mut ctr = Aes256Ctr::new((&master_key).into(), (&nonce).into());
        ctr.apply_keystream(&mut wrapped);

        // Encrypt the DB with AES-256-GCM → ciphertext || tag.
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&dek));
        let ct_and_tag = cipher
            .encrypt(Nonce::from_slice(&iv), Payload { msg: db_json, aad: AAD_MESSAGE })
            .unwrap();
        let (data, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);

        // Assemble: nonce | wrapped_dek | iv | tag | data
        let mut out = Vec::new();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&wrapped);
        out.extend_from_slice(&iv);
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn migrates_known_legacy_blob() {
        let db_json = br#"{"username":"wangtong","credentials":{"gmail":{"username":"me@gmail.com","password":"p1"},"bank":{"username":"acct","password":"p2"}}}"#;
        let blob = build_legacy_blob("wangtong", "master-pw", db_json);

        let vault = migrate_legacy(&blob, "wangtong", "master-pw").unwrap();

        assert_eq!(vault.username, "wangtong");
        assert_eq!(vault.entries.len(), 2);
        let gmail = vault.get("gmail").unwrap();
        assert_eq!(gmail.username.as_deref(), Some("me@gmail.com"));
        assert_eq!(gmail.password.as_deref(), Some("p1"));
        assert_eq!(gmail.category, Category::Login);
        let bank = vault.get("bank").unwrap();
        assert_eq!(bank.password.as_deref(), Some("p2"));
    }

    #[test]
    fn wrong_password_fails_authentication() {
        let db_json = br#"{"username":"u","credentials":{}}"#;
        let blob = build_legacy_blob("u", "right-pw", db_json);
        assert!(matches!(migrate_legacy(&blob, "u", "wrong-pw"), Err(Error::InvalidPassword)));
    }

    #[test]
    fn truncated_blob_errors() {
        assert!(matches!(migrate_legacy(&[0u8; 10], "u", "p"), Err(Error::Migration(_))));
    }
}
```

- [ ] **Step 2: Wire + run**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod migrate;
```

Run: `cd pwvault && cargo test -p pwvault-core migrate::`
Expected: all three PASS. The `migrates_known_legacy_blob` test is the golden test — if it fails, the decode path diverges from the legacy format; recheck byte offsets and the `data||tag` reassembly before touching anything else.

- [ ] **Step 3: Run the full core suite + commit**

Run: `cd pwvault && cargo test -p pwvault-core`
Expected: every core test PASSES.

```bash
git add pwvault/core/src/migrate.rs pwvault/core/src/lib.rs
git commit -m "feat(core): add legacy .pwdb migration with golden test"
```

---

## Task 11: CLI scaffolding — arg parsing + password input

**Files:**
- Create: `pwvault/cli/src/input.rs`, `pwvault/cli/src/output.rs`
- Modify: `pwvault/cli/src/main.rs`

- [ ] **Step 1: Write the CLI skeleton with clap**

Replace `pwvault/cli/src/main.rs`:
```rust
mod input;
mod output;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "pw", about = "pwvault — headless financial password manager")]
struct Cli {
    /// Read the master password from stdin instead of prompting.
    #[arg(long, global = true)]
    password_stdin: bool,

    /// User (vault) to operate on.
    #[arg(long, global = true)]
    user: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List local users.
    Users,
    /// Generate a password.
    Gen(GenArgs),
    /// Create a new vault for a user.
    Init { #[arg(long)] recovery: bool },
    /// Migrate an old .pwdb file into a new vault.
    Migrate { #[arg(long)] from: String, #[arg(long)] force: bool, #[arg(long)] recovery: bool },
    /// List entry names in a vault.
    List { #[arg(long)] json: bool },
    /// Add an entry.
    Add { name: String },
    /// Show an entry (or one field / its TOTP code).
    Get {
        name: String,
        #[arg(long)] field: Option<String>,
        #[arg(long)] totp: bool,
        #[arg(long)] show: bool,
        #[arg(long)] json: bool,
    },
    /// Remove an entry.
    Rm { name: String },
}

#[derive(clap::Args)]
struct GenArgs {
    #[arg(long, default_value_t = 20)]
    length: usize,
    #[arg(long)]
    no_upper: bool,
    #[arg(long)]
    no_digits: bool,
    #[arg(long)]
    symbols: bool,
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Gen(args) => {
            let opts = pwvault_core::password::GenOptions {
                length: args.length,
                upper: !args.no_upper,
                digits: !args.no_digits,
                symbols: args.symbols,
            };
            println!("{}", pwvault_core::password::generate(&opts));
            Ok(())
        }
        // Remaining arms are implemented in later tasks.
        _ => anyhow::bail!("not implemented yet"),
    }
}
```

`pwvault/cli/src/input.rs`:
```rust
use std::io::Read;

use age::secrecy::SecretString;

/// Obtain the master password: from stdin if `password_stdin`, else an interactive prompt.
pub fn master_password(password_stdin: bool, prompt: &str) -> anyhow::Result<SecretString> {
    let raw = if password_stdin {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s.trim_end_matches(['\n', '\r']).to_string()
    } else {
        rpassword::prompt_password(prompt)?
    };
    Ok(SecretString::new(raw))
}
```

`pwvault/cli/src/output.rs`:
```rust
/// Mask a secret value for display unless `show` is set.
pub fn mask(value: &str, show: bool) -> String {
    if show {
        value.to_string()
    } else {
        "••••••••".to_string()
    }
}
```

- [ ] **Step 2: Verify it builds and `gen` works**

Run: `cd pwvault && cargo run -p pwvault-cli -- gen --length 12`
Expected: prints a 12-character password.

- [ ] **Step 3: Commit**

```bash
git add pwvault/cli/src/
git commit -m "feat(cli): scaffold pw CLI with clap, password input, gen command"
```

---

## Task 12: CLI `init` and `users`

**Files:**
- Modify: `pwvault/cli/src/main.rs`

- [ ] **Step 1: Implement the arms**

In `pwvault/cli/src/main.rs`, add a helper and replace the `Users` / `Init` handling. Add near the top of `run` a resolver:
```rust
fn store() -> anyhow::Result<pwvault_core::vault::VaultStore> {
    Ok(pwvault_core::vault::VaultStore::open_default()?)
}

fn require_user(user: &Option<String>) -> anyhow::Result<String> {
    user.clone().ok_or_else(|| anyhow::anyhow!("--user is required for this command"))
}
```

Replace the `match cli.command` arms to add:
```rust
        Command::Users => {
            for u in store()?.list_users()? {
                println!("{u}");
            }
            Ok(())
        }
        Command::Init { recovery } => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "New master password: ")?;
            let recovery_secret = store()?.init(&user, &pass, recovery)?;
            println!("created vault for '{user}'");
            if let Some(secret) = recovery_secret {
                use age::secrecy::ExposeSecret;
                println!("\nRECOVERY KEY (store this offline — shown once):");
                println!("{}", secret.expose_secret());
            }
            Ok(())
        }
```

- [ ] **Step 2: Manual verification**

Run:
```bash
cd pwvault
export PWVAULT_HOME="$(mktemp -d)"
echo "master123" | cargo run -q -p pwvault-cli -- --user alice --password-stdin init --recovery
cargo run -q -p pwvault-cli -- users
```
Expected: prints `created vault for 'alice'` + a `RECOVERY KEY`, then `users` lists `alice`.

- [ ] **Step 3: Commit**

```bash
git add pwvault/cli/src/main.rs
git commit -m "feat(cli): add init and users commands"
```

---

## Task 13: CLI `migrate`

**Files:**
- Modify: `pwvault/cli/src/main.rs`

- [ ] **Step 1: Implement the arm**

Add to the `match`:
```rust
        Command::Migrate { from, force, recovery } => {
            let user = require_user(&cli.user)?;
            let store = store()?;
            if store.exists(&user) && !force {
                anyhow::bail!("vault already exists for '{user}' (use --force)");
            }
            let old_pass = input::master_password(cli.password_stdin, "OLD master password: ")?;
            let bytes = std::fs::read(&from)?;
            use age::secrecy::ExposeSecret;
            let migrated = pwvault_core::migrate::migrate_legacy(
                &bytes,
                &user,
                old_pass.expose_secret(),
            )?;

            // Prompt for the NEW master password and create the vault, then load the migrated entries.
            let new_pass = if cli.password_stdin {
                old_pass // in scripted mode, reuse the same stdin value
            } else {
                input::master_password(false, "NEW master password: ")?
            };
            let recovery_secret = store.init(&user, &new_pass, recovery)?;
            let mut unlocked = store.unlock(&user, &new_pass)?;
            for entry in migrated.entries {
                unlocked.vault.add(entry)?;
            }
            store.save(&user, &unlocked)?;

            println!("migrated {} entries into vault '{user}'", unlocked.vault.entries.len());
            if let Some(secret) = recovery_secret {
                println!("\nRECOVERY KEY (store this offline — shown once):");
                println!("{}", secret.expose_secret());
            }
            Ok(())
        }
```

- [ ] **Step 2: Manual verification against the real legacy file**

Run:
```bash
cd pwvault
export PWVAULT_HOME="$(mktemp -d)"
cargo run -q -p pwvault-cli -- --user wangtong migrate --from "$HOME/.config/tauri-pw-manager/wangtong.pwdb"
# enter the OLD master password, then a NEW one
cargo run -q -p pwvault-cli -- --user wangtong list
```
Expected: prints `migrated N entries`, and `list` shows the migrated entry names. The original `.pwdb` is untouched.

- [ ] **Step 3: Commit**

```bash
git add pwvault/cli/src/main.rs
git commit -m "feat(cli): add migrate command for legacy .pwdb import"
```

---

## Task 14: CLI `list`, `add`, `get`, `rm`

**Files:**
- Modify: `pwvault/cli/src/main.rs`

- [ ] **Step 1: Implement the arms**

Add to the `match`:
```rust
        Command::List { json } => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "Master password: ")?;
            let unlocked = store()?.unlock(&user, &pass)?;
            let names = unlocked.vault.names();
            if json {
                println!("{}", serde_json::to_string(&names)?);
            } else {
                for n in names {
                    println!("{n}");
                }
            }
            Ok(())
        }
        Command::Add { name } => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "Master password: ")?;
            let store = store()?;
            let mut unlocked = store.unlock(&user, &pass)?;
            let mut entry = pwvault_core::model::Entry::new(&name, pwvault_core::model::Category::Login);
            // Minimal SP1 UX: read username/password from stdin lines after the master password.
            entry.username = Some(prompt_line("Username: ")?);
            entry.password = Some(prompt_line("Password: ")?);
            unlocked.vault.add(entry)?;
            store.save(&user, &unlocked)?;
            println!("added '{name}'");
            Ok(())
        }
        Command::Get { name, field, totp, show, json } => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "Master password: ")?;
            let unlocked = store()?.unlock(&user, &pass)?;
            let entry = unlocked
                .vault
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("entry not found: {name}"))?;
            if totp {
                let secret = entry.totp_secret.as_deref()
                    .ok_or_else(|| anyhow::anyhow!("entry has no TOTP secret"))?;
                println!("{}", pwvault_core::totp::current_code(secret)?);
            } else if let Some(f) = field {
                let value = match f.as_str() {
                    "username" => entry.username.clone().unwrap_or_default(),
                    "password" => entry.password.clone().unwrap_or_default(),
                    other => entry.fields.iter().find(|x| x.label == other)
                        .map(|x| x.value.clone())
                        .ok_or_else(|| anyhow::anyhow!("no such field: {other}"))?,
                };
                println!("{value}");
            } else if json {
                println!("{}", serde_json::to_string(entry)?);
            } else {
                println!("name:     {}", entry.name);
                println!("category: {:?}", entry.category);
                if let Some(u) = &entry.username { println!("username: {u}"); }
                if let Some(p) = &entry.password { println!("password: {}", output::mask(p, show)); }
            }
            Ok(())
        }
        Command::Rm { name } => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "Master password: ")?;
            let store = store()?;
            let mut unlocked = store.unlock(&user, &pass)?;
            unlocked.vault.remove(&name)?;
            store.save(&user, &unlocked)?;
            println!("removed '{name}'");
            Ok(())
        }
```

Add this helper below `run`:
```rust
fn prompt_line(prompt: &str) -> anyhow::Result<String> {
    use std::io::Write;
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\n', '\r']).to_string())
}
```

Remove the `_ => anyhow::bail!("not implemented yet")` arm now that all commands are handled.

- [ ] **Step 2: Build**

Run: `cd pwvault && cargo build -p pwvault-cli`
Expected: builds with no unreachable/`not implemented` arm remaining.

- [ ] **Step 3: Commit**

```bash
git add pwvault/cli/src/main.rs
git commit -m "feat(cli): add list, add, get, rm commands"
```

---

## Task 15: End-to-end CLI integration test + coverage

**Files:**
- Create: `pwvault/cli/tests/e2e.rs`

- [ ] **Step 1: Write the integration test**

Create `pwvault/cli/tests/e2e.rs`:
```rust
use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn pw(home: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("pw").unwrap();
    cmd.env("PWVAULT_HOME", home);
    cmd
}

#[test]
fn init_then_users_lists_the_user() {
    let home = TempDir::new().unwrap();
    pw(home.path())
        .args(["--user", "alice", "--password-stdin", "init"])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("created vault for 'alice'"));

    pw(home.path())
        .args(["users"])
        .assert()
        .success()
        .stdout(predicate::str::contains("alice"));
}

#[test]
fn gen_produces_requested_length() {
    let home = TempDir::new().unwrap();
    pw(home.path())
        .args(["gen", "--length", "16"])
        .assert()
        .success()
        .stdout(predicate::function(|s: &str| s.trim().len() == 16));
}

#[test]
fn unlock_with_wrong_password_fails() {
    let home = TempDir::new().unwrap();
    pw(home.path())
        .args(["--user", "bob", "--password-stdin", "init"])
        .write_stdin("right\n")
        .assert()
        .success();

    pw(home.path())
        .args(["--user", "bob", "--password-stdin", "list"])
        .write_stdin("wrong\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid master password"));
}
```

- [ ] **Step 2: Run the integration tests**

Run: `cd pwvault && cargo test -p pwvault-cli`
Expected: all three e2e tests PASS.

- [ ] **Step 3: Run the whole workspace test suite**

Run: `cd pwvault && cargo test`
Expected: every test in `core` and `cli` PASSES.

- [ ] **Step 4: Measure coverage (optional but target ≥ 80% on core)**

Run: `cd pwvault && cargo llvm-cov -p pwvault-core --summary-only` (install with `cargo install cargo-llvm-cov` if missing).
Expected: line coverage on `pwvault-core` ≥ 80%. If below, add tests for the least-covered module before finishing.

- [ ] **Step 5: Commit**

```bash
git add pwvault/cli/tests/e2e.rs
git commit -m "test(cli): add end-to-end integration tests"
```

---

## Task 16: Documentation

**Files:**
- Create: `pwvault/README.md`

- [ ] **Step 1: Write the README**

Create `pwvault/README.md`:
```markdown
# pwvault (SP1)

Headless-first financial password manager — `core` library + `pw` CLI.

## Build

    cd pwvault && cargo build --release

The binary is `target/release/pw`.

## Usage

    pw --user <name> init [--recovery]
    pw --user <name> migrate --from ~/.config/tauri-pw-manager/<name>.pwdb [--recovery]
    pw --user <name> add <entry-name>
    pw --user <name> get <entry-name> [--field password --show | --totp | --json]
    pw --user <name> list [--json]
    pw --user <name> rm <entry-name>
    pw users
    pw gen [--length 24 --symbols --no-digits --no-upper]

Scripting: pass `--password-stdin` to read the master password from stdin.

## Storage

`~/.config/pwvault/users/<name>/` holds `identity.age` (passphrase-encrypted key),
`recipients.txt` (public recipients), and `vault.age` (encrypted database).
Override the root with `PWVAULT_HOME`.

## Roadmap

SP2 daemon · SP3 web UI · SP4 Raspberry Pi packaging · SP5 Cloudflare R2 backup/restore.
See `../docs/superpowers/specs/2026-07-05-pwvault-core-cli-migration-design.md`.
```

- [ ] **Step 2: Commit**

```bash
git add pwvault/README.md
git commit -m "docs(pwvault): add SP1 README"
```

---

## Self-Review Notes (for the implementer)

- **Spec coverage:** workspace+crates (T0), age identity/recipient format (T5–T7), `recipients.txt` (T7), flexible model + TOTP field (T2/T3), migration golden test (T10), CLI surface init/migrate/list/add/get/rm/gen/users (T11–T14), thiserror errors (T1), atomic 0600 writes (T7), stateless `--password-stdin` (T11), ≥80% coverage (T15). No OpenSSL anywhere.
- **Known API caveat:** `age::Encryptor::with_recipients` return type (`Option` vs `Result`) — handled inline in T6 Step 1; the test in the same task confirms which applies.
- **Deferred to later SPs:** persistent unlock/daemon, web, network, systemd, Pi packaging, R2 backup — intentionally out of scope.
- **Determinism:** migration sorts entries by name; golden test uses fixed key material. Entry `id`/timestamps are not asserted (non-deterministic by design).
