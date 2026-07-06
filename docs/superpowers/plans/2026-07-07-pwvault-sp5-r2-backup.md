# pwvault SP5 — Cloudflare R2 Backup/Restore Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add manual `pw backup` / `pw restore` that push/pull the age-encrypted vault files to/from Cloudflare R2, keeping the last N timestamped backups.

**Architecture:** `core::backup` defines a network-free `BackupBackend` trait plus orchestration (`backup_user`/`restore_user`/`list_backups`, deterministic via an injected timestamp). The CLI implements the trait over R2 with `object_store`, loads credentials from `~/.config/pwvault/backup.toml`, and wires the two commands. Core stays offline-pure; only the CLI gains the network dependency.

**Tech Stack:** Rust; `object_store` (aws feature) for R2, `toml` for config, `chrono` for timestamps; tests via an in-memory fake backend.

**Spec:** `docs/superpowers/specs/2026-07-07-pwvault-sp5-r2-backup-design.md`
**Builds on:** SP1 `pwvault-core` (`VaultStore`, `Error`) — independent of the SP2 daemon.

---

## File Structure

```
pwvault/
├── core/src/
│   ├── error.rs      # MODIFY: add Error::Backup(String)
│   ├── vault.rs      # MODIFY: pub(crate) user_dir / write_atomic / FILE consts
│   ├── backup.rs     # NEW: BackupBackend trait + backup_user/restore_user/list_backups
│   └── lib.rs        # MODIFY: pub mod backup
├── daemon/src/dispatch.rs   # MODIFY: proto_err arm for Error::Backup (keep match exhaustive)
└── cli/
    ├── Cargo.toml    # MODIFY: + object_store, toml, chrono
    └── src/
        ├── backup.rs # NEW: R2 config loader + R2Backend (object_store)
        └── main.rs   # MODIFY: backup / restore command arms
```

---

## Task 1: `core::backup` — trait + orchestration

**Files:**
- Modify: `pwvault/core/src/error.rs`, `pwvault/core/src/vault.rs`, `pwvault/core/src/lib.rs`, `pwvault/daemon/src/dispatch.rs`
- Create: `pwvault/core/src/backup.rs`

- [ ] **Step 1: Add the `Backup` error variant**

In `pwvault/core/src/error.rs`, add to the `Error` enum (after `Age`):
```rust
    #[error("backup error: {0}")]
    Backup(String),
```

- [ ] **Step 2: Keep the daemon's error mapping exhaustive**

In `pwvault/daemon/src/dispatch.rs`, in `proto_err`'s match over `pwvault_core::Error`, add an arm (alongside the others):
```rust
        E::Backup(_) => "backup",
```

- [ ] **Step 3: Expose vault internals to the backup module (same crate)**

In `pwvault/core/src/vault.rs`, change these three private items to `pub(crate)` (only the visibility changes):
```rust
pub(crate) const IDENTITY_FILE: &str = "identity.age";
pub(crate) const RECIPIENTS_FILE: &str = "recipients.txt";
pub(crate) const VAULT_FILE: &str = "vault.age";
```
```rust
    pub(crate) fn user_dir(&self, user: &str) -> PathBuf {
```
```rust
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
```

- [ ] **Step 4: Write the backup module with the trait, orchestration, and tests**

Create `pwvault/core/src/backup.rs`:
```rust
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

/// Upload the user's vault files under `timestamp`, then prune to the newest `keep`.
pub fn backup_user(
    store: &VaultStore,
    user: &str,
    backend: &dyn BackupBackend,
    timestamp: &str,
    keep: usize,
) -> Result<BackupSummary, Error> {
    let dir = store.user_dir(user);
    if !dir.join(VAULT_FILE).exists() {
        return Err(Error::VaultNotFound(user.to_string()));
    }
    for file in BACKUP_FILES {
        let bytes = std::fs::read(dir.join(file))?;
        backend.put(&object_key(user, timestamp, file), &bytes)?;
    }
    let pruned = prune(user, backend, keep)?;
    Ok(BackupSummary { timestamp: timestamp.to_string(), pruned })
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
    for file in BACKUP_FILES {
        let bytes = backend.get(&object_key(user, &ts, file))?;
        write_atomic(&dir.join(file), &bytes)?;
    }
    Ok(ts)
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
            self.objects.lock().unwrap().insert(key.to_string(), bytes.to_vec());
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
        store.init(user, &SecretString::new("master".into()), false).unwrap();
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
        assert!(dst_store.unlock("alice", &SecretString::new("master".into())).is_ok());
    }

    #[test]
    fn retention_keeps_newest_n() {
        let src = tempfile::TempDir::new().unwrap();
        init_vault(src.path(), "alice");
        let store = VaultStore::new(src.path());
        let be = FakeBackend::default();

        for ts in ["2026-07-01T00-00-00Z", "2026-07-02T00-00-00Z", "2026-07-03T00-00-00Z"] {
            backup_user(&store, "alice", &be, ts, 2).unwrap();
        }
        let remaining = list_backups(&be, "alice").unwrap();
        assert_eq!(remaining, vec!["2026-07-03T00-00-00Z", "2026-07-02T00-00-00Z"]);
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
        assert_eq!(list_backups(&be, "alice").unwrap()[0], "2026-07-05T00-00-00Z");

        // restoring an unknown timestamp fails at get()
        let dst = tempfile::TempDir::new().unwrap();
        let dst_store = VaultStore::new(dst.path());
        assert!(restore_user(&dst_store, "alice", &be, Some("nope"), false).is_err());
    }
}
```

- [ ] **Step 5: Wire the module**

Add to `pwvault/core/src/lib.rs`:
```rust
pub mod backup;
```

- [ ] **Step 6: Test + lint**

Run: `cd pwvault && cargo test -p pwvault-core backup:: && cargo test -p pwvaultd 2>&1 | grep "test result" | head -1`
Expected: 4 backup tests pass; the daemon still compiles/tests (the new `proto_err` arm keeps the match exhaustive). Kill stray daemons after.
Run: `cargo fmt -p pwvault-core -p pwvaultd && cargo clippy -p pwvault-core -p pwvaultd --all-targets -- -D warnings`
Expected: clean.

- [ ] **Step 7: Commit**

```bash
git add pwvault/core/src/backup.rs pwvault/core/src/error.rs pwvault/core/src/vault.rs pwvault/core/src/lib.rs pwvault/daemon/src/dispatch.rs
git commit -m "feat(core): add backup orchestration over an abstract BackupBackend"
```

---

## Task 2: CLI R2 backend + credential loader

**Files:**
- Modify: `pwvault/cli/Cargo.toml`
- Create: `pwvault/cli/src/backup.rs`
- Modify: `pwvault/cli/src/main.rs` (add `mod backup;`)

- [ ] **Step 1: Add dependencies**

Edit `pwvault/cli/Cargo.toml` `[dependencies]` to add:
```toml
object_store = { version = "0.11", features = ["aws"] }
toml = "0.8"
chrono = "0.4"
```
(Keep existing deps; `tokio` is already present.)

- [ ] **Step 2: Write the config loader + R2 backend**

Create `pwvault/cli/src/backup.rs`:
```rust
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
    let text = std::fs::read_to_string(&path).map_err(|_| {
        anyhow::anyhow!("no backup config at {} — create it with an [r2] section", path.display())
    })?;
    let mut cfg: Config = toml::from_str(&text)?;
    if let Ok(v) = std::env::var("PWVAULT_R2_ACCESS_KEY_ID") {
        cfg.r2.access_key_id = v;
    }
    if let Ok(v) = std::env::var("PWVAULT_R2_SECRET_ACCESS_KEY") {
        cfg.r2.secret_access_key = v;
    }
    Ok(cfg.r2)
}

/// R2 (S3-compatible) backend. Blocks on `object_store` async calls via a
/// current-thread runtime — the CLI is one-shot, so this is fine.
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
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        Ok(Self { store, rt })
    }
}

fn to_err(e: impl std::fmt::Display) -> Error {
    Error::Backup(e.to_string())
}

impl BackupBackend for R2Backend {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = ObjPath::from(key);
        let payload = bytes.to_vec();
        self.rt
            .block_on(async { self.store.put(&path, payload.into()).await })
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
        self.rt.block_on(async { self.store.delete(&path).await }).map(|_| ()).map_err(to_err)
    }
}
```
Add `futures = "0.3"` to `cli/Cargo.toml` if `object_store::list` returns a `Stream` needing `StreamExt` (it does in 0.11). **Adaptation note:** `object_store` 0.11 APIs — `put(&Path, PutPayload)` (a `Vec<u8>`/`Bytes` converts via `.into()`), `get(&Path) -> GetResult` with `.bytes().await`, `list(Some(&Path)) -> impl Stream<Item = Result<ObjectMeta>>`. If a signature differs in the resolved patch (e.g. `put_opts`, or `list` returning a `BoxStream`), adapt minimally and keep the four `BackupBackend` methods' behavior identical. If `with_virtual_hosted_style_request`/`with_endpoint` names differ, match the builder's actual method names.

- [ ] **Step 3: Wire + build**

Add `mod backup;` near the top of `pwvault/cli/src/main.rs` (with the other `mod` lines).

Run: `cd pwvault && cargo build -p pwvault-cli`
Expected: compiles. (`R2Backend`/`load_config` are unused until Task 3 — if clippy `-D warnings` flags dead code, add a narrow `#[allow(dead_code)]` with a "used in Task 3" comment; do not add a blanket allow.)
Run: `cargo clippy -p pwvault-cli --all-targets -- -D warnings` and `cargo fmt -p pwvault-cli`.

- [ ] **Step 4: Commit**

```bash
git add pwvault/cli/Cargo.toml pwvault/cli/src/backup.rs pwvault/cli/src/main.rs
git commit -m "feat(cli): add R2 (object_store) backup backend and config loader"
```

---

## Task 3: `pw backup` and `pw restore` commands

**Files:**
- Modify: `pwvault/cli/src/main.rs`

- [ ] **Step 1: Add the command variants**

In `pwvault/cli/src/main.rs`, add to the `Command` enum:
```rust
    /// Back up a user's vault to Cloudflare R2 (keeps the newest --keep backups).
    Backup {
        #[arg(long, default_value_t = 30)]
        keep: usize,
    },
    /// Restore a user's vault from Cloudflare R2.
    Restore {
        #[arg(long)]
        list: bool,
        #[arg(long)]
        timestamp: Option<String>,
        #[arg(long)]
        force: bool,
    },
```

- [ ] **Step 2: Add the arms**

Add to the `match cli.command`:
```rust
        Command::Backup { keep } => {
            let user = require_user(&cli.user)?;
            let store = store()?;
            let backend = backup::R2Backend::from_config()?;
            let ts = chrono::Utc::now().format("%Y-%m-%dT%H-%M-%SZ").to_string();
            let summary = pwvault_core::backup::backup_user(&store, &user, &backend, &ts, keep)?;
            println!("backed up '{user}' at {}", summary.timestamp);
            if summary.pruned > 0 {
                println!("pruned {} old backup(s), keeping {keep}", summary.pruned);
            }
            Ok(())
        }
        Command::Restore { list, timestamp, force } => {
            let user = require_user(&cli.user)?;
            let store = store()?;
            let backend = backup::R2Backend::from_config()?;
            if list {
                let timestamps = pwvault_core::backup::list_backups(&backend, &user)?;
                if timestamps.is_empty() {
                    println!("(no backups for '{user}')");
                }
                for t in timestamps {
                    println!("{t}");
                }
                return Ok(());
            }
            let ts = pwvault_core::backup::restore_user(&store, &user, &backend, timestamp.as_deref(), force)?;
            println!("restored '{user}' from {ts}");
            println!("unlock it with `pw --user {user} unlock` (or via the web UI) to verify");
            Ok(())
        }
```
Note: `require_user`, `store()` are existing CLI helpers. `Command::Restore`'s early `return Ok(())` for `--list` is fine inside the arm. If `chrono` isn't imported, use the fully-qualified `chrono::Utc` as shown.

- [ ] **Step 3: Build + lint + a scripting smoke (no real R2)**

Run: `cd pwvault && cargo build -p pwvault-cli && cargo clippy -p pwvault-cli --all-targets -- -D warnings && cargo fmt -p pwvault-cli`
Expected: clean; remove any Task-2 `#[allow(dead_code)]` now that the commands use `R2Backend`/`load_config`.

Run (no config present → clean error, not a panic):
```bash
PWVAULT_BACKUP_CONFIG=/nonexistent/backup.toml cargo run -q -p pwvault-cli -- --user x backup 2>&1 | head -1
```
Expected: an error line like `error: no backup config at /nonexistent/backup.toml — create it with an [r2] section` and a non-zero exit.

- [ ] **Step 4: Commit**

```bash
git add pwvault/cli/src/main.rs
git commit -m "feat(cli): add pw backup and pw restore commands"
```

---

## Task 4: Docs + final verification

**Files:**
- Modify: `pwvault/README.md`, `pwvault/DEPLOY.md`

- [ ] **Step 1: README backup section**

Append to `pwvault/README.md`:
```markdown
## Backup / restore (SP5)

Configure R2 credentials once in `~/.config/pwvault/backup.toml` (chmod 0600):

    [r2]
    account_id = "<cloudflare-account-id>"
    access_key_id = "<r2-token-access-key>"
    secret_access_key = "<r2-token-secret>"
    bucket = "pwvault-backup"

Use a **scoped R2 API token** limited to that bucket. Then:

    pw --user <name> backup [--keep 30]          # upload a timestamped backup, prune old ones
    pw --user <name> restore --list              # list available backups (newest first)
    pw --user <name> restore [--timestamp <ts>]  # download latest (or a specific) backup
    pw --user <name> restore --force             # overwrite an existing local vault

Only the age-encrypted files are uploaded — R2 never sees your master password or any
plaintext. The config holds R2 credentials only; keep it out of the vault directory.
```

- [ ] **Step 2: DEPLOY.md pointer**

Append a short note to `pwvault/DEPLOY.md` under a new `## Backups` heading:
```markdown
## Backups

`pw backup` / `pw restore` push the encrypted vault to Cloudflare R2. See the
"Backup / restore" section of README.md. On the Pi, put `backup.toml` at
`~/.config/pwvault/backup.toml` and run `pw --user <name> backup` (e.g. from cron
or a systemd timer — a scheduled/daemon-driven backup is a planned follow-up).
```

- [ ] **Step 3: Whole-workspace verification**

Run: `cd pwvault && cargo test && cargo clippy --all-targets -- -D warnings`
Expected: every crate passes; clippy clean. Kill stray daemons after.
Run: `cargo llvm-cov -p pwvault-core --summary-only 2>&1 | grep -E "backup.rs|TOTAL"`
Expected: `backup.rs` ≥ 80% line coverage.

- [ ] **Step 4: Commit**

```bash
git add pwvault/README.md pwvault/DEPLOY.md
git commit -m "docs: document R2 backup/restore (README + DEPLOY)"
```

---

## Self-Review Notes (for the implementer)

- **Spec coverage:** `BackupBackend` trait + orchestration with injected timestamp (T1), R2 `object_store` backend + `backup.toml` loader outside the vault (T2), `pw backup`/`restore --list/--timestamp/--force` (T3), docs + coverage (T4). Out-of-scope (daemon auto-backup, live CI R2) absent.
- **Core stays network-free:** the `object_store`/network dep is only in the CLI; `core::backup` is abstract over `BackupBackend` and fully tested with an in-memory fake.
- **Determinism:** the timestamp is generated in the CLI (`chrono::Utc::now`) and injected into `core::backup`, so core has no wall-clock dependency and the tests are deterministic.
- **Known adaptation point:** `object_store` 0.11 method shapes (`put`/`get`/`list` async signatures, `AmazonS3Builder` setters) — flagged in T2; the CLI backend is thin and the real R2 path is a documented manual smoke test (needs credentials), not CI.
- **Safety:** restore refuses to clobber an existing local vault without `--force` (tested); uploads are ciphertext only; `backup.toml` is credentials-only and lives outside `users/`.
- **Type consistency:** `BackupBackend::{put,get,list,delete}`, `backup_user/list_backups/restore_user`, and `BackupSummary{timestamp,pruned}` match across `core::backup`, the CLI `R2Backend`, and the command arms. `Error::Backup` added in core and mapped in the daemon's `proto_err`.
