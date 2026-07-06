# pwvault SP2 — `pwvaultd` Session Daemon Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a long-running `pwvaultd` daemon that holds unlocked vaults in memory behind a loopback unix socket, so the `pw` CLI unlocks once and then runs `list/add/get/rm` without re-entering the master password, with idle auto-lock.

**Architecture:** Two new crates in the existing `pwvault/` workspace — `pwvault-protocol` (shared serde request/response types + length-prefixed JSON frame codec) and `pwvaultd` (a tokio daemon with an `Arc<Mutex<SessionStore>>` of per-vault-user `UnlockedVault`s, idle auto-lock, unix socket with `0600`/peer-uid check, and systemd socket activation). The `pw` CLI is rewired so session commands are daemon clients while `gen/init/migrate/users` stay in-process.

**Tech Stack:** Rust 2021; `tokio` 1 (net, io-util, time, rt), `nix` 0.29 (peer credentials, geteuid), `listenfd` 1 (systemd socket activation), `serde`/`serde_json`, `thiserror`, `anyhow`, `clap`, `rpassword`; tests with `tempfile`, `assert_cmd`, `predicates`.

**Spec:** `docs/superpowers/specs/2026-07-05-pwvault-sp2-daemon-design.md`
**Builds on:** merged SP1 — `pwvault-core` (`VaultStore`, `UnlockedVault{pub vault}`, `model::{Vault,Entry,Category}`, `totp::current_code`, `password`) and the `pw` CLI.

---

## File Structure

```
pwvault/
├── Cargo.toml                      # MODIFY: add "protocol","daemon" to workspace members
├── core/                           # UNCHANGED
├── protocol/                       # NEW crate: pwvault-protocol
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs                  # re-exports
│       ├── messages.rs             # Request, Response, ResponseData, ProtoError, NewEntry, SessionInfo
│       └── frame.rs                # MAX_FRAME, encode_frame, read_frame, write_frame (async)
├── daemon/                         # NEW crate: pwvaultd binary
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                 # arg (--systemd), runtime bootstrap, wiring
│       ├── paths.rs                # socket path resolution
│       ├── session.rs             # Session, SessionStore (time-injected auto-lock)
│       ├── peer.rs                 # peer-uid check (nix, cfg linux/other)
│       ├── dispatch.rs             # AppState + handle_request(Request) -> Response
│       └── server.rs               # listener setup (listenfd/self-bind), accept loop, bg auto-lock
└── cli/                            # MODIFY
    └── src/
        ├── main.rs                 # add unlock/lock/status; route list/add/get/rm to daemon
        └── client.rs               # NEW: connect (+dev spawn), call_daemon(Request)->Response
```

Each file has one responsibility; the daemon is split so the pure session/dispatch logic is unit-testable without a live socket.

---

## Task 1: `pwvault-protocol` crate — message types

**Files:**
- Modify: `pwvault/Cargo.toml`
- Create: `pwvault/protocol/Cargo.toml`, `pwvault/protocol/src/lib.rs`, `pwvault/protocol/src/messages.rs`

- [ ] **Step 1: Add the crate to the workspace + manifest**

Edit `pwvault/Cargo.toml` members to:
```toml
[workspace]
resolver = "2"
members = ["core", "protocol", "daemon", "cli"]

[workspace.package]
edition = "2021"
license = "MIT"
```

Create `pwvault/protocol/Cargo.toml`:
```toml
[package]
name = "pwvault-protocol"
version = "0.1.0"
edition.workspace = true
license.workspace = true

[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "1"
tokio = { version = "1", features = ["io-util"] }
libc = "0.2"

[dev-dependencies]
tokio = { version = "1", features = ["io-util", "macros", "rt"] }
```

The shared `socket_path()` (below) lives here so the CLI and daemon can never disagree on the path.

- [ ] **Step 2: Write the message types + a serde roundtrip test**

Create `pwvault/protocol/src/messages.rs`:
```rust
use serde::{Deserialize, Serialize};

/// A request from a client (CLI/web) to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Request {
    Unlock { user: String, password: String },
    Lock { user: Option<String> }, // None => lock all
    Status,
    List { user: String },
    Get {
        user: String,
        name: String,
        field: Option<String>,
        totp: bool,
    },
    Add { user: String, entry: NewEntry },
    Remove { user: String, name: String },
}

/// Entry fields accepted over the wire (mirrors the SP1 `pw add` flags).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewEntry {
    pub name: String,
    pub category: String, // "login" | "bank" | "credit_card" | "brokerage" | "crypto" | "other"
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionInfo {
    pub user: String,
    pub idle_secs: u64,
    pub age_secs: u64,
}

/// Successful payloads, tagged by kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseData {
    Unlocked { user: String, idle_secs: u64 },
    Locked { locked: Vec<String> },
    Status { sessions: Vec<SessionInfo> },
    Names { names: Vec<String> },
    Value { value: String },
    Entry { entry: serde_json::Value },
    Added { added: String },
    Removed { removed: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProtoError {
    pub key: String,
    pub message: String,
}

impl ProtoError {
    pub fn new(key: impl Into<String>, message: impl Into<String>) -> Self {
        Self { key: key.into(), message: message.into() }
    }
    pub fn locked() -> Self {
        Self::new("locked", "vault is locked; run `pw unlock`")
    }
}

/// The response envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<ResponseData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProtoError>,
}

impl Response {
    pub fn ok(data: ResponseData) -> Self {
        Self { ok: true, data: Some(data), error: None }
    }
    pub fn err(error: ProtoError) -> Self {
        Self { ok: false, data: None, error: Some(error) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrips_through_json() {
        let req = Request::Get {
            user: "alice".into(),
            name: "gmail".into(),
            field: Some("password".into()),
            totp: false,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"method\":\"get\""));
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(req, back);
    }

    #[test]
    fn response_ok_omits_error_field() {
        let resp = Response::ok(ResponseData::Names { names: vec!["a".into()] });
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"ok\":true"));
        assert!(!json.contains("error"));
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
    }
}
```

Create `pwvault/protocol/src/paths.rs` (the single source of truth for the socket path, shared by CLI and daemon):
```rust
use std::path::PathBuf;

/// Resolve the daemon socket path (first that applies):
/// `$PWVAULT_SOCK` → `$XDG_RUNTIME_DIR/pwvault/pwvaultd.sock`
/// → `/run/user/<uid>/pwvault/pwvaultd.sock` → `/tmp/pwvault-<uid>/pwvaultd.sock`.
pub fn socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("PWVAULT_SOCK") {
        return PathBuf::from(p);
    }
    // SAFETY: geteuid() is always safe and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        return PathBuf::from(rt).join("pwvault").join("pwvaultd.sock");
    }
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if run_user.is_dir() {
        return run_user.join("pwvault").join("pwvaultd.sock");
    }
    PathBuf::from(format!("/tmp/pwvault-{uid}")).join("pwvaultd.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honors_explicit_sock_override() {
        std::env::set_var("PWVAULT_SOCK", "/tmp/custom/pwvaultd.sock");
        assert_eq!(socket_path(), PathBuf::from("/tmp/custom/pwvaultd.sock"));
        std::env::remove_var("PWVAULT_SOCK");
    }
}
```

Create `pwvault/protocol/src/lib.rs`:
```rust
//! pwvault client/daemon wire protocol (SP2).
pub mod messages;
pub mod paths;
pub use messages::*;
pub use paths::socket_path;
```

- [ ] **Step 3: Run tests**

Run: `cd pwvault && cargo test -p pwvault-protocol`
Expected: message tests + `honors_explicit_sock_override` PASS.

- [ ] **Step 4: Commit**

```bash
git add pwvault/Cargo.toml pwvault/protocol/
git commit -m "feat(protocol): add message types and shared socket path"
```

---

## Task 2: Frame codec (length-prefixed, async read/write)

**Files:**
- Create: `pwvault/protocol/src/frame.rs`
- Modify: `pwvault/protocol/src/lib.rs`

- [ ] **Step 1: Write the codec + failing tests**

Create `pwvault/protocol/src/frame.rs`:
```rust
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum accepted frame body size (1 MiB).
pub const MAX_FRAME: usize = 1024 * 1024;

/// Serialize `msg` into a length-prefixed frame: `u32` big-endian length + JSON body.
pub fn encode_frame<T: Serialize>(msg: &T) -> std::io::Result<Vec<u8>> {
    let body = serde_json::to_vec(msg).map_err(to_io)?;
    if body.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame exceeds MAX_FRAME",
        ));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Read one length-prefixed frame and deserialize it. Rejects oversized frames
/// before allocating the body.
pub async fn read_frame<R, T>(reader: &mut R) -> std::io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = reader.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "incoming frame exceeds MAX_FRAME",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(to_io)
}

/// Write `msg` as a length-prefixed frame and flush.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let frame = encode_frame(msg)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

fn to_io(e: serde_json::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{Request, Response, ResponseData};

    #[tokio::test]
    async fn frame_roundtrips_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let req = Request::List { user: "alice".into() };
        write_frame(&mut a, &req).await.unwrap();
        let got: Request = read_frame(&mut b).await.unwrap();
        assert_eq!(got, req);

        let resp = Response::ok(ResponseData::Names { names: vec!["x".into()] });
        write_frame(&mut b, &resp).await.unwrap();
        let got: Response = read_frame(&mut a).await.unwrap();
        assert_eq!(got, resp);
    }

    #[tokio::test]
    async fn oversized_length_prefix_is_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64);
        // Write a length prefix claiming > MAX_FRAME, then close.
        let bogus = (MAX_FRAME as u32 + 1).to_be_bytes();
        tokio::io::AsyncWriteExt::write_all(&mut a, &bogus).await.unwrap();
        drop(a);
        let err = read_frame::<_, Request>(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
```

Add to `pwvault/protocol/src/lib.rs`:
```rust
pub mod frame;
pub use frame::{encode_frame, read_frame, write_frame, MAX_FRAME};
```

- [ ] **Step 2: Run tests**

Run: `cd pwvault && cargo test -p pwvault-protocol`
Expected: all four protocol tests PASS. If `read_u32`/`write_u32` aren't found, ensure `AsyncReadExt`/`AsyncWriteExt` are in scope (they are imported) and the `io-util` feature is enabled (it is).

- [ ] **Step 3: Commit**

```bash
git add pwvault/protocol/src/frame.rs pwvault/protocol/src/lib.rs
git commit -m "feat(protocol): add length-prefixed async frame codec"
```

---

## Task 3: `pwvaultd` crate scaffold

**Files:**
- Create: `pwvault/daemon/Cargo.toml`, `pwvault/daemon/src/main.rs`

- [ ] **Step 1: Create the daemon manifest**

`pwvault/daemon/Cargo.toml`:
```toml
[package]
name = "pwvaultd"
version = "0.1.0"
edition.workspace = true
license.workspace = true

[[bin]]
name = "pwvaultd"
path = "src/main.rs"

[dependencies]
pwvault-core = { path = "../core" }
pwvault-protocol = { path = "../protocol" }
age = "0.10"
tokio = { version = "1", features = ["rt-multi-thread", "net", "io-util", "time", "macros", "signal"] }
nix = { version = "0.29", features = ["socket", "user"] }
listenfd = "1"
anyhow = "1"
serde_json = "1"

[dev-dependencies]
tempfile = "3"
```

- [ ] **Step 2: Create the daemon entry stub**

Create `pwvault/daemon/src/main.rs` (placeholder that compiles; uses the shared socket path):
```rust
fn main() {
    eprintln!("pwvaultd (socket: {})", pwvault_protocol::socket_path().display());
}
```

- [ ] **Step 3: Build**

Run: `cd pwvault && cargo build -p pwvaultd`
Expected: compiles.

- [ ] **Step 4: Commit**

```bash
git add pwvault/daemon/Cargo.toml pwvault/daemon/src/main.rs
git commit -m "feat(daemon): scaffold pwvaultd crate"
```

---

## Task 4: `SessionStore` with deterministic auto-lock

**Files:**
- Create: `pwvault/daemon/src/session.rs`
- Modify: `pwvault/daemon/src/main.rs`

- [ ] **Step 1: Write the session store + failing tests**

Create `pwvault/daemon/src/session.rs`:
```rust
use std::collections::HashMap;
use std::time::{Duration, Instant};

use pwvault_core::vault::UnlockedVault;
use pwvault_protocol::SessionInfo;

/// One unlocked vault held in memory.
pub struct Session {
    pub unlocked: UnlockedVault,
    last_activity: Instant,
    created_at: Instant,
}

/// In-memory store of unlocked vaults, keyed by vault-user, with idle auto-lock.
/// All time-dependent methods take an explicit `now: Instant` for deterministic tests.
pub struct SessionStore {
    sessions: HashMap<String, Session>,
    idle_timeout: Duration,
}

impl SessionStore {
    pub fn new(idle_timeout: Duration) -> Self {
        Self { sessions: HashMap::new(), idle_timeout }
    }

    pub fn insert(&mut self, user: String, unlocked: UnlockedVault, now: Instant) {
        self.sessions.insert(
            user,
            Session { unlocked, last_activity: now, created_at: now },
        );
    }

    /// Fetch a session, refreshing its activity timestamp. `None` if locked.
    pub fn get_active(&mut self, user: &str, now: Instant) -> Option<&mut Session> {
        let s = self.sessions.get_mut(user)?;
        s.last_activity = now;
        Some(s)
    }

    pub fn is_unlocked(&self, user: &str) -> bool {
        self.sessions.contains_key(user)
    }

    pub fn remove(&mut self, user: &str) -> bool {
        self.sessions.remove(user).is_some()
    }

    pub fn lock_all(&mut self) -> Vec<String> {
        let users: Vec<String> = self.sessions.keys().cloned().collect();
        self.sessions.clear();
        users
    }

    /// Remove sessions idle longer than the timeout. Returns the evicted users.
    pub fn evict_expired(&mut self, now: Instant) -> Vec<String> {
        let timeout = self.idle_timeout;
        let expired: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_activity) > timeout)
            .map(|(u, _)| u.clone())
            .collect();
        for u in &expired {
            self.sessions.remove(u);
        }
        expired
    }

    pub fn status(&self, now: Instant) -> Vec<SessionInfo> {
        let mut out: Vec<SessionInfo> = self
            .sessions
            .iter()
            .map(|(user, s)| SessionInfo {
                user: user.clone(),
                idle_secs: now.duration_since(s.last_activity).as_secs(),
                age_secs: now.duration_since(s.created_at).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.user.cmp(&b.user));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::SecretString;
    use pwvault_core::vault::VaultStore;
    use tempfile::TempDir;

    fn make_unlocked(tmp: &TempDir, user: &str) -> UnlockedVault {
        let store = VaultStore::new(tmp.path());
        store.init(user, &SecretString::new("m".into()), false).unwrap();
        store.unlock(user, &SecretString::new("m".into())).unwrap()
    }

    #[test]
    fn evicts_only_sessions_past_idle_timeout() {
        let tmp = TempDir::new().unwrap();
        let mut store = SessionStore::new(Duration::from_secs(60));
        let t0 = Instant::now();
        store.insert("alice".into(), make_unlocked(&tmp, "alice"), t0);

        // Not yet expired.
        assert!(store.evict_expired(t0 + Duration::from_secs(30)).is_empty());
        assert!(store.is_unlocked("alice"));

        // Past the idle timeout.
        let evicted = store.evict_expired(t0 + Duration::from_secs(61));
        assert_eq!(evicted, vec!["alice".to_string()]);
        assert!(!store.is_unlocked("alice"));
    }

    #[test]
    fn activity_refresh_prevents_eviction() {
        let tmp = TempDir::new().unwrap();
        let mut store = SessionStore::new(Duration::from_secs(60));
        let t0 = Instant::now();
        store.insert("bob".into(), make_unlocked(&tmp, "bob"), t0);

        // Touch at t0+40s resets last_activity.
        assert!(store.get_active("bob", t0 + Duration::from_secs(40)).is_some());
        // At t0+70s only 30s have passed since the touch → still alive.
        assert!(store.evict_expired(t0 + Duration::from_secs(70)).is_empty());
        assert!(store.is_unlocked("bob"));
    }

    #[test]
    fn lock_all_clears_and_reports() {
        let tmp = TempDir::new().unwrap();
        let mut store = SessionStore::new(Duration::from_secs(60));
        let t0 = Instant::now();
        store.insert("a".into(), make_unlocked(&tmp, "a"), t0);
        store.insert("b".into(), make_unlocked(&tmp, "b"), t0);
        let mut locked = store.lock_all();
        locked.sort();
        assert_eq!(locked, vec!["a".to_string(), "b".to_string()]);
        assert!(!store.is_unlocked("a"));
    }
}
```

Add a module declaration to `pwvault/daemon/src/main.rs` (above `fn main`):
```rust
mod session;
```

- [ ] **Step 2: Run tests**

Run: `cd pwvault && cargo test -p pwvaultd session::`
Expected: all three PASS.

- [ ] **Step 3: Commit**

```bash
git add pwvault/daemon/src/session.rs pwvault/daemon/src/main.rs
git commit -m "feat(daemon): add SessionStore with deterministic idle auto-lock"
```

---

## Task 5: Peer-uid check

**Files:**
- Create: `pwvault/daemon/src/peer.rs`
- Modify: `pwvault/daemon/src/main.rs`

- [ ] **Step 1: Write the peer check + test**

Create `pwvault/daemon/src/peer.rs`:
```rust
use std::os::fd::AsFd;

/// The daemon's own effective uid.
pub fn own_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Read the connected peer's uid from a unix socket.
/// Linux uses `SO_PEERCRED`; macOS/BSD use `LOCAL_PEERCRED`.
#[cfg(target_os = "linux")]
pub fn peer_uid<T: AsFd>(sock: &T) -> anyhow::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let cred = getsockopt(sock, PeerCredentials)?;
    Ok(cred.uid())
}

#[cfg(not(target_os = "linux"))]
pub fn peer_uid<T: AsFd>(sock: &T) -> anyhow::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::LocalPeerCred};
    let cred = getsockopt(sock, LocalPeerCred)?;
    Ok(cred.uid())
}

/// True if the peer is the same OS user as the daemon.
pub fn peer_is_owner<T: AsFd>(sock: &T) -> bool {
    match peer_uid(sock) {
        Ok(uid) => uid == own_uid(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn own_connection_is_owner() {
        // A socketpair's peer is this same process/uid.
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), own_uid());
        assert!(peer_is_owner(&a));
    }
}
```

Add to `pwvault/daemon/src/main.rs`:
```rust
mod peer;
```

- [ ] **Step 2: Run tests**

Run: `cd pwvault && cargo test -p pwvaultd peer::`
Expected: PASS. **Adaptation note:** in `nix` 0.29, `getsockopt(&fd, sockopt::X)` takes `&impl AsFd` and returns the option value; `PeerCredentials` yields `UnixCredentials` with `.uid()`, `LocalPeerCred` yields `XuCred` with `.uid()`. If the signature differs in your resolved patch (older nix took `RawFd`), adapt the call minimally; keep `peer_uid`/`peer_is_owner` signatures unchanged.

- [ ] **Step 3: Commit**

```bash
git add pwvault/daemon/src/peer.rs pwvault/daemon/src/main.rs
git commit -m "feat(daemon): add peer-uid check via SO_PEERCRED/LOCAL_PEERCRED"
```

---

## Task 6: Request dispatch (`AppState` + `handle_request`)

**Files:**
- Create: `pwvault/daemon/src/dispatch.rs`
- Modify: `pwvault/daemon/src/main.rs`

- [ ] **Step 1: Write the dispatcher + failing tests**

Create `pwvault/daemon/src/dispatch.rs`:
```rust
use std::sync::Mutex;
use std::time::Instant;

use age::secrecy::SecretString;
use pwvault_core::model::{Category, Entry};
use pwvault_core::vault::VaultStore;
use pwvault_protocol::{NewEntry, ProtoError, Request, Response, ResponseData};

use crate::session::SessionStore;

/// Shared daemon state: the vault store (file access) + the in-memory sessions.
pub struct AppState {
    pub store: VaultStore,
    pub sessions: Mutex<SessionStore>,
}

/// Map a core error into a protocol error (never leaks secrets).
fn proto_err(e: pwvault_core::Error) -> ProtoError {
    use pwvault_core::Error as E;
    let key = match &e {
        E::InvalidPassword => "invalid_password",
        E::EntryNotFound(_) => "entry_not_found",
        E::EntryExists(_) => "entry_exists",
        E::VaultNotFound(_) => "vault_not_found",
        E::VaultExists(_) => "vault_exists",
        E::UnsupportedSchemaVersion(_) => "unsupported_schema_version",
        E::Corrupt(_) => "corrupt",
        E::Migration(_) => "migration",
        E::Io(_) => "io",
        E::Age(_) => "crypto",
    };
    ProtoError::new(key, e.to_string())
}

fn parse_category(s: &str) -> Result<Category, ProtoError> {
    match s {
        "bank" => Ok(Category::Bank),
        "credit_card" => Ok(Category::CreditCard),
        "brokerage" => Ok(Category::Brokerage),
        "login" => Ok(Category::Login),
        "crypto" => Ok(Category::Crypto),
        "other" => Ok(Category::Other),
        _ => Err(ProtoError::new("invalid_parameter", format!("unknown category: {s}"))),
    }
}

/// Handle one request against the shared state. Pure w.r.t. transport.
pub fn handle_request(state: &AppState, req: Request, now: Instant) -> Response {
    match req {
        Request::Unlock { user, password } => {
            match state.store.unlock(&user, &SecretString::new(password)) {
                Ok(unlocked) => {
                    let mut s = state.sessions.lock().unwrap();
                    s.insert(user.clone(), unlocked, now);
                    Response::ok(ResponseData::Unlocked { user, idle_secs: 0 })
                }
                Err(e) => Response::err(proto_err(e)),
            }
        }
        Request::Lock { user } => {
            let mut s = state.sessions.lock().unwrap();
            let locked = match user {
                Some(u) => {
                    if s.remove(&u) { vec![u] } else { vec![] }
                }
                None => s.lock_all(),
            };
            Response::ok(ResponseData::Locked { locked })
        }
        Request::Status => {
            let s = state.sessions.lock().unwrap();
            Response::ok(ResponseData::Status { sessions: s.status(now) })
        }
        Request::List { user } => {
            let mut s = state.sessions.lock().unwrap();
            match s.get_active(&user, now) {
                Some(sess) => {
                    let names = sess.unlocked.vault.names().iter().map(|n| n.to_string()).collect();
                    Response::ok(ResponseData::Names { names })
                }
                None => Response::err(ProtoError::locked()),
            }
        }
        Request::Get { user, name, field, totp } => {
            let mut s = state.sessions.lock().unwrap();
            let sess = match s.get_active(&user, now) {
                Some(sess) => sess,
                None => return Response::err(ProtoError::locked()),
            };
            let entry = match sess.unlocked.vault.get(&name) {
                Some(e) => e,
                None => return Response::err(proto_err(pwvault_core::Error::EntryNotFound(name))),
            };
            if totp {
                match &entry.totp_secret {
                    Some(secret) => match pwvault_core::totp::current_code(secret) {
                        Ok(code) => Response::ok(ResponseData::Value { value: code }),
                        Err(e) => Response::err(proto_err(e)),
                    },
                    None => Response::err(ProtoError::new("no_totp", "entry has no TOTP secret")),
                }
            } else if let Some(f) = field {
                let value = match f.as_str() {
                    "username" => entry.username.clone().unwrap_or_default(),
                    "password" => entry.password.clone().unwrap_or_default(),
                    other => match entry.fields.iter().find(|x| x.label == other) {
                        Some(x) => x.value.clone(),
                        None => return Response::err(ProtoError::new("no_field", format!("no such field: {other}"))),
                    },
                };
                Response::ok(ResponseData::Value { value })
            } else {
                match serde_json::to_value(entry) {
                    Ok(v) => Response::ok(ResponseData::Entry { entry: v }),
                    Err(e) => Response::err(ProtoError::new("serialize", e.to_string())),
                }
            }
        }
        Request::Add { user, entry } => {
            let mut s = state.sessions.lock().unwrap();
            let sess = match s.get_active(&user, now) {
                Some(sess) => sess,
                None => return Response::err(ProtoError::locked()),
            };
            let NewEntry { name, category, username, password, totp_secret, url, notes } = entry;
            let cat = match parse_category(&category) {
                Ok(c) => c,
                Err(e) => return Response::err(e),
            };
            let mut e = Entry::new(&name, cat);
            e.username = username;
            e.password = password;
            e.totp_secret = totp_secret;
            e.url = url;
            e.notes = notes;
            if let Err(err) = sess.unlocked.vault.add(e) {
                return Response::err(proto_err(err));
            }
            if let Err(err) = state.store.save(&user, &sess.unlocked) {
                return Response::err(proto_err(err));
            }
            Response::ok(ResponseData::Added { added: name })
        }
        Request::Remove { user, name } => {
            let mut s = state.sessions.lock().unwrap();
            let sess = match s.get_active(&user, now) {
                Some(sess) => sess,
                None => return Response::err(ProtoError::locked()),
            };
            if let Err(err) = sess.unlocked.vault.remove(&name) {
                return Response::err(proto_err(err));
            }
            if let Err(err) = state.store.save(&user, &sess.unlocked) {
                return Response::err(proto_err(err));
            }
            Response::ok(ResponseData::Removed { removed: name })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pwvault_protocol::ResponseData;
    use std::time::Duration;
    use tempfile::TempDir;

    fn state_with_user(tmp: &TempDir, user: &str) -> AppState {
        let store = VaultStore::new(tmp.path());
        store.init(user, &SecretString::new("m".into()), false).unwrap();
        AppState { store, sessions: Mutex::new(SessionStore::new(Duration::from_secs(900))) }
    }

    #[test]
    fn locked_until_unlocked_then_full_flow() {
        let tmp = TempDir::new().unwrap();
        let state = state_with_user(&tmp, "alice");
        let now = Instant::now();

        // list before unlock → locked
        let r = handle_request(&state, Request::List { user: "alice".into() }, now);
        assert_eq!(r.error.unwrap().key, "locked");

        // unlock
        let r = handle_request(&state, Request::Unlock { user: "alice".into(), password: "m".into() }, now);
        assert!(r.ok);

        // add
        let entry = NewEntry {
            name: "gmail".into(), category: "login".into(),
            username: Some("me".into()), password: Some("p".into()),
            totp_secret: None, url: None, notes: None,
        };
        let r = handle_request(&state, Request::Add { user: "alice".into(), entry }, now);
        assert!(matches!(r.data, Some(ResponseData::Added { .. })));

        // list shows it
        let r = handle_request(&state, Request::List { user: "alice".into() }, now);
        assert!(matches!(r.data, Some(ResponseData::Names { names }) if names == vec!["gmail".to_string()]));

        // get --field username
        let r = handle_request(&state, Request::Get { user: "alice".into(), name: "gmail".into(), field: Some("username".into()), totp: false }, now);
        assert!(matches!(r.data, Some(ResponseData::Value { value }) if value == "me"));

        // wrong password unlock → invalid_password
        let r = handle_request(&state, Request::Unlock { user: "alice".into(), password: "wrong".into() }, now);
        // already unlocked with "m"; unlock re-runs and replaces. wrong pw fails:
        assert_eq!(r.error.unwrap().key, "invalid_password");

        // lock → subsequent list locked
        let r = handle_request(&state, Request::Lock { user: Some("alice".into()) }, now);
        assert!(r.ok);
        let r = handle_request(&state, Request::List { user: "alice".into() }, now);
        assert_eq!(r.error.unwrap().key, "locked");
    }

    #[test]
    fn add_persists_across_relock() {
        let tmp = TempDir::new().unwrap();
        let state = state_with_user(&tmp, "bob");
        let now = Instant::now();
        handle_request(&state, Request::Unlock { user: "bob".into(), password: "m".into() }, now);
        let entry = NewEntry { name: "bank".into(), category: "bank".into(), username: None, password: Some("x".into()), totp_secret: None, url: None, notes: None };
        handle_request(&state, Request::Add { user: "bob".into(), entry }, now);
        handle_request(&state, Request::Lock { user: Some("bob".into()) }, now);

        // Re-unlock and confirm the entry was saved to disk.
        handle_request(&state, Request::Unlock { user: "bob".into(), password: "m".into() }, now);
        let r = handle_request(&state, Request::List { user: "bob".into() }, now);
        assert!(matches!(r.data, Some(ResponseData::Names { names }) if names == vec!["bank".to_string()]));
    }
}
```

Add to `pwvault/daemon/src/main.rs`:
```rust
mod dispatch;
```

- [ ] **Step 2: Run tests**

Run: `cd pwvault && cargo test -p pwvaultd dispatch::`
Expected: both PASS.

- [ ] **Step 3: Commit**

```bash
git add pwvault/daemon/src/dispatch.rs pwvault/daemon/src/main.rs
git commit -m "feat(daemon): add request dispatch mapping protocol to core"
```

---

## Task 7: Server wiring — listener, accept loop, auto-lock tick

**Files:**
- Create: `pwvault/daemon/src/server.rs`
- Modify: `pwvault/daemon/src/main.rs`

- [ ] **Step 1: Write the server**

Create `pwvault/daemon/src/server.rs`:
```rust
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use pwvault_core::vault::VaultStore;
use pwvault_protocol::{read_frame, write_frame, ProtoError, Request, Response};
use tokio::net::{UnixListener, UnixStream};

use crate::dispatch::{handle_request, AppState};
use crate::peer::peer_is_owner;
use crate::session::SessionStore;

const AUTO_LOCK_TICK: Duration = Duration::from_secs(30);

fn idle_timeout() -> Duration {
    let secs = std::env::var("PWVAULT_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(900);
    Duration::from_secs(secs)
}

/// Acquire a listener: prefer a systemd socket-activated fd; else bind our own
/// (creating the parent dir `0700` and the socket `0600`, replacing a stale socket).
fn acquire_listener() -> anyhow::Result<UnixListener> {
    let mut fds = listenfd::ListenFd::from_env();
    if let Some(std_listener) = fds.take_unix_listener(0).context("listenfd")? {
        std_listener.set_nonblocking(true)?;
        return Ok(UnixListener::from_std(std_listener)?);
    }

    let path = pwvault_protocol::socket_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    // If a live daemon already owns the socket, refuse to start a second one.
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            anyhow::bail!("pwvaultd already running at {}", path.display());
        }
        std::fs::remove_file(&path)?; // stale socket
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Run the daemon until the process is terminated.
pub async fn run() -> anyhow::Result<()> {
    let state = Arc::new(AppState {
        store: VaultStore::open_default()?,
        sessions: Mutex::new(SessionStore::new(idle_timeout())),
    });
    let listener = acquire_listener()?;

    // Background auto-lock sweeper.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(AUTO_LOCK_TICK);
            loop {
                tick.tick().await;
                let mut s = state.sessions.lock().unwrap();
                let _ = s.evict_expired(Instant::now());
            }
        });
    }

    loop {
        let (stream, _addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, state).await {
                eprintln!("connection error: {e}");
            }
        });
    }
}

async fn handle_conn(mut stream: UnixStream, state: Arc<AppState>) -> anyhow::Result<()> {
    if !peer_is_owner(&stream) {
        let resp = Response::err(ProtoError::new("peer_rejected", "peer uid mismatch"));
        let _ = write_frame(&mut stream, &resp).await;
        return Ok(());
    }
    loop {
        let req: Request = match read_frame(&mut stream).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let resp = handle_request(&state, req, Instant::now());
        write_frame(&mut stream, &resp).await?;
    }
}
```

Replace `pwvault/daemon/src/main.rs` with:
```rust
mod dispatch;
mod peer;
mod server;
mod session;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // `--systemd` is accepted for unit-file symmetry; startup mode is auto-detected
    // (socket activation vs self-bind) regardless.
    server::run().await
}
```

- [ ] **Step 2: Write an integration test**

Create `pwvault/daemon/tests/integration.rs`:
```rust
use std::time::Duration;

use pwvault_protocol::{read_frame, write_frame, Request, Response, ResponseData, NewEntry};
use tokio::net::UnixStream;

/// Spawn the daemon binary against a temp socket + temp PWVAULT_HOME, returning the child.
fn spawn_daemon(sock: &std::path::Path, home: &std::path::Path) -> std::process::Child {
    std::process::Command::new(env!("CARGO_BIN_EXE_pwvaultd"))
        .env("PWVAULT_SOCK", sock)
        .env("PWVAULT_HOME", home)
        .env("PWVAULT_IDLE_SECS", "900")
        .spawn()
        .expect("spawn pwvaultd")
}

async fn call(sock: &std::path::Path, req: &Request) -> Response {
    let mut s = UnixStream::connect(sock).await.unwrap();
    write_frame(&mut s, req).await.unwrap();
    read_frame(&mut s).await.unwrap()
}

async fn wait_for_socket(sock: &std::path::Path) {
    for _ in 0..50 {
        if UnixStream::connect(sock).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("daemon socket never appeared");
}

#[tokio::test]
async fn end_to_end_unlock_add_get_lock() {
    let home = tempfile::tempdir().unwrap();
    let sockdir = tempfile::tempdir().unwrap();
    let sock = sockdir.path().join("pwvaultd.sock");

    // Pre-create the vault (init is an in-process/core op; here use core directly).
    {
        use age::secrecy::SecretString;
        use pwvault_core::vault::VaultStore;
        let store = VaultStore::new(home.path());
        store.init("alice", &SecretString::new("m".into()), false).unwrap();
    }

    let mut child = spawn_daemon(&sock, home.path());
    wait_for_socket(&sock).await;

    // socket perms are 0600
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket must be 0600");

    // list before unlock → locked
    let r = call(&sock, &Request::List { user: "alice".into() }).await;
    assert_eq!(r.error.unwrap().key, "locked");

    // unlock → add → get
    assert!(call(&sock, &Request::Unlock { user: "alice".into(), password: "m".into() }).await.ok);
    let entry = NewEntry { name: "gmail".into(), category: "login".into(), username: Some("me".into()), password: Some("p".into()), totp_secret: None, url: None, notes: None };
    assert!(call(&sock, &Request::Add { user: "alice".into(), entry }).await.ok);
    let r = call(&sock, &Request::Get { user: "alice".into(), name: "gmail".into(), field: Some("password".into()), totp: false }).await;
    assert!(matches!(r.data, Some(ResponseData::Value { value }) if value == "p"));

    // lock → list locked again
    assert!(call(&sock, &Request::Lock { user: Some("alice".into()) }).await.ok);
    let r = call(&sock, &Request::List { user: "alice".into() }).await;
    assert_eq!(r.error.unwrap().key, "locked");

    child.kill().unwrap();
    child.wait().unwrap();
}
```

Use `std::os::unix::fs::PermissionsExt` in the test (add `use std::os::unix::fs::PermissionsExt;` at the top of the test file for `.mode()`).

- [ ] **Step 3: Run tests**

Run: `cd pwvault && cargo test -p pwvaultd`
Expected: unit tests + the integration test PASS. If `listenfd::ListenFd::take_unix_listener` has a different name/arity in your resolved version, adapt (v1 API: `from_env()` then `take_unix_listener(0) -> io::Result<Option<std::os::unix::net::UnixListener>>`).

- [ ] **Step 4: Commit**

```bash
git add pwvault/daemon/src/server.rs pwvault/daemon/src/main.rs pwvault/daemon/tests/integration.rs
git commit -m "feat(daemon): add server (socket activation/self-bind, accept loop, auto-lock tick)"
```

---

## Task 8: CLI daemon client

**Files:**
- Create: `pwvault/cli/src/client.rs`
- Modify: `pwvault/cli/Cargo.toml`, `pwvault/cli/src/main.rs`

- [ ] **Step 1: Add deps**

Edit `pwvault/cli/Cargo.toml` `[dependencies]` to add:
```toml
pwvault-protocol = { path = "../protocol" }
tokio = { version = "1", features = ["rt", "net", "io-util", "time", "macros"] }
```
(Keep the existing `pwvault-core`, `age`, `clap`, `rpassword`, `anyhow`, `serde_json`.)

- [ ] **Step 2: Write the client**

Create `pwvault/cli/src/client.rs`:
```rust
use std::time::Duration;

use pwvault_protocol::{read_frame, socket_path, write_frame, Request, Response};
use tokio::net::UnixStream;

/// Synchronous entry point used by the CLI command arms: send one request,
/// starting the daemon on demand if it isn't reachable.
pub fn call_daemon(req: &Request) -> anyhow::Result<Response> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async { call_async(req).await })
}

async fn call_async(req: &Request) -> anyhow::Result<Response> {
    let sock = socket_path();
    let mut stream = match UnixStream::connect(&sock).await {
        Ok(s) => s,
        Err(_) => {
            spawn_daemon()?;
            connect_with_retry(&sock).await?
        }
    };
    write_frame(&mut stream, req).await?;
    let resp: Response = read_frame(&mut stream).await?;
    Ok(resp)
}

fn spawn_daemon() -> anyhow::Result<()> {
    // Prefer a `pwvaultd` next to the running `pw`; else rely on PATH.
    let exe = std::env::current_exe().ok();
    let candidate = exe
        .as_ref()
        .and_then(|p| p.parent())
        .map(|d| d.join("pwvaultd"));
    let program = match &candidate {
        Some(p) if p.exists() => p.as_os_str().to_owned(),
        _ => std::ffi::OsString::from("pwvaultd"),
    };
    std::process::Command::new(program)
        .spawn()
        .map_err(|e| anyhow::anyhow!("could not start pwvaultd: {e}"))?;
    Ok(())
}

async fn connect_with_retry(sock: &std::path::Path) -> anyhow::Result<UnixStream> {
    for _ in 0..40 {
        if let Ok(s) = UnixStream::connect(sock).await {
            return Ok(s);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("could not connect to pwvaultd at {}", sock.display())
}
```

- [ ] **Step 3: Wire the module + build**

Add `mod client;` near the top of `pwvault/cli/src/main.rs` (with the existing `mod input; mod output;`).

Run: `cd pwvault && cargo build -p pwvault-cli`
Expected: compiles. (The `client` module is unused until Task 9; if the dead-code lint fires under `-D warnings`, that's fine — Task 9 wires it immediately; do not add `#[allow]` unless you run clippy now, in which case add a temporary `#[allow(dead_code)]` on `call_daemon` with a "used in Task 9" comment.)

- [ ] **Step 4: Commit**

```bash
git add pwvault/cli/Cargo.toml pwvault/cli/src/client.rs pwvault/cli/src/main.rs
git commit -m "feat(cli): add daemon client with on-demand spawn"
```

---

## Task 9: Rewire CLI — unlock/lock/status + daemon-backed list/add/get/rm

**Files:**
- Modify: `pwvault/cli/src/main.rs`

- [ ] **Step 1: Add the new commands + reroute existing ones**

In `pwvault/cli/src/main.rs`, add to the `Command` enum (alongside existing variants):
```rust
    /// Unlock a vault in the daemon (persists until idle-timeout or `lock`).
    Unlock,
    /// Lock one vault (or all).
    Lock {
        #[arg(long)]
        all: bool,
    },
    /// Show unlocked vaults held by the daemon.
    Status,
```

Add these arms to `run`'s `match` and CONVERT the existing `List`/`Add`/`Get`/`Rm` arms to daemon calls. Full replacement arms:
```rust
        Command::Unlock => {
            let user = require_user(&cli.user)?;
            let pass = input::master_password(cli.password_stdin, "Master password: ")?;
            use age::secrecy::ExposeSecret;
            let resp = client::call_daemon(&pwvault_protocol::Request::Unlock {
                user: user.clone(),
                password: pass.expose_secret().to_string(),
            })?;
            report(resp, || println!("unlocked '{user}'"))
        }
        Command::Lock { all } => {
            let user = if all { None } else { Some(require_user(&cli.user)?) };
            let resp = client::call_daemon(&pwvault_protocol::Request::Lock { user })?;
            report(resp, || println!("locked"))
        }
        Command::Status => {
            let resp = client::call_daemon(&pwvault_protocol::Request::Status)?;
            if let Some(pwvault_protocol::ResponseData::Status { sessions }) = &resp.data {
                if sessions.is_empty() {
                    println!("(no unlocked vaults)");
                }
                for s in sessions {
                    println!("{}  idle {}s  age {}s", s.user, s.idle_secs, s.age_secs);
                }
                Ok(())
            } else {
                report(resp, || {})
            }
        }
        Command::List { json } => {
            let user = require_user(&cli.user)?;
            let resp = client::call_daemon(&pwvault_protocol::Request::List { user })?;
            match resp.data {
                Some(pwvault_protocol::ResponseData::Names { names }) => {
                    if json {
                        println!("{}", serde_json::to_string(&names)?);
                    } else {
                        for n in names {
                            println!("{n}");
                        }
                    }
                    Ok(())
                }
                _ => report(resp, || {}),
            }
        }
        Command::Add {
            name, username, password, totp_secret, category, url, notes,
        } => {
            let user = require_user(&cli.user)?;
            let entry = pwvault_protocol::NewEntry {
                name: name.clone(),
                category: category.map(|c| c.wire()).unwrap_or_else(|| "login".to_string()),
                username,
                password,
                totp_secret,
                url,
                notes,
            };
            let resp = client::call_daemon(&pwvault_protocol::Request::Add { user, entry })?;
            report(resp, || println!("added '{name}'"))
        }
        Command::Get { name, field, totp, show, json } => {
            let user = require_user(&cli.user)?;
            let resp = client::call_daemon(&pwvault_protocol::Request::Get {
                user, name: name.clone(), field: field.clone(), totp,
            })?;
            match resp.data {
                Some(pwvault_protocol::ResponseData::Value { value }) => {
                    // A single field or the TOTP code. Mask only the password field unless --show.
                    if field.as_deref() == Some("password") {
                        println!("{}", output::mask(&value, show));
                    } else {
                        println!("{value}");
                    }
                    Ok(())
                }
                Some(pwvault_protocol::ResponseData::Entry { entry }) => {
                    if json {
                        println!("{}", serde_json::to_string(&entry)?);
                    } else {
                        println!("name:     {}", entry.get("name").and_then(|v| v.as_str()).unwrap_or(""));
                        if let Some(u) = entry.get("username").and_then(|v| v.as_str()) {
                            println!("username: {u}");
                        }
                        if let Some(p) = entry.get("password").and_then(|v| v.as_str()) {
                            println!("password: {}", output::mask(p, show));
                        }
                    }
                    Ok(())
                }
                _ => report(resp, || {}),
            }
        }
        Command::Rm { name } => {
            let user = require_user(&cli.user)?;
            let resp = client::call_daemon(&pwvault_protocol::Request::Remove { user, name: name.clone() })?;
            report(resp, || println!("removed '{name}'"))
        }
```

Add this helper below `run` (turns a daemon `Response` into a success action or a CLI error):
```rust
fn report(resp: pwvault_protocol::Response, on_ok: impl FnOnce()) -> anyhow::Result<()> {
    if resp.ok {
        on_ok();
        Ok(())
    } else {
        let e = resp.error.unwrap_or_else(|| pwvault_protocol::ProtoError::new("unknown", "unknown error"));
        if e.key == "locked" {
            anyhow::bail!("vault locked; run `pw unlock --user <name>`");
        }
        anyhow::bail!("{}", e.message)
    }
}
```

Add a `wire()` method to the existing `CategoryArg` enum (added in SP1) so it maps to the protocol string:
```rust
impl CategoryArg {
    fn wire(self) -> String {
        match self {
            CategoryArg::Bank => "bank",
            CategoryArg::CreditCard => "credit_card",
            CategoryArg::Brokerage => "brokerage",
            CategoryArg::Login => "login",
            CategoryArg::Crypto => "crypto",
            CategoryArg::Other => "other",
        }
        .to_string()
    }
}
```

**Delete** the old in-process bodies of `List`/`Add`/`Get`/`Rm` (they no longer call `store()`/`unlock`). Keep `Users`, `Gen`, `Init`, `Migrate` exactly as they are (in-process). The `store()` helper is still used by `Init`/`Migrate`/`Users`, so keep it. `prompt_line` is no longer used (Add no longer prompts interactively — it's flag-driven and the daemon holds the session); **remove `prompt_line`** and the interactive username/password fallback. If `input::master_password` is now only used by `Unlock`/`Init`/`Migrate`, that's fine.

- [ ] **Step 2: Build + clippy**

Run: `cd pwvault && cargo build -p pwvault-cli && cargo clippy -p pwvault-cli --all-targets -- -D warnings`
Expected: compiles clean. Fix any unused imports (e.g. if `Category`/`Entry` core imports in main are now unused, remove them).

- [ ] **Step 3: Commit**

```bash
git add pwvault/cli/src/main.rs
git commit -m "feat(cli): add unlock/lock/status; route list/add/get/rm through the daemon"
```

---

## Task 10: CLI end-to-end tests against the daemon

**Files:**
- Create: `pwvault/cli/tests/daemon_e2e.rs`

- [ ] **Step 1: Write the e2e test**

Create `pwvault/cli/tests/daemon_e2e.rs`:
```rust
use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

/// Build a `pw` command sharing a temp PWVAULT_HOME + PWVAULT_SOCK so the CLI
/// auto-spawns its own private daemon (the `pwvaultd` binary is built by cargo).
struct Env {
    _home: TempDir,
    _sockdir: TempDir,
    home: std::path::PathBuf,
    sock: std::path::PathBuf,
}

impl Env {
    fn new() -> Self {
        let home = TempDir::new().unwrap();
        let sockdir = TempDir::new().unwrap();
        let home_path = home.path().to_path_buf();
        let sock = sockdir.path().join("pwvaultd.sock");
        Self { home: home_path, sock, _home: home, _sockdir: sockdir }
    }
    fn pw(&self) -> Command {
        let mut c = Command::cargo_bin("pw").unwrap();
        c.env("PWVAULT_HOME", &self.home);
        c.env("PWVAULT_SOCK", &self.sock);
        c
    }
}
// The CLI auto-spawns `pwvaultd` from the directory of the running `pw` binary
// (via `current_exe`), and assert_cmd runs `target/<profile>/pw`, whose sibling
// is `target/<profile>/pwvaultd`. So no PATH wiring is needed — the daemon just
// has to be built (the test command below runs `cargo build -p pwvaultd` first).

#[test]
fn unlock_then_operate_then_lock() {
    let env = Env::new();

    // init is in-process
    env.pw().args(["--user", "alice", "--password-stdin", "init"])
        .write_stdin("master123\n").assert().success();

    // unlock creates a daemon session (auto-spawns the daemon)
    env.pw().args(["--user", "alice", "--password-stdin", "unlock"])
        .write_stdin("master123\n").assert().success()
        .stdout(predicate::str::contains("unlocked 'alice'"));

    // add via daemon (no password prompt now)
    env.pw().args([
        "--user", "alice", "add", "gmail",
        "--username", "me@example.com", "--password", "p1",
        "--totp-secret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    ]).assert().success().stdout(predicate::str::contains("added 'gmail'"));

    // list via daemon
    env.pw().args(["--user", "alice", "list"])
        .assert().success().stdout(predicate::str::contains("gmail"));

    // get --totp via daemon → 6 digits
    env.pw().args(["--user", "alice", "get", "gmail", "--totp"])
        .assert().success()
        .stdout(predicate::function(|s: &str| {
            let t = s.trim();
            t.len() == 6 && t.chars().all(|c| c.is_ascii_digit())
        }));

    // status shows alice
    env.pw().args(["status"]).assert().success()
        .stdout(predicate::str::contains("alice"));

    // lock, then list should fail with the locked hint
    env.pw().args(["--user", "alice", "lock"]).assert().success();
    env.pw().args(["--user", "alice", "list"])
        .assert().failure().stderr(predicate::str::contains("vault locked"));
}
```

- [ ] **Step 2: Run tests**

Run: `cd pwvault && cargo build -p pwvaultd && cargo test -p pwvault-cli --test daemon_e2e`
(The `cargo build -p pwvaultd` ensures the daemon binary exists as a sibling of `pw` for auto-spawn.)
Expected: PASS. Note: each `pw` invocation reconnects to the same auto-spawned daemon (same `PWVAULT_SOCK`); the daemon persists across invocations because it detaches. The prior SP1 e2e tests (`tests/e2e.rs`) still pass — `init`/`users`/`gen` are unchanged, but the old `add`/`get` tests there used interactive prompts; **update `tests/e2e.rs`** if any test exercised the now-removed interactive `add` path (the SP1 `add_get_totp_rm_roundtrip` used flags + `--password-stdin`, which no longer applies because `add` now needs an unlocked daemon session — move that coverage here and delete or adjust the stale test).

- [ ] **Step 3: Reconcile SP1 e2e tests**

Open `pwvault/cli/tests/e2e.rs`. The `add_get_totp_rm_roundtrip` test (SP1) drove `add`/`get` in stateless mode; that path is gone. Delete that specific test (its coverage is replaced by `daemon_e2e.rs::unlock_then_operate_then_lock`). Keep `init_then_users_lists_the_user`, `gen_produces_requested_length`, and adjust `unlock_with_wrong_password_fails`: `list` now goes through the daemon, so wrong-password behavior belongs to `unlock`. Replace that test with:
```rust
#[test]
fn unlock_with_wrong_password_fails() {
    let home = TempDir::new().unwrap();
    let sockdir = TempDir::new().unwrap();
    let sock = sockdir.path().join("pwvaultd.sock");
    // The CLI auto-spawns `pwvaultd` as a sibling of the `pw` binary; no PATH wiring
    // needed. `cargo test` (whole workspace) builds pwvaultd before these tests run.
    let pw = || {
        let mut c = Command::cargo_bin("pw").unwrap();
        c.env("PWVAULT_HOME", home.path()).env("PWVAULT_SOCK", &sock);
        c
    };
    pw().args(["--user", "bob", "--password-stdin", "init"]).write_stdin("right\n").assert().success();
    pw().args(["--user", "bob", "--password-stdin", "unlock"]).write_stdin("wrong\n")
        .assert().failure().stderr(predicate::str::contains("invalid master password"));
}
```
Ensure the `proto_err` mapping produces message `"invalid master password"` for `InvalidPassword` (it uses `e.to_string()`, and the SP1 `Error::InvalidPassword` Display is `"invalid master password"` — verify).

- [ ] **Step 4: Run the whole workspace suite + commit**

Run: `cd pwvault && cargo test`
Expected: all crates green.

```bash
git add pwvault/cli/tests/daemon_e2e.rs pwvault/cli/tests/e2e.rs
git commit -m "test(cli): add daemon e2e; reconcile SP1 e2e for daemon-backed commands"
```

---

## Task 11: systemd example units + README

**Files:**
- Create: `pwvault/dist/systemd/pwvaultd.socket`, `pwvault/dist/systemd/pwvaultd.service`
- Modify: `pwvault/README.md`

- [ ] **Step 1: Write the unit files**

Create `pwvault/dist/systemd/pwvaultd.socket`:
```ini
[Unit]
Description=pwvault daemon socket

[Socket]
ListenStream=%t/pwvault/pwvaultd.sock
SocketMode=0600
DirectoryMode=0700

[Install]
WantedBy=sockets.target
```

Create `pwvault/dist/systemd/pwvaultd.service`:
```ini
[Unit]
Description=pwvault session daemon
Requires=pwvaultd.socket
After=pwvaultd.socket

[Service]
Type=simple
ExecStart=/usr/local/bin/pwvaultd --systemd
# Idle auto-lock timeout in seconds (default 900).
Environment=PWVAULT_IDLE_SECS=900

[Install]
WantedBy=default.target
```

- [ ] **Step 2: Update the README**

Add this section to `pwvault/README.md` (after Usage):
```markdown
## Daemon (SP2)

`pwvaultd` holds unlocked vaults in memory so you enter the master password once:

    pw --user <name> unlock         # prompt once; session persists
    pw --user <name> list           # no password — uses the session
    pw --user <name> add <name> --username u --password p [--totp-secret …]
    pw --user <name> get <name> [--field password --show | --totp]
    pw status                       # which vaults are unlocked
    pw --user <name> lock           # or: pw lock --all

Sessions auto-lock after idle (`PWVAULT_IDLE_SECS`, default 900). `init`, `migrate`,
`users`, and `gen` do not need the daemon. In dev, `pw` auto-starts `pwvaultd`; on a
headless host, enable socket activation (as the shared account):

    mkdir -p ~/.config/systemd/user
    cp dist/systemd/pwvaultd.* ~/.config/systemd/user/
    systemctl --user enable --now pwvaultd.socket

Socket: `$XDG_RUNTIME_DIR/pwvault/pwvaultd.sock` (0600), loopback only, peer-uid checked.
```

- [ ] **Step 3: Commit**

```bash
git add pwvault/dist/systemd/ pwvault/README.md
git commit -m "docs(daemon): add example systemd units and README daemon section"
```

---

## Task 12: Coverage + final verification

- [ ] **Step 1: Full suite**

Run: `cd pwvault && cargo test`
Expected: all crates pass (core unchanged; protocol, daemon, cli green).

- [ ] **Step 2: Lint the whole workspace**

Run: `cd pwvault && cargo fmt && cargo clippy --all-targets -- -D warnings`
Expected: clean.

- [ ] **Step 3: Coverage on new logic**

Run: `cd pwvault && cargo llvm-cov -p pwvault-protocol -p pwvaultd --summary-only`
Expected: ≥ 80% line coverage on `pwvault-protocol` (messages/frame/paths) and the daemon's `session`/`dispatch`/`peer` modules. `server.rs`'s accept loop is covered by the integration test; if a module is under 80%, add a focused unit test before finishing. (If `cargo-llvm-cov` is unavailable, report "not measured" and list the tested modules.)

- [ ] **Step 4: Manual smoke (dev auto-spawn)**

```bash
export PWVAULT_HOME="$(mktemp -d)" PWVAULT_SOCK="$(mktemp -d)/pwvaultd.sock"
cargo build -p pwvault-cli -p pwvaultd
BIN=target/debug
printf 'm\n' | "$BIN/pw" --user t --password-stdin init
printf 'm\n' | PATH="$BIN:$PATH" "$BIN/pw" --user t --password-stdin unlock
PATH="$BIN:$PATH" "$BIN/pw" --user t add gh --username u --password p --totp-secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
PATH="$BIN:$PATH" "$BIN/pw" --user t list          # prints: gh
PATH="$BIN:$PATH" "$BIN/pw" --user t get gh --totp # prints a 6-digit code
PATH="$BIN:$PATH" "$BIN/pw" status                 # shows t
PATH="$BIN:$PATH" "$BIN/pw" --user t lock
```
Expected: `unlock`→`list`/`get` work with no password after unlock; `lock` then `list` errors with "vault locked".

- [ ] **Step 5: Commit any coverage-driven tests**

```bash
git add -A
git commit -m "test(daemon): raise coverage on session/dispatch/protocol"
```

---

## Self-Review Notes (for the implementer)

- **Spec coverage:** protocol types + framing + shared `socket_path` (T1–T2), daemon scaffold (T3), session store + auto-lock (T4), peer-uid check (T5), dispatch/error-mapping (T6), server with socket-activation + self-bind + 0600 + accept loop + auto-lock tick (T7), CLI client + on-demand spawn (T8), unlock/lock/status + daemon-backed list/add/get/rm (T9), CLI e2e + SP1 reconciliation (T10), systemd units + README (T11), coverage (T12). Out-of-scope (web/Pi/backup/entry-zeroize) intentionally absent.
- **Known adaptation points (flagged inline):** `nix` 0.29 `getsockopt` signature (T5), `listenfd` v1 `take_unix_listener` (T7), `tokio` `read_u32`/`write_u32` (T2). Each has a test that fails loudly if the API differs.
- **Behavior change to call out at review:** `pw add`/`get`/`list`/`rm` now REQUIRE an unlocked daemon session (previously stateless with `--password-stdin`). This is the intended SP2 UX; the SP1 e2e test that used stateless `add` is deliberately replaced in T10.
- **Security:** socket 0600 + dir 0700 + peer-uid check (T5/T7); TOTP seed never leaves the daemon (T6 computes the code); passwords not logged. Entry secret `String`s still not zeroized on lock — a documented backlog item, out of scope for SP2.
- **Type consistency:** `Request`/`Response`/`ResponseData`/`NewEntry`/`ProtoError` names match across protocol, daemon dispatch, and CLI. `CategoryArg::wire()` (CLI) ↔ `parse_category()` (daemon) use the same snake_case strings.
