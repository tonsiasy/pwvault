# pwvault — SP2: `pwvaultd` Session Daemon

**Date:** 2026-07-05
**Status:** Design approved (pending written-spec review)
**Sub-project:** SP2 of 5 (see SP1 spec Roadmap)
**Depends on:** SP1 (`pwvault-core`, `pw` CLI) — merged to `main`.

## TL;DR (中文摘要)

给 SP1 的 headless 密码管理器加一个常驻**会话守护进程 `pwvaultd`**：把已解锁的 vault 持在内存里，通过本地 unix socket 暴露给 CLI（以及将来的 Web），这样解锁一次后 `list/add/get/rm` 就不用每条命令都重输主密码。带**空闲自动锁**（默认 15 分钟）+ 手动 `pw lock`。跑在**共享 OS 账号**下的**单实例**，会话按 vault-user 区分，socket `0600` + `SO_PEERCRED` 校验，仅 loopback。运行时用 **tokio**（为 SP3 的 axum Web 铺路）。`gen/init/migrate/users` 仍内嵌 core 直跑；会话命令走 daemon，连不上时 Pi 靠 systemd socket 激活、开发机 `pw` 自行 spawn。完整 Pi 安装/加固/交叉编译留给 SP4，Web 留给 SP3。

---

## 1. Context & Constraints (locked during SP1 brainstorming)

| Decision | Choice |
| --- | --- |
| Trust model | Loopback unix socket + SSH/Tailscale tunnel; **server-side decryption** |
| Multi-user (Pi OS layer) | **Shared single OS account**; sessions distinguished by vault-user (`--user` + master password) |
| Session model | **Shared local daemon (agent)** holds unlocked vaults in memory; CLI (and later web) are thin clients |
| Auto-lock | **Idle timeout** (default 15 min, configurable) **+ manual** `pw lock` / `pw lock --all` |
| CLI ↔ daemon | Session commands go through the daemon; **on-demand start** (systemd socket activation on the Pi, `pw`-spawns in dev). `gen/init/migrate/users` stay in-process |
| Async runtime | **tokio** (shared with the SP3 axum web server) |
| `init`/`migrate` | Stay **in-process** (direct core), not routed through the daemon |

### Security posture note (explicit tradeoff)
With a **shared OS account**, family members are *not* isolated at the OS level (same uid can read each other's files and, with ptrace, memory). Therefore the security boundary between family members is the **master password + auto-lock**, not the OS. This is an accepted tradeoff for a trusted home/family Pi. The real threats are covered elsewhere: at-rest theft (age encryption, SP1) and remote access (loopback + tunnel). `SO_PEERCRED` still enforces that only the daemon's own OS account may connect.

## 2. Scope

### In scope
- New **`pwvaultd`** binary: long-running tokio daemon holding unlocked vaults in memory.
- New **`pwvault-protocol`** crate: shared request/response types + length-prefixed JSON framing, used by both `pwvaultd` and `pw`.
- **Session store** with idle auto-lock + manual lock; secrets dropped/zeroized on lock.
- **Unix socket** transport (loopback only), `0600` perms, `SO_PEERCRED`/`getpeereid` peer-uid check, single-instance guard.
- **CLI changes**: new `pw unlock` / `pw lock` / `pw status`; `list/add/get/rm` become daemon clients (no per-command master password); on-demand daemon start.
- **systemd socket-activation support** in the daemon + example `pwvaultd.socket` / `pwvaultd.service` unit files.
- Tests: protocol framing, session store + auto-lock expiry, end-to-end unlock→op→lock, peer-uid acceptance.

### Out of scope (later sub-projects)
- Web UI / HTTP server / TLS — the daemon gains an axum loopback server in **SP3**.
- Full Raspberry Pi packaging: cross-compile, install script, systemd hardening/enablement, Tailscale docs — **SP4**.
- R2 backup scheduling driven by the daemon — **SP5** (SP2 leaves a clean seam, implements nothing).
- Zeroizing every secret `String` inside `model::Entry` on lock — see Risks; a hardening backlog item.
- Any network-facing (TCP) listener.

## 3. Architecture

### Workspace layout (core unchanged)
```
pwvault/
├── core/         # unchanged — still no UI/network deps
├── protocol/     # NEW: pwvault-protocol — Request/Response types + frame codec (serde)
├── daemon/       # NEW: pwvaultd binary — session store, unix socket, auto-lock, systemd activation
└── cli/          # MODIFIED: pw — daemon client for session commands; unlock/lock/status added
```

### Process model
A single `pwvaultd` instance runs as the shared OS account. It owns:
```rust
struct Session {
    unlocked: pwvault_core::vault::UnlockedVault, // holds Vault + Identity + recipients
    last_activity: Instant,
    created_at: Instant,
}

struct SessionStore {
    sessions: HashMap<String, Session>, // keyed by vault-user
    idle_timeout: Duration,             // default 900s; env PWVAULT_IDLE_SECS
}
```
Shared as `Arc<Mutex<SessionStore>>` (std `Mutex`; operations are short and non-blocking — no `.await` held across the lock). A tokio accept loop handles connections; a background interval task ticks every `min(30s, idle_timeout/4)` and evicts expired sessions.

### Data flow (unlock then use)
```
pw unlock --user alice   → prompt master password once
                         → connect socket → {method:"unlock", user:"alice", password}
pwvaultd                 → VaultStore::unlock(alice, password) → UnlockedVault
                         → SessionStore.insert("alice", Session{...now})
pw list --user alice     → {method:"list", user:"alice"}  (NO password)
pwvaultd                 → refresh last_activity → vault.names() → {ok, names}
pw add/get/rm --user alice → operate on the in-memory session; writes call VaultStore::save
pw lock --user alice     → SessionStore.remove("alice") → drop (zeroizes identity)
idle 15 min              → background tick evicts alice's session
```
Writes (`add`, `rm`) mutate the in-memory `UnlockedVault.vault` and immediately persist via `VaultStore::save` (re-encrypt to the session's recipients), so a crash never loses committed entries.

### Socket & security
- **Path** (first that resolves): `$PWVAULT_SOCK` override → `$XDG_RUNTIME_DIR/pwvault/pwvaultd.sock` → `/run/user/<uid>/pwvault/pwvaultd.sock` → dev fallback `/tmp/pwvault-<uid>/pwvaultd.sock`.
- Parent dir created `0700`; socket file `0600`.
- **Peer check**: on accept, read the peer credentials — Linux `SO_PEERCRED`, macOS `getpeereid` (via the `nix`/`libc` crate) — and **reject** any connection whose uid ≠ the daemon's effective uid. Loopback unix domain only; no TCP.
- **Single instance**: guard with an advisory lock on `<runtime>/pwvault/pwvaultd.lock` (flock) or by attempting to connect to an existing live socket first; a stale socket file is unlinked before bind.

## 4. Wire Protocol (`pwvault-protocol` crate)

**Framing:** each message = `u32` big-endian length prefix + JSON body. A max frame size (e.g. 1 MiB) is enforced; oversized frames are rejected with a protocol error and the connection closed.

**Request** (internally tagged on `method`):
```jsonc
{ "method": "unlock", "user": "alice", "password": "…" }
{ "method": "lock",   "user": "alice" }          // omit user ⇒ lock all
{ "method": "status" }
{ "method": "list",   "user": "alice" }
{ "method": "get",    "user": "alice", "name": "gmail", "field": "password", "totp": false }
{ "method": "add",    "user": "alice", "entry": { "name": "…", "category": "login", "username": "…", "password": "…", "totp_secret": null, "url": null, "notes": null } }
{ "method": "remove", "user": "alice", "name": "gmail" }
```

**Response** (consistent envelope, mirrors SP1 core error taxonomy):
```jsonc
{ "ok": true,  "data": { … } }
{ "ok": false, "error": { "key": "locked", "message": "vault is locked; run `pw unlock`" } }
```
Response `data` by method: `unlock`→`{user, idle_secs}` · `lock`→`{locked:[user…]}` · `status`→`{sessions:[{user, idle_secs, age_secs}]}` · `list`→`{names:[…]}` · `get`→`{value}` (single field/TOTP) or `{entry}` (full) · `add`→`{added:name}` · `remove`→`{removed:name}`.

**Error mapping:** `protocol::ProtoError{key,message}` is produced from `core::Error` plus daemon-only variants: `Locked` (no active session for the user), `PeerRejected`, `Protocol` (malformed/oversized frame). Passwords and secret values are never logged.

## 5. CLI Changes (`pw`)

### New commands
| Command | Behavior |
| --- | --- |
| `pw unlock --user <u>` | Prompt master password once (rpassword / `--password-stdin`), send `unlock`; on success the session lives in the daemon until idle-timeout or `lock`. |
| `pw lock [--user <u> | --all]` | Send `lock`; drops one or all sessions. |
| `pw status` | Show unlocked vaults with idle time and session age. |

### Changed commands (now daemon clients — no per-command password)
`list`, `add`, `get`, `rm` connect to the daemon and operate on the active session for `--user`. If the vault is locked → friendly error: “vault locked; run `pw unlock --user <u>`”. `add` keeps its SP1 flags (`--username/--password/--totp-secret/--category/--url/--notes`); the entry is sent to the daemon which adds + saves.

### Unchanged (still in-process, direct core)
`gen` (no vault), `init` and `migrate` (one-shot file creation), `users` (directory scan). Note: `migrate --force` deletes a user's on-disk vault; if that user currently has a live daemon session, the CLI additionally sends a `lock {user}` to the daemon (best-effort) so the stale in-memory session is dropped. This edge case is documented.

### On-demand start
On a session command, `pw` tries to connect to the socket:
1. **Connect succeeds** → proceed.
2. **Socket present but refused / absent**:
   - On the Pi, systemd **socket activation** means the socket always exists and connecting starts the service.
   - In dev (no systemd), `pw` locates `pwvaultd` (same dir as the running `pw` via `current_exe`, else `PATH`), spawns it detached, polls for the socket (up to ~2 s), and retries. Concurrent spawns are made safe by the daemon's single-instance lock + the client's connect-retry loop.

## 6. systemd + Socket Activation

The daemon supports **both** startup modes:
- **Socket-activated**: if `LISTEN_FDS`/`LISTEN_PID` indicate an inherited listener (fd 3), adopt it as the `UnixListener` (no bind, no perms management — systemd owns the socket).
- **Self-managed**: otherwise resolve the socket path, create the dir `0700`, bind, `chmod 0600`.

SP2 ships **example** user-level units (full install/enablement is SP4):
```ini
# pwvaultd.socket
[Socket]
ListenStream=%t/pwvault/pwvaultd.sock
SocketMode=0600
[Install]
WantedBy=sockets.target

# pwvaultd.service
[Service]
ExecStart=/usr/local/bin/pwvaultd --systemd
[Install]
WantedBy=default.target
```
(`%t` = the user's runtime dir; enabled per shared account with `systemctl --user enable --now pwvaultd.socket`.)

## 7. Error Handling

- `daemon` and `cli` are applications → `anyhow` at the edges; `protocol` defines a typed `ProtoError`. `core::Error` maps into `ProtoError` centrally.
- Malformed/oversized frames, wrong peer uid, and unknown methods are rejected without leaking internals; the daemon logs at info/warn without secrets.
- Client maps `ProtoError.key` to friendly messages + exit codes; `locked` prompts the user to run `pw unlock`.

## 8. Testing (target ≥ 80% on new crates’ logic)

- **protocol**: frame encode/decode roundtrip; oversized-frame rejection; request/response (de)serialization for every method.
- **session store**: unlock inserts; activity refresh extends TTL; a short injected `idle_timeout` expires and evicts a session (deterministic — construct the store with a tiny timeout and drive time via the eviction function taking `now`, not a real sleep).
- **daemon integration** (tokio test): start a daemon bound to a temp socket with `PWVAULT_SOCK` + `PWVAULT_HOME` in a `TempDir`; a client performs `unlock → list (empty) → add → list (shows entry) → get --field → lock → list (fails Locked)`. Also assert socket file mode is `0600`.
- **peer check**: same-uid connection is accepted (cross-uid rejection is validated manually / documented — CI runs as one uid).
- **CLI e2e** (`assert_cmd`): spawn `pwvaultd` on a temp socket; `pw unlock --password-stdin` then `pw list`/`pw status`/`pw lock`; assert the second `list` after lock reports the locked error.

## 9. Risks & Mitigations

- **Entry secret Strings not zeroized on lock.** `core::model::Entry` stores `password`/`totp_secret` as plain `String`; dropping a session frees but does not scrub them (the age `Identity` *is* zeroized). Mitigation: auto-lock bounds the exposure window; a future hardening pass can wrap secret fields in `Zeroizing`/`SecretString`. Logged as a backlog item, acceptable for SP2.
- **Shared-account isolation is best-effort** (see §1 note) — documented, not a code defect.
- **Auto-spawn race** (two clients starting the daemon): single-instance lock + connect-retry; a losing spawn exits cleanly when it finds a live socket.
- **tokio dependency weight on the Pi**: acceptable for aarch64; keeps SP3 from needing a second runtime.
- **Stale in-memory session after `migrate --force`**: CLI sends best-effort `lock {user}`; documented.

## 10. Success Criteria

1. `pw unlock --user X` then `pw list`/`get`/`add`/`rm` succeed **without re-entering the master password**; `pw lock` drops the session and subsequent ops report `locked`.
2. A session auto-locks after the idle timeout (verified by a test with a short injected timeout).
3. Socket file is `0600`, parent dir `0700`; the peer-uid check is present and accepts the owner.
4. `pw status` lists unlocked vaults with idle time.
5. `pwvaultd` starts both via systemd socket activation (example units provided) and via dev auto-spawn.
6. `core` remains unchanged and network-free; all new dependencies (tokio, nix/libc) live only in `daemon`/`protocol`/`cli`.
7. All tests green, including protocol framing, session auto-lock expiry, and the end-to-end unlock→op→lock flow.
