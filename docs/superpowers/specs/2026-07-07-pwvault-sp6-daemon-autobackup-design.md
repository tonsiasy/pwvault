# pwvault — SP6: Daemon-Scheduled Auto-Backup

**Date:** 2026-07-07
**Status:** Design approved (proceed per user)
**Sub-project:** SP6 (follow-up to SP5, noted in SP5 spec §2)
**Depends on:** SP5 (`core::backup`, CLI R2 backend), SP2 (`pwvaultd`).

## TL;DR (中文摘要)

让 `pwvaultd` 定时把所有 vault 自动备份到 R2。前置重构：把 SP5 的 `R2Backend` + 配置加载从 `cli/src/backup.rs` 抽到新 crate **`pwvault-backup`**，cli 和 daemon 共用。core 新增 `backup_all_users`（列出磁盘上所有 user 并逐个 `backup_user`，网络无关、可测）。daemon 里加一个定时任务：`PWVAULT_BACKUP_INTERVAL_SECS` 设了就启用，启动后短延迟做首backup、之后按间隔，在 `spawn_blocking` 里跑，用 `PWVAULT_BACKUP_KEEP`（默认 30）。无 `backup.toml`/R2 报错就记日志跳过，绝不崩溃。备份的是 age 密文（零知识不变）。on-change 触发留作后续。

## 1. Decisions

| Aspect | Choice |
| --- | --- |
| Trigger | **Periodic interval** via `PWVAULT_BACKUP_INTERVAL_SECS` (unset or `0` ⇒ disabled). On-change deferred. |
| Scope | **All on-disk users** (`VaultStore::list_users`) — backup uploads ciphertext, so no unlock/session needed. |
| Refactor | Extract `R2Backend` + config loader into a new **`pwvault-backup`** crate; `cli` and `daemon` both depend on it. |
| Execution | A tokio task in the daemon runs `core::backup::backup_all_users` inside `spawn_blocking` (sync path off the reactor). |
| Retention | `PWVAULT_BACKUP_KEEP` (default 30), passed through. |
| First run | After a short startup delay (~10s), do an initial backup, then repeat every interval — so a fresh boot gets a backup without waiting a full period. |
| Resilience | Missing `backup.toml` or any R2 error → log and skip that cycle; never crash the daemon. Credentials never logged. |

## 2. Scope

### In scope
- New `pwvault-backup` crate: move `R2Backend` (object_store) + `backup.toml` loader out of the CLI; `cli` re-wires to it (behavior identical); `daemon` depends on it.
- `core::backup::backup_all_users(store, backend, timestamp, keep)` — lists users, backs each up, returns per-user results (network-free, unit-tested with the fake backend).
- Daemon auto-backup task: interval scheduling + initial delayed run, `spawn_blocking`, config/env, structured logging of results, graceful skip when unconfigured.
- systemd unit gains the two env knobs (documented; the SP4 unit already sets `PWVAULT_IDLE_SECS` alongside).
- Docs: README/DEPLOY note the daemon auto-backup env vars.

### Out of scope
- On-change / debounced backup (triggering after each `save`).
- Backup encryption changes (files are already age ciphertext).
- Any change to the CLI `pw backup`/`restore` behavior beyond the crate move.
- New live R2 CI testing (the object_store path was verified end-to-end in SP5).

## 3. Architecture

```
pwvault/
├── Cargo.toml            # + "backup" workspace member
├── backup/               # NEW crate: pwvault-backup
│   ├── Cargo.toml        # pwvault-core, object_store(aws), toml, serde, tokio, futures
│   └── src/lib.rs        # R2Backend + config loader (moved verbatim from cli/src/backup.rs)
├── core/src/backup.rs    # + backup_all_users() + UserBackupResult
├── cli/
│   ├── Cargo.toml        # - object_store/toml/futures; + pwvault-backup
│   └── src/{main.rs,backup.rs→removed}  # use pwvault_backup::R2Backend
└── daemon/
    ├── Cargo.toml        # + pwvault-backup, chrono
    └── src/
        ├── autobackup.rs # NEW: run_autobackup(state, interval, keep) task
        └── main.rs       # spawn the autobackup task when the interval is set
```

### `core::backup` addition (network-free, testable)
```rust
pub struct UserBackupResult {
    pub user: String,
    pub result: Result<BackupSummary, Error>,
}

/// Back up every on-disk user under `timestamp`. Per-user failures are captured
/// (one bad vault doesn't abort the rest); an error is only returned if listing
/// users itself fails.
pub fn backup_all_users(
    store: &VaultStore,
    backend: &dyn BackupBackend,
    timestamp: &str,
    keep: usize,
) -> Result<Vec<UserBackupResult>, Error>;
```

### Daemon task (`autobackup.rs`)
- Enabled iff `PWVAULT_BACKUP_INTERVAL_SECS` parses to a positive integer.
- Loop: initial `sleep(10s)`, then each cycle:
  - `tokio::task::spawn_blocking(move || { R2Backend::from_config().and_then(|be| backup_all_users(&store, &be, &ts, keep)) })` where `ts = chrono::Utc::now()` formatted, `keep = PWVAULT_BACKUP_KEEP` (default 30).
  - Log a one-line summary per user (`backed up <user> @ <ts>` / `backup skipped: <reason>` / `backup failed for <user>: <err>`); never log credentials or secrets.
  - `sleep(interval)`.
- Spawned from `main` alongside the unix/web servers and the shutdown select (does not block shutdown; the task is dropped on exit).

## 4. Testing

- **`backup_all_users`** (core, fake backend): a store with two initialised users → both backed up, results carry each user's `BackupSummary`; a user whose vault dir is missing yields an `Err` in its slot without aborting the other.
- **Crate move**: `cargo test`/`clippy` across the workspace stays green; the SP5 backup round-trip tests (now in `pwvault-backup` or still exercising `core::backup`) still pass.
- **Config parsing**: interval unset/0 ⇒ disabled; a positive value ⇒ enabled (a small unit test on the enable predicate).
- The interval timer + real R2 upload are validated by the existing SP5 end-to-end R2 test path (manual) and a live smoke on the Pi if desired; the schedulable logic under test is `backup_all_users`.

## 5. Security & Resilience

- Only age-encrypted files are uploaded (zero-knowledge unchanged).
- `backup.toml` (0600, outside the vault) is the sole credential source; the daemon reads it per cycle so config can appear after startup. Credentials/secret keys are never written to logs.
- A missing config or transient R2 outage logs and skips — the daemon and its sessions are unaffected.
- Runs as the same hardened systemd `--user` service (SP4); `RestrictAddressFamilies=AF_INET` already permits the outbound HTTPS to R2.

## 6. Success Criteria

1. With `PWVAULT_BACKUP_INTERVAL_SECS` set, `pwvaultd` backs up all on-disk users to R2 on the interval (verified live: objects appear under `pwvault/<user>/<ts>/`), pruning to `PWVAULT_BACKUP_KEEP`.
2. With the env unset, no auto-backup runs and the daemon behaves exactly as SP2–SP5.
3. Missing `backup.toml` or an R2 error logs a clear message and does not crash the daemon.
4. `R2Backend` lives in `pwvault-backup`, reused by both `cli` and `daemon`; `core` stays network-free; `pw backup`/`restore` behave exactly as SP5.
5. Workspace tests + clippy green; `backup_all_users` covered by fake-backend unit tests.
