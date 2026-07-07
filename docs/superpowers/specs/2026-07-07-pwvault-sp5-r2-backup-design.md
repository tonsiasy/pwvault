# pwvault — SP5: Cloudflare R2 Backup / Restore

**Date:** 2026-07-07
**Status:** Design approved (proceed directly per user)
**Sub-project:** SP5 of 5 (see SP1 spec Roadmap; expands SP1 Appendix A)
**Depends on:** SP1 (`pwvault-core`, `pw` CLI). Independent of the SP2 daemon (manual CLI path).

## TL;DR (中文摘要)

给 pwvault 加**手动的云备份/恢复**：`pw backup` / `pw restore`，后端是 **Cloudflare R2**（S3 兼容）。因为 `identity.age` / `recipients.txt` / `vault.age` 本身就是 age 加密的自包含文件，直接原样上传即可——**Cloudflare 永远看不到明文或密钥**，天然零知识。core 出一个离线纯净的 `BackupBackend` trait + 编排逻辑（备哪些文件、时间戳分组、保留最近 N），R2 的 S3 实现放在 CLI（用 `object_store`），凭证存在 **vault 之外**的 `~/.config/pwvault/backup.toml`（`0600`）。对象键布局 `pwvault/<user>/<UTC时间戳>/{identity.age,recipients.txt,vault.age}`——一个时间戳=一份完整备份。core 编排用**内存假后端**做确定性单测（≥80%）；R2 真机验证需要你的 R2 凭证（届时跑 `pw backup` 即可）。daemon 定时自动备份留作后续。

---

## 1. Context & Decisions

Design was captured in SP1 Appendix A; the remaining "decide at SP5" points are pinned here.

| Decision | Choice |
| --- | --- |
| Trigger / ownership | **Manual CLI** (`pw backup` / `pw restore`); scheduled auto-backup in the daemon is a later follow-up. |
| Zero-knowledge | Upload the age-encrypted files **as-is**; the backend never sees plaintext or keys. No extra client encryption. |
| Layering | `core::backup` exposes a **`BackupBackend` trait + orchestration** (no network deps — core stays offline-pure). The R2/S3 implementation lives in the **CLI** (`cli/src/backup.rs`). |
| Backend | **`object_store`** (`aws` feature) pointed at the R2 S3 endpoint. Chosen for a clean put/get/list/delete mapping to the trait and custom-endpoint support. |
| Contents | Per user: `identity.age` + `recipients.txt` + `vault.age` (a complete, restorable set). |
| Retention | **Timestamp-grouped** objects; keep the newest **N** backups (default 30), prune older. |
| Key layout | `pwvault/<user>/<utc-timestamp>/<filename>` — one timestamp folder = one full backup. |
| Credentials | R2 **scoped API token** in `~/.config/pwvault/backup.toml` (`0600`), **outside the vault**, so restore works on a fresh machine. Env-var overrides supported. |

## 2. Scope

### In scope
- `core::backup`: the `BackupBackend` trait, `backup_user(...)` (upload the 3 files under a timestamp + prune to N), `restore_user(...)` (download a timestamp's files into the vault dir), and `list_backups(...)` (enumerate timestamps). All network-agnostic; deterministic (timestamp is injected, not read from the clock inside core).
- CLI: an R2 `BackupBackend` implementation over `object_store`; `backup.toml` credential loading; `pw backup`, `pw restore` (with `--list` / `--timestamp`) commands.
- Tests: `core::backup` against an in-memory fake backend (backup→prune→restore round trip, retention, missing-backup errors); `backup.toml` parsing.

### Out of scope (follow-ups)
- Daemon-driven scheduled / on-change auto-backup (a later increment; the manual path lands first).
- Live R2 integration in CI (needs real R2 credentials / a MinIO service — documented as a manual smoke test).
- Encrypting anything beyond the already-age-encrypted vault files.
- Backup of anything other than a single user's vault at a time (`--all` could come later).

## 3. Architecture

```
pwvault/
├── core/src/backup.rs   # NEW: BackupBackend trait + backup_user/restore_user/list_backups (offline-pure)
├── core/src/lib.rs      # + pub mod backup
└── cli/
    ├── Cargo.toml       # + object_store (aws), toml, (tokio already present)
    └── src/
        ├── backup.rs    # NEW: R2Backend (object_store) + backup.toml loader
        └── main.rs      # + backup / restore command arms
```

### `core::backup` (network-free)
```rust
pub trait BackupBackend {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error>;
    fn get(&self, key: &str) -> Result<Vec<u8>, Error>;
    fn list(&self, prefix: &str) -> Result<Vec<String>, Error>; // full object keys under prefix
    fn delete(&self, key: &str) -> Result<(), Error>;
}
```
Orchestration (all take an injected `timestamp: &str` so tests are deterministic and core never touches the wall clock):
- `backup_user(store, user, backend, timestamp, keep) -> Result<BackupSummary, Error>`: read the three files from the user's vault dir, `put` each at `pwvault/<user>/<timestamp>/<file>`, then `list` the user's timestamps and `delete` all but the newest `keep`.
- `list_backups(backend, user) -> Result<Vec<String>, Error>`: distinct timestamps under `pwvault/<user>/`, newest first.
- `restore_user(store, user, backend, timestamp: Option<&str>) -> Result<(), Error>`: pick the given or latest timestamp, `get` each file, write them atomically into `~/.config/pwvault/users/<user>/`. Refuses to overwrite an existing local vault unless `force`.

`core::backup` reaches the vault file paths via `VaultStore` (same crate), and reuses the existing atomic-write helper. The files handled are exactly SP1's `identity.age`, `recipients.txt`, `vault.age`.

### CLI R2 backend (`cli/src/backup.rs`)
- `struct R2Backend { store: object_store::aws::AmazonS3 }` implementing `BackupBackend` by blocking on `object_store` async calls (the CLI already has a current-thread tokio runtime helper from SP2).
- Built from `backup.toml`:
  ```toml
  [r2]
  account_id = "<cloudflare-account-id>"
  access_key_id = "<r2-token-access-key>"
  secret_access_key = "<r2-token-secret>"
  bucket = "pwvault-backup"
  ```
  Endpoint = `https://<account_id>.r2.cloudflarestorage.com`, region `auto`. Env overrides: `PWVAULT_R2_ACCESS_KEY_ID`, etc. The loader errors clearly if the file is missing (`run pw with a configured ~/.config/pwvault/backup.toml`).

### CLI commands
| Command | Behavior |
| --- | --- |
| `pw backup --user <name> [--keep N]` | Load `backup.toml` → `core::backup::backup_user` with a fresh UTC timestamp (`YYYY-MM-DDTHH-MM-SSZ`) and `keep` (default 30). Prints the timestamp + how many old backups were pruned. |
| `pw restore --user <name> [--list \| --timestamp <ts>] [--force]` | `--list` prints available timestamps (newest first). Otherwise download the chosen/latest backup into the vault dir; then hint: “unlock with `pw --user <name> unlock` (or the desktop/web) to verify.” Refuses to clobber an existing local vault unless `--force`. |

Both are in-process (SP1-style), independent of the daemon. `backup`/`restore` never require an unlocked session — they move ciphertext only.

## 4. Security

- The three uploaded files are age-encrypted; R2 stores only ciphertext. The master password never leaves the client and is not needed to back up (only to *use* a restored vault).
- `backup.toml` holds R2 API credentials (not vault secrets); `0600`, outside `~/.config/pwvault/users/`. Prefer an R2 **scoped token** limited to the one bucket (object read/write), so a leak can’t reach other Cloudflare resources.
- Credentials are never logged; errors surface object keys and HTTP status, never secret values.
- Restore refuses to overwrite an existing local vault without `--force`, preventing accidental clobber of good data with an older backup.

## 5. Testing (≥ 80% on `core::backup`)

- **Fake backend:** an in-memory `HashMap<String, Vec<u8>>` `BackupBackend` for deterministic tests.
- **Round trip:** `backup_user` (uploads 3 files under a timestamp) → `restore_user` into a fresh `VaultStore` root → the restored `vault.age` unlocks with the original master password (real age, tempdir).
- **Retention:** N+2 backups with distinct timestamps → after each `backup_user(keep=N)` only the newest N timestamps remain; oldest are deleted.
- **Restore selection:** `--list` ordering (newest first); restore a specific older timestamp; missing timestamp → `Error`.
- **Clobber guard:** restore over an existing vault without force → error; with force → overwrites.
- **Config:** `backup.toml` parse (present/missing/malformed) and env-var override.
- The R2 `object_store` backend is validated by a **manual smoke test** against a real R2 bucket (or MinIO) — documented, not in CI, since it needs credentials.

## 6. Risks & Mitigations

- **`object_store` R2 endpoint/creds API drift:** pin the version; the CLI backend is thin (build S3 client + 4 methods); manual smoke test confirms real R2. Adaptation notes in the plan.
- **Wall-clock nondeterminism:** timestamps are generated in the CLI and injected into `core::backup`, keeping core testable and clock-free.
- **Accidental data loss on restore:** `--force` guard + restore writes atomically; the local vault is untouched unless force.
- **Credential exposure:** `backup.toml` `0600`, scoped token, never logged; lives outside the vault dir.
- **No live CI coverage of R2:** core orchestration is fully unit-tested against the fake backend; only the ~30-line object_store adapter is manual-tested. Documented explicitly (no silent gap).

## 7. Success Criteria

1. `pw backup --user <name>` uploads a complete timestamped backup to R2 and prunes to the last N.
2. `pw restore --user <name>` (into a machine without that vault) downloads the latest backup; the restored vault unlocks with the master password.
3. `pw restore --list` shows available timestamps newest-first; `--timestamp` restores a chosen one; `--force` gates overwrite.
4. `core` stays network-free (the R2/object_store dep lives only in the CLI); `core::backup` has ≥ 80% coverage via the fake backend.
5. Credentials live in `~/.config/pwvault/backup.toml` (`0600`), never in the vault, never logged.
