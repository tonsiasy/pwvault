# pwvault — SP1: Core Library + Minimal CLI + Migration

**Date:** 2026-07-05
**Status:** Design approved (pending written-spec review)
**Sub-project:** SP1 of 4 (see Roadmap)

## TL;DR (中文摘要)

把当前与 Tauri 强耦合的密码管理器演进为一个「无头优先」的个人金融账户管理系统。整体拆成 4 个子项目，本 spec 只覆盖 **SP1**：新建 `pwvault` Rust workspace，交付一个**独立 `core` 库**（age 加密 + identity/recipient 模型 + 金融账户数据模型 + 旧 `.pwdb` 迁移）和一个**最小 `pw` CLI**（内嵌 core，无 daemon）。目标：把「新格式 + 数据模型 + 迁移」端到端跑通，让真实数据 `wangtong.pwdb` 安全进入新格式，且永不失联。daemon / Web / Pi 部署留给 SP2–SP4。

---

## 1. Context & Motivation

The existing project (`tauri-pw-manager`) is a Tauri desktop password manager whose business
logic is welded to the UI framework: every operation is a `#[tauri::command]` in `main.rs`, and
session state lives in `tauri::State<Mutex<Option<UserSession>>>`. Its cryptography is a bespoke
OpenSSL scheme with one concrete weakness — the Data Encryption Key is wrapped with **AES-256-CTR
without authentication**.

The goal is to evolve this into a mature, **headless-first** personal *financial* account manager
that runs on a desktop-less Raspberry Pi, reachable over CLI and a web UI. Decisions locked during
brainstorming:

| Decision | Choice |
| --- | --- |
| Access / trust model (Pi web) | Loopback + SSH/Tailscale tunnel; **server-side decryption** |
| Cryptography | **`age` crate, identity/recipient model** (replaces custom AES-CTR DEK) |
| User model | **Multi-user** (family); per-user master password + identity + vault |
| Session model | **Shared local daemon (agent)** over unix socket; CLI + web are thin clients |
| Desktop app | **Deprecated**, replaced by web UI — Tauri removed |
| Existing data | `~/.config/tauri-pw-manager/wangtong.pwdb` (1137 bytes) **must migrate** |
| Data model | Flexible envelope + field table (1Password-style) |
| Recovery recipient | Supported in **SP1** |
| TOTP / authenticator | First-class in **SP1** |
| New data directory | `~/.config/pwvault/` |

## 2. Roadmap (context only — this spec is SP1)

- **SP1 (this spec):** `core` crate + minimal `pw` CLI + migration. No daemon/web/network.
- **SP2:** `pwvaultd` daemon — session agent over unix socket, auto-lock, systemd unit; CLI becomes a daemon client.
- **SP3:** Web UI served by the daemon on loopback; multi-user login; auto-lock.
- **SP4:** Raspberry Pi packaging — aarch64 cross-compile, systemd hardening, Tailscale docs.
- **SP5:** Cloudflare R2 backup/restore — manual `pw backup` / `pw restore` (depends only on SP1); scheduled/on-change auto-backup integrates with the SP2 daemon once it exists. See Appendix A.

Each sub-project gets its own spec → plan → implementation cycle. SP5 can start any time after SP1
(its manual path is independent of the daemon).

## 3. SP1 Scope

### In scope
- New `pwvault` Cargo **workspace** with two crates: `core` (library) and `cli` (`pw` binary).
- New **age-based encrypted vault format** using the identity/recipient model.
- **Financial-account structured data model** (flexible envelope + typed field kinds + TOTP).
- **Recovery recipient** support (optional second recipient generated at `init`).
- **One-time migration** from the old `.pwdb` format into the new vault.
- **Minimal stateless CLI**: prompts for the master password per command (`--password-stdin` for scripting).
- Removal of the OpenSSL dependency; all crypto via `age` + RustCrypto (pure Rust, Pi-friendly).

### Out of scope (later sub-projects)
- The `pwvaultd` daemon, persistent unlocked sessions, unix-socket RPC (SP2).
- Web UI, HTTP server, TLS, network auth (SP3).
- systemd units, cross-compilation, Pi hardening (SP4).
- Clipboard integration, sync, browser extensions.
- Editing UX beyond the minimal command set below.

## 4. Architecture

```
pwvault/                      # new Cargo workspace (separate from the Tauri app)
├── Cargo.toml                # [workspace] members = ["core", "cli"]
├── core/                     # pure logic library — no UI / network / framework deps
│   ├── src/lib.rs
│   ├── src/model.rs          # Vault, Entry, Field, Category, FieldKind
│   ├── src/crypto.rs         # age identity/recipient wrapping; unlock/lock
│   ├── src/vault.rs          # VaultStore: paths, load/save, add/get/remove/list
│   ├── src/totp.rs           # RFC 6238 code generation
│   ├── src/password.rs       # CSPRNG password generation (bias-mitigated)
│   ├── src/migrate.rs        # old .pwdb decoder (RustCrypto) → new Vault
│   └── src/error.rs          # thiserror domain errors
└── cli/                      # pw binary — thin, stateless client that embeds core
    └── src/main.rs           # clap command surface, rpassword prompts, output formatting
```

The old Tauri crate is left untouched on disk during SP1 (it stops being the product but is not
deleted until the web UI replaces it in SP3). SP1 introduces a parallel `pwvault/` tree.

### On-disk layout (per user)
```
~/.config/pwvault/
└── users/
    └── <username>/
        ├── identity.age      # user's X25519 identity, encrypted with master password (age scrypt/passphrase mode)
        ├── recipients.txt     # non-secret: public keys the vault is encrypted to [identity.pub, (recovery.pub)...]
        └── vault.age         # DB ciphertext, encrypted to the recipients in recipients.txt
```

`recipients.txt` holds only **public** recipient strings (`age1...`). It is required because the
recovery recipient's public key cannot be re-derived from the unlocked primary identity, so it must
be persisted for re-encryption on every save. The identity/vault files map onto age's model: a passphrase-protected **identity** and a **file encrypted
to recipients**. This cleanly replaces the old unauthenticated AES-CTR DEK wrapping with age's
authenticated, multi-recipient file-key wrapping.

### Unlock / lock flow
```
master password ──scrypt(passphrase)──▶ decrypt identity.age ──▶ X25519 identity
X25519 identity ──age decrypt──▶ vault.age ──▶ Vault (in memory)
save: serialize Vault ──age encrypt to recipients──▶ vault.age (atomic write: temp + rename)
```
In SP1 there is no persistent session, so "in memory" means for the duration of a single CLI
command. `zeroize` is used to wipe the master password and derived secrets on drop.

## 5. Data Model

Flexible envelope (few strongly-typed common fields) + a field table for account-type-specific data.
Serialized as **versioned JSON** inside the encrypted vault (`schema_version` enables future
model migrations without a format break).

```rust
struct Vault {
    schema_version: u32,          // starts at 1
    username: String,
    entries: Vec<Entry>,
}

struct Entry {
    id: Uuid,
    name: String,                 // unique label within the vault
    category: Category,           // Bank | CreditCard | Brokerage | Login | Crypto | Other
    institution: Option<String>,
    url: Option<String>,
    username: Option<String>,     // common login field
    password: Option<String>,     // common login field
    notes: Option<String>,
    tags: Vec<String>,
    totp_secret: Option<String>,  // base32 seed; first-class authenticator field
    fields: Vec<Field>,           // account-type-specific data
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

struct Field {
    label: String,                // e.g. "Account number", "Routing", custom label
    value: String,
    kind: FieldKind,              // drives display/masking
    secret: bool,                 // whether to mask by default
}

enum FieldKind {
    Text, Secret,
    AccountNumber, RoutingNumber, Iban, Swift,
    CardNumber, Cvv, Pin, Expiry, CardholderName,
    SecurityQuestion,             // paired Q/A stored as label=Q, value=A
    Custom,
}
```

Uniqueness: `name` is unique per vault (enforced on add). Adding a duplicate returns `EntryExists`.

## 6. Migration (old `.pwdb` → new vault)

The old format (reverse-engineered from the current code) is:
- `master_key = PBKDF2-HMAC-SHA256(password, salt = username, iterations = 100_000, len = 32)`
- File bytes: `[0..16] = nonce`, `[16..48] = wrapped DEK (AES-256-CTR)`, `[48..] = GCM blob (iv[12] | tag[16] | data)`
- `dek = AES-256-CTR-decrypt(master_key, nonce, wrapped_dek)`
- `db = AES-256-GCM-decrypt(dek, iv, data, tag, aad = b"Tauri PW Manager v0.0.1")`
- `db` deserializes (JSON) to `{ username, credentials: { <name>: { username, password } } }`

Migration command:
```
pw migrate --from <old.pwdb> --user <name>
```
1. Prompt for the **old** master password (or `--password-stdin`).
2. Decode + decrypt the old file using a **pure-RustCrypto** implementation
   (`pbkdf2`, `hmac`, `sha2`, `aes`, `ctr`, `aes-gcm`) — no OpenSSL, so it cross-compiles to aarch64.
3. Map each `{ name → { username, password } }` credential to an `Entry`
   with `category = Login`, `username`, `password`, `created_at = updated_at = now`.
4. Prompt for a **new** master password, run `init` semantics (generate identity, optional recovery
   recipient), and write `identity.age` + `vault.age` under `~/.config/pwvault/users/<name>/`.
5. The old file is read-only and left in place (never mutated/deleted).

If a vault already exists for `<name>`, `migrate` refuses unless `--force` is given.

## 7. CLI Surface (SP1)

All vault-touching commands prompt for the master password via `rpassword`, or read it from stdin
with `--password-stdin`. `--user <name>` selects the vault (required when more than one user exists).
`--json` switches machine-readable output where applicable.

| Command | Purpose |
| --- | --- |
| `pw init --user <name> [--recovery]` | Create identity + empty vault. `--recovery` generates a recovery identity, prints it **once**, and adds its public key as a second recipient. |
| `pw migrate --from <path> --user <name> [--force] [--recovery]` | Migrate an old `.pwdb` (see §6). |
| `pw list [--user <name>] [--json]` | List entry names / categories. |
| `pw add --user <name> [flags…]` | Add an entry (interactive prompts; flags for scripting). |
| `pw get <name> [--user <name>] [--field <label>] [--totp] [--show] [--json]` | Print an entry; `--field` prints one value; `--totp` prints the current TOTP code; `--show` reveals masked secret fields. |
| `pw rm <name> [--user <name>]` | Remove an entry. |
| `pw gen [--length N] [--symbols] [--no-digits] [--no-upper]` | Generate a password (CSPRNG, modulo-bias mitigated). |
| `pw users` | List local users (directories under `~/.config/pwvault/users/`). |

`get` prints secrets to stdout (no clipboard on a headless Pi). Values are shown unmasked only when
explicitly requested (`--field`, or `--show` for full detail); the default `get` masks secret fields.

## 8. Error Handling

`core::Error` via `thiserror` — no more collapsing everything into a single `Unexpected`:

```rust
enum Error {
    InvalidPassword,             // identity decryption failed
    EntryNotFound(String),
    EntryExists(String),
    VaultNotFound(String),
    VaultExists(String),
    UnsupportedSchemaVersion(u32),
    Corrupt(String),             // malformed vault / identity file
    Migration(String),           // old-format decode failure
    Io(#[from] std::io::Error),
    Age(String),                 // wraps age encrypt/decrypt errors
}
```

The CLI maps domain errors to friendly messages + non-zero exit codes (e.g. `InvalidPassword` → 1,
`EntryNotFound` → 3). Secrets are never logged. `identity.age`/`vault.age` are written atomically
(temp file + `rename`) to avoid corruption on interrupted writes, and created with `0600` permissions.

## 9. Dependencies

**core:** `age`, `serde`, `serde_json`, `uuid`, `chrono` (or `time`), `thiserror`, `zeroize`,
`totp-rs` (or hand-rolled RFC 6238 with `hmac`+`sha1`), and for migration only:
`pbkdf2`, `hmac`, `sha2`, `aes`, `ctr`, `aes-gcm`. **OpenSSL is removed.**

**cli:** `clap` (derive), `rpassword`, `anyhow`.

## 10. Testing (target ≥ 80%)

- **age roundtrip:** encrypt/decrypt a vault with the primary identity.
- **wrong password:** identity decryption fails → `InvalidPassword`.
- **recovery recipient:** a vault encrypted to `[identity, recovery]` decrypts with the recovery identity too.
- **migration golden test:** a test helper re-implements the *old* encryption to synthesize a known
  `.pwdb` byte blob (fixed key material), then asserts `migrate` produces the exact expected `Vault`.
  Include a byte-length/edge-case test mirroring the current `from_bytes` tests.
- **TOTP:** RFC 6238 published test vectors.
- **password generation:** alphabet membership + exact length + option flags.
- **schema versioning:** a vault with `schema_version` > current → `UnsupportedSchemaVersion`;
  round-trips preserve version.
- **model:** duplicate `name` → `EntryExists`; add/get/remove/list behavior.

## 11. Risks & Mitigations

- **Migration correctness (data loss):** the old file is read-only; migration writes to a new
  directory. Golden test locks the decode path. User verifies with `pw list` before trusting it.
- **Cross-compile friction on aarch64:** removing OpenSSL in favor of `age` + RustCrypto (pure Rust)
  is the key enabler; validated properly in SP4 but the dependency choice is made here.
- **Secret hygiene:** `zeroize` on master password + derived key material; `0600` file perms; atomic writes.
- **Scope creep from later SPs:** daemon/web/session concerns are explicitly deferred; the SP1 CLI is
  intentionally stateless.

## 12. Success Criteria

1. `cargo test` green in the new workspace with ≥ 80% coverage on `core`.
2. `pw migrate --from ~/.config/tauri-pw-manager/wangtong.pwdb --user wangtong` produces a working
   vault under `~/.config/pwvault/users/wangtong/`, and `pw list --user wangtong` shows the migrated
   entries.
3. `pw init --recovery` prints a recovery key that can independently decrypt the vault.
4. `pw get <entry> --totp` produces valid codes for an entry with a TOTP seed.
5. No OpenSSL dependency; `core` has no UI/network/framework dependencies.

---

## Appendix A — SP5: Cloudflare R2 Backup/Restore (design summary)

Captured now so the SP1 format stays backup-friendly; expanded into its own spec when SP5 starts.

**Key insight — zero-knowledge by construction.** `identity.age` and `vault.age` are already
age-encrypted, self-contained files. They are uploaded to R2 **as-is**; Cloudflare never sees
plaintext or keys. No extra client-side encryption layer is needed — the age files *are* the
encryption boundary.

**Decisions:**

| Aspect | Choice |
| --- | --- |
| Trigger / ownership | Manual CLI first (`pw backup` / `pw restore`); scheduled + on-change auto-backup added in the SP2 daemon. |
| Layering | `core` exposes a `BackupBackend` trait (offline-pure); the R2/S3 implementation lives in a separate module/crate so `core` keeps no network deps. |
| Backup contents | Both `identity.age` + `vault.age` per user. Fresh-machine restore needs only **master password + R2 credentials**. |
| Retention | Timestamped object keys, keep last **N** (default 30); older versions pruned. Enables rollback across corruption / accidental delete / ransomware. |
| Transport | R2 S3-compatible API via a Rust S3 client (`object_store` / `aws-sdk-s3` / `rusty-s3` — decide at SP5). |
| Credentials | R2 **scoped API token** (single bucket, least privilege), stored **outside** the vault in `~/.config/pwvault/backup.toml` (`0600`) or env vars — so restore works before any vault exists. |
| Object key layout | `pwvault/<username>/<file>/<utc-timestamp>.age` (per-user prefix; supports multi-user family instances and future multi-device sync). |

**`BackupBackend` trait sketch (SP5, not SP1):**
```rust
trait BackupBackend {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), BackupError>;
    fn get(&self, key: &str) -> Result<Vec<u8>, BackupError>;
    fn list(&self, prefix: &str) -> Result<Vec<BackupObject>, BackupError>;
    fn delete(&self, key: &str) -> Result<(), BackupError>;
}
```

**SP1 implication (only this):** vault/identity files must remain **self-contained and atomically
written** (already required in §8) so a backup is always a consistent snapshot. No other SP1 change.

**Restore flow (SP5):** read R2 creds from config → `list` timestamped versions for the user →
pick latest (or a chosen timestamp) → download `identity.age` + `vault.age` → write under
`~/.config/pwvault/users/<name>/` → unlock with master password to verify.
