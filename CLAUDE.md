# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

pwvault is a headless-first password manager: a Rust `core` library, a `pw` CLI, and
a `pwvaultd` session daemon that also serves a local web UI. It runs as a systemd
`--user` service on a Raspberry Pi, with scheduled encrypted backups to Cloudflare R2.

There is no desktop GUI. The project started as a fork of a Tauri app; that app was
removed in SP7 and the current code shares no implementation with it.

## Development Commands

```bash
cargo build --release   # builds the whole workspace
cargo test              # run all tests
cargo run -p pwvault-cli -- --help

./deploy/deploy.sh      # rsync + build + install on the Pi (PWVAULT_PI=pi-hc)
```

## Workspace Layout

| Crate | Path | Responsibility |
|---|---|---|
| `pwvault-core` | `core/` | age X25519 crypto, vault model, entry storage, TOTP, password generation, `.pwdb` migration |
| `pwvault-protocol` | `protocol/` | Length-prefixed frame protocol and request/response messages between CLI and daemon |
| `pwvault-backup` | `backup/` | Cloudflare R2 (S3-compatible) backup client |
| `pwvaultd` | `daemon/` | Session daemon: unix socket server, session lifetime, idle lock, scheduled auto-backup, htmx web UI |
| `pwvault-cli` | `cli/` | The `pw` binary — talks to the daemon, falls back to direct vault access |

## Cryptography

- Vault entries are encrypted with **age** (X25519 recipients), not a hand-rolled scheme.
- The master password unlocks an age identity; the identity decrypts the vault.
- An optional recovery identity can be generated at `pw init --recovery`.
- `core/src/migrate.rs` performs a one-way import of the legacy `.pwdb` format
  (PBKDF2 + AES-256-GCM). The source path is passed in via `pw migrate --from`,
  typically `~/.config/tauri-pw-manager/<name>.pwdb`.
- **Never change `AAD_MESSAGE` in `core/src/migrate.rs`.** The literal
  `b"Tauri PW Manager v0.0.1"` is the AES-GCM additional authenticated data baked
  into every existing legacy vault file. Renaming it breaks migration for all of
  them. It is a wire-format constant, not a branding string.

## Data Locations

- Vaults: `~/.config/pwvault/users/<name>/`
- Backup config: `~/.config/pwvault/backup.toml` (R2 credentials — never commit)
- Daemon socket: `$XDG_RUNTIME_DIR/pwvault/pwvaultd.sock`
- Web UI: `127.0.0.1:7177`, loopback only, reached over an SSH tunnel

## Deployment

`deploy/deploy.sh` rsyncs the repo to `~/workspace/pwvault/` on the Pi and runs
`deploy/pi-install.sh` there, which `cargo install`s both binaries into `~/.cargo/bin`
and installs the systemd user units from `deploy/systemd/`. Both scripts are
idempotent and never touch vault data. See `DEPLOY.md`.

The systemd units use `%h`-relative paths, so they are independent of where the
repo lives.

Note: `journalctl --user` does not work on the Pi (the user is not in the
`systemd-journal` group). Use `systemctl --user status pwvaultd` to read recent
log lines.

## Constraints

- The daemon binds loopback only and refuses non-loopback addresses.
- `cargo install --locked` is used on the Pi, so `Cargo.lock` **must stay tracked**.
- No secrets in the repo. R2 credentials live in `~/.config/pwvault/backup.toml`.
- Add tests alongside any change to crypto, vault serialization, or the wire protocol.

## Planning Docs

Specs live in `docs/superpowers/specs/`, plans in `docs/superpowers/plans/`,
numbered SP1–SP7.
