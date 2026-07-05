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
