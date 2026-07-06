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

## Storage

`~/.config/pwvault/users/<name>/` holds `identity.age` (passphrase-encrypted key),
`recipients.txt` (public recipients), and `vault.age` (encrypted database).
Override the root with `PWVAULT_HOME`.

## Roadmap

SP2 daemon · SP3 web UI · SP4 Raspberry Pi packaging · SP5 Cloudflare R2 backup/restore.
See `../docs/superpowers/specs/2026-07-05-pwvault-core-cli-migration-design.md`.
