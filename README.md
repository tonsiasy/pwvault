# pwvault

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

## Web UI (SP3)

Set `PWVAULT_HTTP_ADDR` to serve a loopback web UI from the daemon:

    PWVAULT_HTTP_ADDR=127.0.0.1:7177 pwvaultd    # or via the systemd unit

Then browse to http://127.0.0.1:7177 (over an SSH tunnel or Tailscale for remote
access — the server refuses to bind non-loopback addresses and uses no TLS on the
loopback hop). Log in with your username + master password; the browser shares the
same unlocked session and 15-minute idle auto-lock as the CLI. `lock` logs out.

## Backup / restore (SP5)

Configure R2 credentials once in `~/.config/pwvault/backup.toml` (chmod 0600):

    [r2]
    account_id = "<cloudflare-account-id>"
    access_key_id = "<r2-token-access-key>"
    secret_access_key = "<r2-token-secret>"
    bucket = "<your-r2-bucket>"

Use a **scoped R2 API token** limited to that bucket. Then:

    pw --user <name> backup [--keep 30]          # upload a timestamped backup, prune old ones
    pw --user <name> restore --list              # list available backups (newest first)
    pw --user <name> restore [--timestamp <ts>]  # download latest (or a specific) backup
    pw --user <name> restore --force             # overwrite an existing local vault

Only the age-encrypted files are uploaded — R2 never sees your master password or any
plaintext. The config holds R2 credentials only; keep it out of the vault directory.

**Scheduled auto-backup (daemon):** set `PWVAULT_BACKUP_INTERVAL_SECS` (and optionally
`PWVAULT_BACKUP_KEEP`, default 30) and `pwvaultd` backs up every on-disk vault to R2 on
that interval — no unlock needed (it uploads ciphertext). Unset ⇒ disabled. A missing
`backup.toml` or an R2 error is logged and skipped; the daemon never crashes.

## Origin

Originally started from [AxlLind/tauri-pw-manager](https://github.com/AxlLind/tauri-pw-manager).
The current codebase is a rewrite — age X25519 encryption, a headless daemon with
a web UI, and no Tauri. The original MIT license and copyright are retained in
`LICENSE`; `pw migrate` can still import a vault from the original `.pwdb` format.
