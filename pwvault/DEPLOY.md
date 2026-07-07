# Deploying pwvault to a Raspberry Pi

pwvault runs as a systemd **user** service on the Pi (built natively — no cross-
compilation). The web UI binds to loopback only; reach it over an SSH tunnel.

## Deploy / update

From this repo on your dev machine:

    PWVAULT_PI=pi-hc ./deploy/deploy.sh

This rsyncs the source to `~/workspace/tauri-pw-manager/` on the Pi, installs the
Rust toolchain on first run, builds and installs `pwvaultd` + `pw` into
`~/.cargo/bin`, and enables the `pwvaultd` user service — started at boot so the web
UI is always up, with socket activation so the CLI can also reach it. Re-run it
any time to update — it is idempotent and never touches your vault data.

`PWVAULT_PI` defaults to `pi-hc` (your SSH host alias).

## Access the web UI

    ssh -L 7177:localhost:7177 pi-hc
    # then browse http://localhost:7177

Log in with your username + master password. The browser shares the same unlocked
session and 15-minute idle auto-lock as the CLI. There is no TLS on the loopback
hop — the SSH tunnel provides transport security. (For always-on access without an
SSH session, Tailscale is an option; not installed by these scripts.)

## Put your vault on the Pi

The Pi has its own `~/.config/pwvault/`. Copy your age-encrypted vault over (the
files are encrypted; the master password is still required to unlock on the Pi):

    ssh pi-hc 'mkdir -p ~/.config/pwvault/users'
    scp -r ~/.config/pwvault/users/wangtong pi-hc:~/.config/pwvault/users/
    ssh pi-hc 'systemctl --user restart pwvaultd'

Alternatively, create a fresh vault on the Pi: `ssh pi-hc` then
`pw --user wangtong init` (or `pw --user wangtong migrate --from <old.pwdb>`).

## Manage the service

    ssh pi-hc
    systemctl --user status pwvaultd
    systemctl --user restart pwvaultd
    systemctl --user stop pwvaultd        # graceful; wipes in-memory sessions
    journalctl --user -u pwvaultd -e      # logs

## Uninstall

    ssh pi-hc
    systemctl --user disable --now pwvaultd.socket pwvaultd.service
    rm ~/.config/systemd/user/pwvaultd.{socket,service}
    systemctl --user daemon-reload
    rm ~/.cargo/bin/pwvaultd ~/.cargo/bin/pw
    # your vault at ~/.config/pwvault/ is left untouched

## Security notes

- The daemon binds only `127.0.0.1` and refuses non-loopback addresses.
- Cookies are `HttpOnly` + `SameSite=Strict`; secrets are fetched on demand and
  never pre-rendered into the page.
- The service runs hardened (`ProtectSystem=strict`, `NoNewPrivileges`, a syscall
  filter, restricted address families) as your user account — no root.

## Backups

`pw backup` / `pw restore` push the encrypted vault to Cloudflare R2. See the
"Backup / restore" section of README.md. On the Pi, put `backup.toml` at
`~/.config/pwvault/backup.toml`.

For hands-off backups, let the daemon do it: uncomment the
`PWVAULT_BACKUP_INTERVAL_SECS`/`PWVAULT_BACKUP_KEEP` lines in
`deploy/systemd/pwvaultd.service` (e.g. `86400` for daily), redeploy, and `pwvaultd`
backs up every vault on that interval. Or run `pw --user <name> backup` manually / from cron.
