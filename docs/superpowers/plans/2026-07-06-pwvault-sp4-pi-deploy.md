# pwvault SP4 — Raspberry Pi Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deploy pwvault to a Raspberry Pi as a hardened systemd `--user` service, built natively on the Pi from an rsync'd source tree, with graceful shutdown and SSH-tunnel web access.

**Architecture:** One Rust change (SIGTERM/SIGINT graceful shutdown in the daemon), plus a `deploy/` toolkit: a dev-side `deploy.sh` (rsync → trigger), a Pi-side idempotent `pi-install.sh` (rustup if needed → `cargo install` → systemd `--user` enable), hardened unit files, and `DEPLOY.md`. Verified live on the real Pi over `ssh pi-hc`.

**Tech Stack:** Rust (`tokio::signal`), bash (`set -euo pipefail`), systemd `--user` units, rsync/ssh. No sudo, no cross-compilation.

**Spec:** `docs/superpowers/specs/2026-07-06-pwvault-sp4-pi-deploy-design.md`
**Target (verified):** Pi 5, aarch64, Debian 13, systemd 257, user `wangtong`, `Linger=yes`, `gcc` present, `rustup` absent.

---

## File Structure

```
pwvault/daemon/
├── Cargo.toml              # MODIFY: add "signal" to tokio features
└── src/
    ├── main.rs             # MODIFY: select on shutdown signal; wipe sessions on exit
    └── shutdown.rs         # NEW: async signal() future (SIGTERM/SIGINT)
deploy/                     # NEW (repo root)
├── deploy.sh               # dev-side: rsync + trigger remote install
├── pi-install.sh           # Pi-side: toolchain + cargo install + systemd --user
└── systemd/
    ├── pwvaultd.socket      # hardened socket unit
    └── pwvaultd.service     # hardened service unit
pwvault/DEPLOY.md           # NEW: deploy/access/uninstall docs
```

---

## Task 1: Daemon graceful shutdown

**Files:**
- Create: `pwvault/daemon/src/shutdown.rs`
- Modify: `pwvault/daemon/src/main.rs`, `pwvault/daemon/Cargo.toml`

- [ ] **Step 1: Add the `signal` tokio feature**

Edit `pwvault/daemon/Cargo.toml`, the tokio line, to add `"signal"`:
```toml
tokio = { version = "1", features = ["rt-multi-thread", "net", "io-util", "time", "macros", "signal"] }
```

- [ ] **Step 2: Create the shutdown module**

Create `pwvault/daemon/src/shutdown.rs`:
```rust
//! Graceful-shutdown signal handling.

/// Resolves when the process receives SIGTERM or SIGINT (Ctrl-C).
/// Used by `main` to stop the servers and wipe in-memory sessions cleanly.
pub async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // If either handler can't be installed, fall back to never resolving
        // (the servers still run; we just won't catch that particular signal).
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => return std::future::pending::<()>().await,
        };
        let mut interrupt = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(_) => return std::future::pending::<()>().await,
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = interrupt.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
```

- [ ] **Step 3: Rewire `main` to select on shutdown and wipe sessions**

Replace `pwvault/daemon/src/main.rs` with:
```rust
mod dispatch;
mod peer;
mod server;
mod session;
mod shutdown;
mod web;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use dispatch::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let idle = std::env::var("PWVAULT_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(900);
    let state = Arc::new(AppState {
        store: pwvault_core::vault::VaultStore::open_default()?,
        sessions: Mutex::new(session::SessionStore::new(Duration::from_secs(idle))),
    });

    let http = std::env::var("PWVAULT_HTTP_ADDR").ok();
    let unix = server::run(state.clone());

    let result = match http {
        Some(addr) => {
            let addr: std::net::SocketAddr = addr
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid PWVAULT_HTTP_ADDR"))?;
            let web = web::serve(addr, web::WebState::new(state.clone()));
            tokio::select! {
                r = unix => r,
                r = web => r,
                _ = shutdown::signal() => Ok(()),
            }
        }
        None => {
            tokio::select! {
                r = unix => r,
                _ = shutdown::signal() => Ok(()),
            }
        }
    };

    // On any exit path (signal or a server ending), wipe unlocked vaults from memory.
    {
        let mut s = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let _ = s.lock_all();
    }
    result
}
```

- [ ] **Step 4: Build, test, lint**

Run: `cd pwvault && cargo build -p pwvaultd && cargo test -p pwvaultd 2>&1 | tail -5`
Expected: builds; all existing daemon tests still pass (this change is wiring; `SessionStore::lock_all` is already unit-tested). Kill stray daemons after: `pkill -f 'target/debug/pwvaultd' || true`.
Run: `cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings`
Expected: clean.

- [ ] **Step 5: Commit**

```bash
git add pwvault/daemon/src/shutdown.rs pwvault/daemon/src/main.rs pwvault/daemon/Cargo.toml
git commit -m "feat(daemon): graceful SIGTERM/SIGINT shutdown that wipes in-memory sessions"
```

---

## Task 2: Hardened systemd `--user` units

**Files:**
- Create: `deploy/systemd/pwvaultd.socket`, `deploy/systemd/pwvaultd.service`

- [ ] **Step 1: Socket unit**

Create `deploy/systemd/pwvaultd.socket`:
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

- [ ] **Step 2: Service unit (hardened)**

Create `deploy/systemd/pwvaultd.service`:
```ini
[Unit]
Description=pwvault session daemon
Requires=pwvaultd.socket
After=pwvaultd.socket

[Service]
Type=simple
ExecStart=%h/.cargo/bin/pwvaultd --systemd
Environment=PWVAULT_HTTP_ADDR=127.0.0.1:7177
Environment=PWVAULT_IDLE_SECS=900
KillSignal=SIGTERM
TimeoutStopSec=5

# --- Hardening (validated live on the Pi; any directive that blocks startup is trimmed) ---
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=%h/.config/pwvault
PrivateTmp=yes
ProtectControlGroups=yes
ProtectKernelTunables=yes
RestrictAddressFamilies=AF_UNIX AF_INET
RestrictNamespaces=yes
LockPersonality=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=default.target
```
Notes: `ProtectSystem=strict` makes the filesystem read-only except `ReadWritePaths` (the vault dir), while keeping `%h/.cargo/bin/pwvaultd` readable/executable — so we deliberately do NOT use `ProtectHome` (`=tmpfs` would hide the binary; `=read-only` is redundant with `strict`). `AF_INET` is required for the loopback HTTP listener; `AF_UNIX` for the CLI socket.

- [ ] **Step 3: Validate the unit files syntactically**

Run: `systemd-analyze verify deploy/systemd/pwvaultd.service 2>&1 || echo "systemd-analyze unavailable on dev host (validated on the Pi in Task 6)"`
Expected: no errors, or the "unavailable" note on macOS (systemd is Linux-only; real validation happens live on the Pi).

- [ ] **Step 4: Commit**

```bash
git add deploy/systemd/
git commit -m "feat(deploy): hardened systemd --user socket + service units"
```

---

## Task 3: Pi-side install script

**Files:**
- Create: `deploy/pi-install.sh`

- [ ] **Step 1: Write the script**

Create `deploy/pi-install.sh`:
```bash
#!/usr/bin/env bash
# Build pwvault from the rsync'd source and (re)install the systemd --user service.
# Idempotent; runs entirely as the invoking user — no sudo. Intended to be run
# from the repo root on the Pi (deploy.sh does this over ssh).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."   # repo root

# 1. Ensure the Rust toolchain (user-level, no sudo).
if ! command -v cargo >/dev/null 2>&1; then
  echo "==> installing rustup (user-level)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

# 2. Build + install both binaries into ~/.cargo/bin.
echo "==> cargo install (first run compiles the whole tree; can take a few minutes)"
cargo install --path pwvault/daemon --locked --force
cargo install --path pwvault/cli --locked --force

# 3. Ensure the vault dir exists so the service's ReadWritePaths= resolves.
mkdir -p "$HOME/.config/pwvault"

# 4. Install the systemd --user units.
unit_dir="$HOME/.config/systemd/user"
mkdir -p "$unit_dir"
cp deploy/systemd/pwvaultd.socket "$unit_dir/"
cp deploy/systemd/pwvaultd.service "$unit_dir/"

systemctl --user daemon-reload
systemctl --user enable --now pwvaultd.socket
systemctl --user restart pwvaultd.service   # pick up a freshly built binary

# 5. Health check (socket activation brings the service up on first request).
echo "==> health check"
for _ in $(seq 1 10); do
  if curl -fsS --max-time 3 http://127.0.0.1:7177/health >/dev/null 2>&1; then
    echo "pwvaultd is up (http://127.0.0.1:7177)"
    exit 0
  fi
  sleep 1
done
echo "WARNING: health check failed; inspect: systemctl --user status pwvaultd" >&2
exit 1
```

- [ ] **Step 2: Make executable + shellcheck**

Run:
```bash
chmod +x deploy/pi-install.sh
shellcheck deploy/pi-install.sh 2>&1 || bash -n deploy/pi-install.sh && echo "syntax OK"
```
Expected: shellcheck clean (or, if shellcheck isn't installed, `bash -n` reports no syntax errors).

- [ ] **Step 3: Commit**

```bash
git add deploy/pi-install.sh
git commit -m "feat(deploy): idempotent Pi-side install script (rustup + cargo install + systemd)"
```

---

## Task 4: Dev-side deploy script

**Files:**
- Create: `deploy/deploy.sh`

- [ ] **Step 1: Write the script**

Create `deploy/deploy.sh`:
```bash
#!/usr/bin/env bash
# Deploy pwvault to the Raspberry Pi: rsync the source, then build+install remotely.
# Run from anywhere; operates on the repo this script lives in. No sudo.
set -euo pipefail

PI="${PWVAULT_PI:-pi-hc}"
REMOTE_DIR="workspace/tauri-pw-manager"   # relative to the Pi user's home

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> ensuring remote dir ~/$REMOTE_DIR on $PI"
ssh "$PI" "mkdir -p ~/$REMOTE_DIR"

echo "==> rsync $root/ -> $PI:~/$REMOTE_DIR/ (excluding target/.git/node_modules)"
rsync -az --delete \
  --exclude target \
  --exclude .git \
  --exclude node_modules \
  --exclude ui/build \
  "$root"/ "$PI:$REMOTE_DIR/"

echo "==> building + installing on $PI"
ssh "$PI" "cd ~/$REMOTE_DIR && bash deploy/pi-install.sh"

cat <<EOF

Deploy complete. Reach the web UI over an SSH tunnel from this machine:

    ssh -L 7177:localhost:7177 $PI
    # then open http://localhost:7177 in your browser

EOF
```
The `--delete` only affects `~/$REMOTE_DIR/`; the vault at `~/.config/pwvault/` is never a target.

- [ ] **Step 2: Executable + shellcheck**

Run:
```bash
chmod +x deploy/deploy.sh
shellcheck deploy/deploy.sh 2>&1 || bash -n deploy/deploy.sh && echo "syntax OK"
```
Expected: clean / no syntax errors.

- [ ] **Step 3: Commit**

```bash
git add deploy/deploy.sh
git commit -m "feat(deploy): dev-side rsync+trigger deploy script"
```

---

## Task 5: DEPLOY.md

**Files:**
- Create: `pwvault/DEPLOY.md`

- [ ] **Step 1: Write the doc**

Create `pwvault/DEPLOY.md`:
```markdown
# Deploying pwvault to a Raspberry Pi

pwvault runs as a systemd **user** service on the Pi (built natively — no cross-
compilation). The web UI binds to loopback only; reach it over an SSH tunnel.

## Deploy / update

From this repo on your dev machine:

    PWVAULT_PI=pi-hc ./deploy/deploy.sh

This rsyncs the source to `~/workspace/tauri-pw-manager/` on the Pi, installs the
Rust toolchain on first run, builds and installs `pwvaultd` + `pw` into
`~/.cargo/bin`, and enables the socket-activated `pwvaultd` user service. Re-run it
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
```

- [ ] **Step 2: Commit**

```bash
git add pwvault/DEPLOY.md
git commit -m "docs(deploy): add DEPLOY.md (deploy/access/vault/uninstall)"
```

---

## Task 6: Live verification on the Pi

This task runs the real deploy against `pi-hc` and verifies it end to end. It is the integration test for SP4. Do NOT skip — the systemd hardening set is only truly validated here.

- [ ] **Step 1: Run the deploy**

Run: `PWVAULT_PI=pi-hc ./deploy/deploy.sh`
Expected: rsync completes; on the Pi rustup installs (first run), both binaries `cargo install`, units install, and the health check prints `pwvaultd is up`. First run may take several minutes for the release build.

If the service fails to start, inspect on the Pi and trim the offending hardening directive:
```bash
ssh pi-hc 'systemctl --user status pwvaultd; journalctl --user -u pwvaultd -e --no-pager | tail -30'
```
Common culprit: a `SystemCallFilter`/`RestrictAddressFamilies`/`ProtectSystem` directive. Remove or relax the specific one in `deploy/systemd/pwvaultd.service`, re-run `./deploy/deploy.sh`, and record what was trimmed in a comment in the unit file.

- [ ] **Step 2: Verify socket activation + health**

Run:
```bash
ssh pi-hc 'systemctl --user is-enabled pwvaultd.socket; systemctl --user is-active pwvaultd.service; curl -fsS --max-time 3 http://127.0.0.1:7177/health && echo " <- health OK"'
```
Expected: `enabled`, `active`, and `ok <- health OK`.

- [ ] **Step 3: Verify the web UI over the tunnel**

Run (from the dev machine, non-interactive tunnel + fetch + close):
```bash
ssh -f -L 17177:localhost:7177 pi-hc "sleep 8" && sleep 1 && \
  curl -fsS --max-time 4 http://localhost:17177/login | grep -q "Unlock a vault" && echo "web UI reachable over tunnel"
```
Expected: `web UI reachable over tunnel`.

- [ ] **Step 4: Verify graceful shutdown**

Run:
```bash
ssh pi-hc 'systemctl --user stop pwvaultd.service; sleep 1; systemctl --user is-active pwvaultd.service || echo "stopped cleanly"; pgrep -u "$USER" pwvaultd || echo "no stray pwvaultd"'
```
Expected: `stopped cleanly` and `no stray pwvaultd` (the SIGTERM handler exited within `TimeoutStopSec`). Then restart via socket activation:
```bash
ssh pi-hc 'curl -fsS --max-time 3 http://127.0.0.1:7177/health && echo " <- reactivated"'
```
Expected: `ok <- reactivated` (socket activation restarts the service on demand).

- [ ] **Step 5: Commit any hardening trims from Step 1**

```bash
git add deploy/systemd/pwvaultd.service
git commit -m "fix(deploy): trim systemd directives that blocked startup on the Pi" || echo "no trims needed"
```

---

## Self-Review Notes (for the implementer)

- **Spec coverage:** graceful shutdown (T1), hardened units (T2), Pi installer (T3), dev deploy script (T4), DEPLOY.md (T5), live verification incl. socket activation + tunnel + graceful stop (T6). Out-of-scope (cross-compile, Tailscale install, R2) absent.
- **Zero sudo:** rustup, cargo, and `systemctl --user` are all user-level; the scripts never call sudo.
- **Vault safety:** rsync `--delete` is scoped to `~/workspace/tauri-pw-manager/`; `~/.config/pwvault/` is never a destination and is only touched by the manual `scp` step in DEPLOY.md.
- **Known live-validation point:** the systemd hardening set (esp. `SystemCallFilter`, `RestrictAddressFamilies`, `ProtectSystem=strict`) is confirmed on the Pi in T6; any directive that blocks startup is trimmed there with a comment. `ProtectHome` is intentionally omitted (would hide the in-home binary).
- **The one code change (T1)** is wiring around the already-tested `SessionStore::lock_all`; signal delivery is validated live in T6 Step 4, not via a flaky in-process signal test.
- **Consistency:** unit `ExecStart=%h/.cargo/bin/pwvaultd` matches where `pi-install.sh` installs it; `PWVAULT_HTTP_ADDR=127.0.0.1:7177` matches the health-check and tunnel ports throughout.
