#!/usr/bin/env bash
# Build pwvault from the rsync'd source and (re)install the systemd --user service.
# Idempotent; runs entirely as the invoking user — no sudo. Intended to be run
# from the repo root on the Pi (deploy.sh does this over ssh).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."   # repo root

# 1. Ensure the Rust toolchain (user-level, no sudo).
# Pick up an already-installed user toolchain first: non-interactive ssh has no
# ~/.cargo/bin on PATH, and without this the check below reinstalls rustup.
# shellcheck disable=SC1091
[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"
# rustup/toolchain downloads go through a mainland-friendly mirror by default.
export RUSTUP_DIST_SERVER="${RUSTUP_DIST_SERVER:-https://rsproxy.cn}"
export RUSTUP_UPDATE_ROOT="${RUSTUP_UPDATE_ROOT:-https://rsproxy.cn/rustup}"
if ! command -v cargo >/dev/null 2>&1; then
  echo "==> installing rustup (user-level)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi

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
# Enable the service too so the web UI is up at boot (not only lazily on first
# CLI connection). Socket activation still lets the CLI reach a stopped daemon.
systemctl --user enable pwvaultd.service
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
