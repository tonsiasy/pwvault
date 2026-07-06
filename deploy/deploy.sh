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
