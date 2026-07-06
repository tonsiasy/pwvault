# pwvault — SP4: Raspberry Pi Deployment

**Date:** 2026-07-06
**Status:** Design approved (pending written-spec review)
**Sub-project:** SP4 of 5 (see SP1 spec Roadmap)
**Depends on:** SP1–SP3 (all merged to `main`).

## TL;DR (中文摘要)

把 pwvault 部署到树莓 Pi（Pi 5 / 16GB / Debian 13 / aarch64，用户 `wangtong`，`Linger=yes`）。**在 Pi 上原生编译**（纯 Rust，无交叉编译），一条 `deploy/deploy.sh` 从开发机 `rsync` 工作树到 Pi 再触发幂等的 `deploy/pi-install.sh`（缺 rustup 就用户级安装 → `cargo install` daemon+cli → 装并启用 systemd **--user** units）。服务用 socket 激活 + loopback HTTP，units 带加固指令。给 daemon 加 **SIGTERM 优雅关停**（锁全部会话再退出，顺带了结 SP2/SP3 终审的 `tokio::select` 失败模式）。远程访问走 **SSH 隧道**（文档化）。全程零 sudo。`~/.config/pwvault/` 的真实 vault 数据由部署脚本严格排除、绝不触碰。

---

## 1. Target Environment (verified via `ssh pi-hc`)

| Fact | Value |
| --- | --- |
| Host / arch | `pi`, aarch64 (Pi 5, BCM2712) |
| OS | Debian 13 (trixie), systemd 257 |
| User | `wangtong`, uid 1000, `HOME=/home/wangtong`, `XDG_RUNTIME_DIR=/run/user/1000` |
| Linger | **yes** (systemd `--user` services run without an active login) |
| Toolchain | `gcc`/`cc` present; **rustup/cargo absent** (install user-level) |
| Privileges | passwordless sudo available, but **SP4 needs no sudo** (all user-level) |
| Misc | `git`, `curl` present; **no Tailscale**; 4 cores, 15 GiB RAM |

## 2. Decisions (SP4 brainstorming)

| Decision | Choice |
| --- | --- |
| Build strategy | **Native on the Pi** (rsync source → build there). No cross-compilation. |
| Code transfer | **`rsync` from dev machine** to `~/workspace/tauri-pw-manager/` on the Pi (excludes `target/`, `.git`; never touches vault data). No public git remote. |
| Pi vault setup | **`scp` the age-encrypted vault files** from the dev machine (primary); fresh `init`/`migrate` on the Pi is the documented alternative. |
| Service form | **systemd `--user`** service + socket activation (Linger already on), matching SP2/SP3's `$XDG_RUNTIME_DIR/pwvault/pwvaultd.sock`. |
| Remote access | **SSH tunnel** (documented): `ssh -L 7177:localhost:7177 pi-hc`. Tailscale mentioned as optional, not installed. |
| Binaries | `cargo install --path` → `~/.cargo/bin/{pwvaultd,pw}` (CLI finds `pwvaultd` as its sibling). |
| Privilege | Zero sudo (rustup, cargo, systemd `--user` are all user-level). |

## 3. Scope

### In scope
- **Graceful shutdown** in `pwvaultd`: handle SIGTERM/SIGINT → lock all sessions (zeroize) → clean exit 0. Restore the tokio `signal` feature (dropped in SP3) and make `main`'s server composition select on the shutdown signal (resolves the SP2/SP3 review note about `tokio::select!` silently dropping the other server).
- **`deploy/` scripts:**
  - `deploy/deploy.sh` (dev-side): rsync the repo to the Pi, then `ssh` in to run the installer.
  - `deploy/pi-install.sh` (Pi-side): idempotent — install rustup if missing, `cargo install` both binaries, install + enable + restart the systemd `--user` units.
- **Hardened systemd `--user` units** in `deploy/systemd/`: `pwvaultd.socket` + `pwvaultd.service` (HTTP env, hardening directives, `KillSignal=SIGTERM`).
- **`pwvault/DEPLOY.md`**: deploy/update/uninstall, SSH-tunnel access, first-run vault setup on the Pi, verification checklist.
- **Live verification** on the real Pi (we have access): service starts via socket activation, web UI reachable over the tunnel, `systemctl --user stop` exits gracefully.

### Out of scope (later / adjacent)
- Cross-compilation (superseded by native build).
- Tailscale install/config (documented as an option; not implemented).
- R2 backup (SP5).
- Any change to `core`/`protocol`/web behavior beyond the daemon shutdown handler.

## 4. Graceful Shutdown (the only code change)

Add `daemon/src/shutdown.rs` exposing an async `signal()` future that resolves on SIGTERM or SIGINT (via `tokio::signal::unix::signal`). Rewire `main`:
```rust
let shutdown = shutdown::signal();
tokio::select! {
    r = unix => r,
    r = web => r,       // only present when PWVAULT_HTTP_ADDR is set
    _ = shutdown => {   // SIGTERM/SIGINT
        let mut s = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let _ = s.lock_all();   // zeroize all held vaults
        Ok(())
    }
}
```
Re-add `signal` to the daemon's tokio features. `KillSignal=SIGTERM` + `TimeoutStopSec=5s` in the unit make `systemctl --user stop` trigger this path. This turns the previously-implicit "one server future ends → process exits" into an intentional, documented shutdown that also wipes in-memory secrets.

**Testing:** a unit test that the shutdown handler locks sessions given a populated store (call the same `lock_all` logic), plus live verification that `systemctl --user stop pwvaultd` exits 0 within the timeout and no `pwvaultd` remains. (Delivering an actual SIGTERM to a spawned child in an integration test is added if it proves reliable; otherwise the live check is the gate.)

## 5. Deploy Scripts

### `deploy/deploy.sh` (runs on the dev machine)
```
1. Rsync the repo to the Pi (exclude target/, .git/, node_modules/, ui/build/):
   rsync -az --delete --exclude target --exclude .git --exclude node_modules \
     ./ pi-hc:~/workspace/tauri-pw-manager/
   (--delete scoped to ~/workspace/tauri-pw-manager/ only; ~/.config/pwvault/ is never a target.)
2. ssh pi-hc 'cd ~/workspace/tauri-pw-manager && bash deploy/pi-install.sh'
3. Print the SSH-tunnel one-liner for accessing the web UI.
```
Host is `pi-hc` (the user's SSH alias); the script takes it as `${PWVAULT_PI:-pi-hc}`.

### `deploy/pi-install.sh` (runs on the Pi, idempotent)
```
1. Ensure Rust: if ! command -v cargo; then
     curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
     source "$HOME/.cargo/env"
   fi
2. Build + install (uses the rsynced Cargo.lock for reproducibility):
   cargo install --path pwvault/daemon --locked --force
   cargo install --path pwvault/cli    --locked --force
3. Install units:
   mkdir -p ~/.config/systemd/user
   cp deploy/systemd/pwvaultd.socket ~/.config/systemd/user/
   cp deploy/systemd/pwvaultd.service ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now pwvaultd.socket
   systemctl --user restart pwvaultd.service   # pick up a new binary
4. Health check: curl -fsS --max-time 5 http://127.0.0.1:7177/health && echo OK
```
No sudo anywhere. Re-running is safe (install --force replaces binaries; enable/restart are idempotent).

## 6. systemd `--user` Units (`deploy/systemd/`)

`pwvaultd.socket`:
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

`pwvaultd.service` (hardened; `%h` = home, `%t` = runtime dir):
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
# Hardening (user-service subset)
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=%h/.config/pwvault
ProtectHome=tmpfs
BindPaths=%h/.config/pwvault
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
[Install]
WantedBy=default.target
```
Note: some directives are limited/no-ops under `--user` services; they are included for defense-in-depth where honored and are harmless otherwise. `ReadWritePaths`/`BindPaths` keep the vault dir writable while `ProtectHome=tmpfs` hides the rest of `$HOME`. The exact directive set is validated on the Pi during live verification and trimmed if any prevents startup.

## 7. Vault Data on the Pi

The Pi's vault is independent of the dev machine's (each host has its own `~/.config/pwvault/`). The **primary path is copying the age-encrypted vault** from the dev machine:
```
ssh pi-hc 'mkdir -p ~/.config/pwvault/users'
scp -r ~/.config/pwvault/users/wangtong pi-hc:~/.config/pwvault/users/
```
The files are age-encrypted, so this is safe over SSH; the master password is still required to unlock on the Pi. Alternative (documented): create a fresh vault on the Pi with `pw --user wangtong init`, or `pw --user wangtong migrate --from <old.pwdb>` if the legacy file is copied over. The deploy scripts never read, write, or transfer `~/.config/pwvault/` automatically — vault movement is a deliberate, documented manual step.

## 8. DEPLOY.md Contents

- **Deploy / update:** `PWVAULT_PI=pi-hc ./deploy/deploy.sh` (idempotent; re-run to update).
- **Access the web UI:** `ssh -L 7177:localhost:7177 pi-hc`, then browse `http://localhost:7177`; log in with username + master password. (Optional: Tailscale for always-on access — brief pointer, not scripted.)
- **Vault setup on the Pi** (§7).
- **Service management:** `systemctl --user {status,restart,stop} pwvaultd`; logs via `journalctl --user -u pwvaultd`.
- **Uninstall:** `systemctl --user disable --now pwvaultd.socket pwvaultd.service`, remove units + `~/.cargo/bin/{pwvaultd,pw}` (vault data left untouched).
- **Security notes:** loopback-only bind, no TLS on the loopback hop (tunnel provides transport security), shared-account trust model recap.

## 9. Risks & Mitigations

- **rsync `--delete` accidentally removing files:** scoped strictly to `~/workspace/tauri-pw-manager/`; the vault dir `~/.config/pwvault/` is never a destination.
- **systemd hardening directive breaks startup on `--user`:** validated live on the Pi; any directive that prevents boot is removed with a comment. Startup is confirmed by the `/health` check.
- **First deploy is slow:** native release build of the full dependency tree on the Pi (minutes); acceptable one-time cost, incremental afterward. Documented.
- **Stale binary after redeploy:** `cargo install --force` + `systemctl --user restart` ensures the running daemon is the freshly built one.
- **Secrets on shutdown:** SIGTERM handler locks/zeroizes sessions before exit; `TimeoutStopSec` bounds the wait.

## 10. Success Criteria

1. `./deploy/deploy.sh` from the dev machine builds on the Pi and leaves `pwvaultd.socket` enabled and the service reachable.
2. Browsing `http://localhost:7177` through `ssh -L 7177:localhost:7177 pi-hc` shows the login and a working vault (after Pi vault setup).
3. Socket activation works: the service starts on first connection; `systemctl --user status` is healthy.
4. `systemctl --user stop pwvaultd` exits cleanly within the timeout, wiping in-memory sessions, leaving no stray process.
5. Re-running `deploy.sh` updates the binaries and restarts the service without touching vault data.
6. No sudo required; `core`/`protocol`/web logic unchanged except the daemon shutdown handler.
