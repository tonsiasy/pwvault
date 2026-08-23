# SP7: 仓库独立化 — pwvault 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 `pwvault/` 提升为仓库根，删除废弃的 Tauri 桌面端，迁移到全新的 public 仓库 `tonsiasy/pwvault`（保留全部 251 条 commit 历史、去掉 fork 徽章），并把 Pi 上的部署无缝切换过去。

**Architecture:** 纯仓库手术，不改任何业务逻辑。顺序是「本地重构 → 本地验证构建 → 敏感信息扫描 → 建新仓库推历史 → Pi 迁移验证 → 清理旧资源」。每一步都可回滚：Pi 旧目录在验证通过前不删，旧 GitHub 仓库 archive 而非删除。

**Tech Stack:** git, gh CLI, cargo (Rust 2021 workspace), rsync, systemd --user

**Spec:** `docs/superpowers/specs/2026-08-23-pwvault-repo-independence-design.md`

**Status:** 已完成 2026-08-23。新仓库 https://github.com/tonsiasy/pwvault（`isFork:false`，261 条历史），旧仓库已归档，Pi 已切换到 `~/workspace/pwvault/` 并删除旧目录。

---

## 文件结构

**删除（Tauri 桌面端及其构建链）**

| 路径 | 说明 |
|---|---|
| `src/` | Tauri 后端 5 个 .rs 文件 |
| `ui/` | React 前端 8 个文件 |
| `assets/` | 图标 + 旧 README 截图 |
| `Cargo.toml`（根） | `pw-manager` crate 定义 |
| `Tauri.toml`, `.taurignore`, `build.rs` | Tauri 构建配置 |
| `package.json`, `pnpm-lock.yaml`, `tsconfig.json`, `vite.config.ts` | 前端构建链 |
| `BUILD.md`, `QUICK_START.md` | Tauri 打包文档 |
| `README.md`（根） | 描述 Tauri 应用，被 `pwvault/README.md` 取代 |
| `pwvault/dist/systemd/` | SP2 时代旧副本，已被 `deploy/systemd/` 取代 |

**上移到仓库根**

| 从 | 到 | 职责 |
|---|---|---|
| `pwvault/Cargo.toml` | `Cargo.toml` | workspace 定义（core/protocol/backup/daemon/cli） |
| `pwvault/Cargo.lock` | `Cargo.lock` | 依赖锁定，**改为跟踪**（`--locked` 依赖它） |
| `pwvault/core/` | `core/` | 加密、模型、金库读写、迁移 |
| `pwvault/protocol/` | `protocol/` | daemon ↔ CLI 帧协议与消息 |
| `pwvault/backup/` | `backup/` | R2 备份客户端 |
| `pwvault/daemon/` | `daemon/` | 常驻会话 daemon + Web UI |
| `pwvault/cli/` | `cli/` | `pw` 命令行 |
| `pwvault/README.md` | `README.md` | 项目主文档 |
| `pwvault/DEPLOY.md` | `DEPLOY.md` | Pi 部署文档 |

**原地保留但内容修改**

| 路径 | 改动 |
|---|---|
| `deploy/deploy.sh` | `REMOTE_DIR` 改名；rsync 排除项去掉 `ui/build` |
| `deploy/pi-install.sh` | `cargo install --path pwvault/daemon` → `--path daemon` |
| `.gitignore` | 去掉 `Cargo.lock`、`dist/`；新增 `.wrangler/`；删除 Tauri 专属条目 |
| `LICENSE` | 加第二行 copyright |
| `CLAUDE.md` | 整体重写 |
| `deploy/systemd/*` | **不动**（用 `%h` 相对路径，与仓库位置无关） |
| `core/src/migrate.rs` | **不动**（`~/.config/tauri-pw-manager/` 是真实旧数据路径） |

---

## Task 1: 建立基线并确认 Pi 现状

**Files:** 无改动，只做只读验证

- [x] **Step 1: 确认工作区干净**

```bash
cd /Users/wangtong/workspace/tauri-pw-manager
git status --porcelain
```

预期：只有 `?? .wrangler/`。如果有其他未提交改动，先停下来问用户。

- [x] **Step 2: 记录基线 commit 数**

```bash
git log --oneline | wc -l
```

预期：`251`。记下这个数字，Task 6 要用它验证历史完整。

- [x] **Step 3: 确认当前代码能构建、测试全绿**

```bash
cd pwvault && cargo build --release 2>&1 | tail -5 && cargo test 2>&1 | tail -20
```

预期：`Finished` + 所有 test 结果为 `ok`。如果这里就是红的，先停下来 —— 不要在坏基线上做重构。

- [x] **Step 4: 确认 Pi 上金库数据的真实位置**

```bash
ssh pi-hc 'ls -la ~/.config/pwvault/ && ls ~/.config/pwvault/users/ 2>/dev/null'
```

预期：看到 `users/` 目录且其中有用户名子目录。**必须实测，不得假设。** 如果目录不存在或为空，停下来问用户 —— 说明金库不在预期位置，迁移前提不成立。

- [x] **Step 5: 确认 Pi 服务当前状态**

```bash
ssh pi-hc 'systemctl --user status pwvaultd.service --no-pager | head -20; ls ~/workspace/'
```

预期：service 为 `active (running)`；`~/workspace/` 下有 `tauri-pw-manager`。记下这两条作为回滚参照。

- [x] **Step 6: 确认最近一次 R2 自动备份成功**

```bash
ssh pi-hc 'journalctl --user -u pwvaultd --since "48 hours ago" --no-pager | grep -i backup | tail -10'
```

预期：看到近 48 小时内的成功备份日志。如果没有，先手动跑一次：`ssh pi-hc '~/.cargo/bin/pw --user wangtong backup'`，成功后再继续。

---

## Task 2: 本地目录重构

**Files:**
- Delete: `src/`, `ui/`, `assets/`, `Cargo.toml`, `Tauri.toml`, `.taurignore`, `build.rs`, `package.json`, `pnpm-lock.yaml`, `tsconfig.json`, `vite.config.ts`, `BUILD.md`, `QUICK_START.md`, `README.md`, `pwvault/dist/`
- Move: `pwvault/{Cargo.toml,core,protocol,backup,daemon,cli,README.md,DEPLOY.md}` → 仓库根
- Modify: `.gitignore`

- [x] **Step 1: 删除 Tauri 桌面端的所有跟踪文件**

```bash
cd /Users/wangtong/workspace/tauri-pw-manager
git rm -r --quiet src ui assets
git rm --quiet Cargo.toml Tauri.toml .taurignore build.rs \
  package.json pnpm-lock.yaml tsconfig.json vite.config.ts \
  BUILD.md QUICK_START.md README.md
git rm -r --quiet pwvault/dist
```

- [x] **Step 2: 验证只剩预期文件**

```bash
git ls-files | grep -v '^pwvault/' | grep -v '^docs/'
```

预期输出恰好是这 7 行：

```
.gitignore
CLAUDE.md
LICENSE
deploy/deploy.sh
deploy/pi-install.sh
deploy/systemd/pwvaultd.service
deploy/systemd/pwvaultd.socket
```

（`deploy/` 下 4 个文件 + 根目录 3 个文件。如果多出 `Cargo.toml`、`package.json` 等，说明 Step 1 有遗漏。）

- [x] **Step 3: 把 pwvault 内容上移到根**

```bash
git mv pwvault/Cargo.toml pwvault/README.md pwvault/DEPLOY.md .
git mv pwvault/core pwvault/protocol pwvault/backup pwvault/daemon pwvault/cli .
```

- [x] **Step 4: 移动未跟踪的 Cargo.lock，清理残留目录**

```bash
mv pwvault/Cargo.lock Cargo.lock
rm -rf pwvault target
ls -A | grep -v '^\.git$'
```

预期：不再有 `pwvault` 和 `target` 目录。剩下的应是 `.claude .gitignore .wrangler CLAUDE.md Cargo.lock Cargo.toml DEPLOY.md LICENSE README.md backup cli core daemon deploy docs node_modules protocol`（`node_modules` 是未跟踪残留，下一步删）。

- [x] **Step 5: 删除前端残留**

```bash
rm -rf node_modules
```

- [x] **Step 6: 重写 .gitignore**

完整替换为：

```gitignore
# Rust build output
target/

# rustfmt backups
**/*.rs.bk

# Cloudflare wrangler local state
.wrangler/

# macOS
.DS_Store

# IDE
.vscode/
.idea/
*.swp
*.swo
*~

# Logs
*.log
logs/
```

关键变化：删掉 `Cargo.lock`（二进制 crate 必须锁定，`pi-install.sh` 用了 `--locked`）、删掉 `dist/`（不再有该目录，且模式过宽）、删掉全部 Tauri/前端条目、新增 `.wrangler/`。

- [x] **Step 7: 把 Cargo.lock 纳入版本控制**

```bash
git add .gitignore Cargo.lock
git status --short | grep Cargo.lock
```

预期：`A  Cargo.lock`。如果没有，说明 `.gitignore` 里 `Cargo.lock` 没删干净。

- [x] **Step 8: 验证 workspace 在新位置能构建**

```bash
cargo build --release 2>&1 | tail -5
```

预期：`Finished `release` profile ...`，且不需要任何路径修正 —— workspace 成员是相对路径 `core`/`cli` 等，上移一层后依然成立。

- [x] **Step 9: 验证测试全绿**

```bash
cargo test 2>&1 | tail -20
```

预期：所有 `test result: ok`，与 Task 1 Step 3 的基线一致。

- [x] **Step 10: 提交**

```bash
git add -A
git commit -m "refactor: promote pwvault to repo root, drop Tauri desktop app

The Tauri app has been untouched since 2025-10 and shares no code with
pwvault (separate crate trees, different crypto). Removing it and lifting
the pwvault workspace to the root."
```

---

## Task 3: 更新部署脚本

**Files:**
- Modify: `deploy/deploy.sh`
- Modify: `deploy/pi-install.sh`

- [x] **Step 1: 修改 deploy/deploy.sh**

把第 7 行：

```bash
REMOTE_DIR="workspace/tauri-pw-manager"   # relative to the Pi user's home
```

改为：

```bash
REMOTE_DIR="workspace/pwvault"   # relative to the Pi user's home
```

并把 rsync 段落中的 `--exclude ui/build \` 整行删除（该目录已不存在）。修改后 rsync 块应为：

```bash
rsync -az --delete \
  --exclude target \
  --exclude .git \
  "$root"/ "$PI:$REMOTE_DIR/"
```

- [x] **Step 2: 修改 deploy/pi-install.sh**

把这两行：

```bash
cargo install --path pwvault/daemon --locked --force
cargo install --path pwvault/cli --locked --force
```

改为：

```bash
cargo install --path daemon --locked --force
cargo install --path cli --locked --force
```

- [x] **Step 3: 验证脚本里不再有旧路径**

```bash
grep -rn "tauri-pw-manager\|pwvault/daemon\|pwvault/cli\|ui/build" deploy/
```

预期：无输出。

- [x] **Step 4: 语法检查**

```bash
bash -n deploy/deploy.sh && bash -n deploy/pi-install.sh && echo "syntax ok"
```

预期：`syntax ok`

- [x] **Step 5: 提交**

```bash
git add deploy/
git commit -m "chore(deploy): point scripts at the new repo-root layout"
```

---

## Task 4: 文档与许可

**Files:**
- Modify: `LICENSE`
- Modify: `README.md`
- Rewrite: `CLAUDE.md`

- [x] **Step 1: LICENSE 加第二行 copyright**

把：

```
Copyright (c) 2022 Axel Lindeberg
```

改为：

```
Copyright (c) 2022 Axel Lindeberg
Copyright (c) 2026 Wang Tong
```

其余 MIT 条款一字不改。

- [x] **Step 2: README.md 首行改名并加 origin 说明**

首行由 `# pwvault (SP1)` 改为 `# pwvault`。

在文件末尾追加：

```markdown
## Origin

Originally started from [AxlLind/tauri-pw-manager](https://github.com/AxlLind/tauri-pw-manager).
The current codebase is a rewrite — age X25519 encryption, a headless daemon with
a web UI, and no Tauri. The original MIT license and copyright are retained in
`LICENSE`; `pw migrate` can still import a vault from the original `.pwdb` format.
```

- [x] **Step 3: DEPLOY.md 更新远端路径**

把这句：

```
This rsyncs the source to `~/workspace/tauri-pw-manager/` on the Pi, installs the
```

改为：

```
This rsyncs the source to `~/workspace/pwvault/` on the Pi, installs the
```

同时把「Backups」小节里这段过时描述：

```
For hands-off backups, let the daemon do it: uncomment the
`PWVAULT_BACKUP_INTERVAL_SECS`/`PWVAULT_BACKUP_KEEP` lines in
`deploy/systemd/pwvaultd.service` (e.g. `86400` for daily), redeploy, and `pwvaultd`
backs up every vault on that interval. Or run `pw --user <name> backup` manually / from cron.
```

改为（自动备份在 SP6 已默认开启，不再需要「uncomment」）：

```
Hands-off backups are on by default: `deploy/systemd/pwvaultd.service` sets
`PWVAULT_BACKUP_INTERVAL_SECS=86400` and `PWVAULT_BACKUP_KEEP=30`, so `pwvaultd`
backs up every vault daily and keeps the newest 30. Adjust those values and
redeploy to change the schedule, or run `pw --user <name> backup` manually.
```

- [x] **Step 4: 用以下内容整体替换 CLAUDE.md**

```markdown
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
| `core` | `core/` | age X25519 crypto, vault model, entry storage, TOTP, password generation, `.pwdb` migration |
| `protocol` | `protocol/` | Length-prefixed frame protocol and request/response messages between CLI and daemon |
| `backup` | `backup/` | Cloudflare R2 (S3-compatible) backup client |
| `daemon` | `daemon/` | Session daemon: unix socket server, session lifetime, idle lock, scheduled auto-backup, htmx web UI |
| `cli` | `cli/` | The `pw` binary — talks to the daemon, falls back to direct vault access |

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

## Constraints

- The daemon binds loopback only and refuses non-loopback addresses.
- `cargo install --locked` is used on the Pi, so `Cargo.lock` **must stay tracked**.
- No secrets in the repo. R2 credentials live in `~/.config/pwvault/backup.toml`.
- Add tests alongside any change to crypto, vault serialization, or the wire protocol.

## Planning Docs

Specs live in `docs/superpowers/specs/`, plans in `docs/superpowers/plans/`,
numbered SP1–SP7.
```

- [x] **Step 5: 验证残留引用只剩数据路径**

```bash
grep -rn "tauri-pw-manager" --exclude-dir=.git --exclude-dir=target --exclude-dir=docs .
```

预期：只有 2 处，都在 `README.md`，都必须保留：
- 第 14 行 `pw --user <name> migrate --from ~/.config/tauri-pw-manager/<name>.pwdb` —— 旧金库在磁盘上的真实路径
- Origin 小节里指向上游仓库的 GitHub 链接

另外单独确认这个**加密常量原样未动**（Task 2 实测确认它在 `migrate.rs`，而非之前 spec 里误写的路径字符串）：

```bash
grep -n "Tauri PW Manager" core/src/migrate.rs
```

预期：`18:const AAD_MESSAGE: &[u8] = b"Tauri PW Manager v0.0.1";`

这是旧 `.pwdb` 格式 AES-GCM 的 additional authenticated data，值被写死在已有的加密文件里。**改动它会导致所有旧金库无法迁移。** 无论重命名做到什么程度，这个字符串都不能动。

如果出现其他位置，逐个改掉。

- [x] **Step 6: 提交**

```bash
git add LICENSE README.md DEPLOY.md CLAUDE.md
git commit -m "docs: rename project to pwvault, rewrite CLAUDE.md, credit upstream"
```

---

## Task 5: 敏感信息扫描

**Files:** 无改动，只做只读扫描（新仓库是 public，这一步必须在 push 之前完成）

- [x] **Step 1: 扫描常见凭据模式**

```bash
git grep -nIE '(AKIA|ASIA)[A-Z0-9]{16}|aws_secret|secret_access_key|-----BEGIN [A-Z ]*PRIVATE KEY-----|AGE-SECRET-KEY-1|xox[baprs]-|ghp_[A-Za-z0-9]{36}|password\s*=\s*["'"'"'][^"'"'"']{6,}' -- . ':!docs' || echo "no credential patterns found"
```

预期：`no credential patterns found`。任何命中都要人工确认 —— 测试固件里的假密码可以保留，真实凭据必须移除并轮换。

- [x] **Step 2: 确认备份配置从未被提交**

```bash
git log --all --oneline -- '*backup.toml' '*.env' '*credentials*' | head
```

预期：无输出。若有命中，说明历史里有凭据，必须先轮换 R2 密钥，并停下来与用户讨论是否改用 private 仓库。

- [x] **Step 3: 检查历史里是否混入过金库文件**

```bash
git log --all --oneline -- '*.pwdb' '*.age' '*/users/*' | head
```

预期：无输出。

- [x] **Step 4: 人工确认可公开的主机信息**

```bash
grep -rn "pi-hc" --exclude-dir=.git --exclude-dir=target .
```

预期：只出现在 `deploy/deploy.sh` 的默认值和文档示例中。`pi-hc` 是本地 SSH 别名，不暴露真实主机名或 IP —— 可以公开。若发现真实 IP 或域名，替换为占位符。

- [x] **Step 5: 记录扫描结果**

把四步的实际输出贴给用户确认后再进入 Task 6。**扫描未通过不得 push 到 public 仓库。**

---

## Task 6: 新建仓库并推送历史

**Files:** 无本地文件改动，只操作 git remote 和 GitHub

- [x] **Step 1: 创建空的 public 仓库**

```bash
gh repo create tonsiasy/pwvault --public \
  --description "Headless-first password manager: age-encrypted vault, session daemon, local web UI, R2 backups"
```

预期：输出新仓库 URL。**不要**加 `--source`/`--push`/`--clone` —— 我们要手动推，且必须是空仓库（有初始 commit 会导致 push 冲突）。

- [x] **Step 2: 确认新仓库不是 fork**

```bash
gh repo view tonsiasy/pwvault --json isFork,isPrivate,name
```

预期：`{"isFork":false,"isPrivate":false,"name":"pwvault"}`

- [x] **Step 3: 把旧 remote 改名保留，指向新仓库**

```bash
git remote rename origin old-origin
git remote add origin git@github.com:tonsiasy/pwvault.git
git remote -v
```

预期：看到 `old-origin` 指向 `tauri-pw-manager`、`origin` 指向 `pwvault`。保留 `old-origin` 是回滚通道。

- [x] **Step 4: 推送完整历史**

```bash
git push -u origin main
```

预期：推送成功，`branch 'main' set up to track 'origin/main'`。

- [x] **Step 5: 验证历史完整且无 fork 徽章**

```bash
gh repo view tonsiasy/pwvault --json isFork,parent
git ls-remote origin main
git log --oneline | wc -l
```

预期：`isFork` 为 `false`、`parent` 为 `null`；commit 数 ≥ 251（Task 1 Step 2 的基线 + 本次新增的 4 个 commit，约 255）。

- [x] **Step 6: 目视确认页面**

打开 `https://github.com/tonsiasy/pwvault`，确认标题下方**没有** `forked from AxlLind/tauri-pw-manager` 字样。

---

## Task 7: Pi 迁移与验证

**Files:** 无仓库改动，操作远端

- [x] **Step 1: 部署到 Pi 的新目录**

```bash
PWVAULT_PI=pi-hc ./deploy/deploy.sh
```

预期：脚本走完 rsync → cargo install → systemd 安装 → 健康检查，最后打印 `pwvaultd is up (http://127.0.0.1:7177)`。首次在新目录构建会重新编译整棵依赖树，需要几分钟。

若健康检查失败，立刻查看：

```bash
ssh pi-hc 'systemctl --user status pwvaultd --no-pager'
```

（注意：`journalctl --user` 在 `pi-hc` 上不可用 —— `wangtong` 不在 `systemd-journal` 组，见 Task 1 实测。用 `systemctl status` 看最近日志行。）

- [x] **Step 2: 验证 CLI 能读到金库**

```bash
ssh pi-hc '~/.cargo/bin/pw users'
```

预期：列出用户名（与 Task 1 Step 4 看到的 `users/` 子目录一致）。

- [x] **Step 3: 验证解锁与条目读取**

```bash
ssh -t pi-hc '~/.cargo/bin/pw --user wangtong list'
```

预期：提示输入主密码后列出条目。条目数应与迁移前一致 —— 这是数据完好的直接证据。

- [x] **Step 4: 验证 Web UI**

```bash
ssh -L 7177:localhost:7177 pi-hc
```

在浏览器打开 `http://localhost:7177`，用用户名 + 主密码登录，确认条目列表正常渲染、能展开查看某一条的密码字段。

- [x] **Step 5: 验证自动备份配置仍然生效**

```bash
ssh pi-hc 'systemctl --user show pwvaultd.service -p Environment --no-pager'
```

预期：包含 `PWVAULT_BACKUP_INTERVAL_SECS=86400` 和 `PWVAULT_BACKUP_KEEP=30`。

- [x] **Step 6: 手动触发一次备份，确认 R2 通路正常**

```bash
ssh -t pi-hc '~/.cargo/bin/pw --user wangtong backup'
```

预期：备份成功并打印远端对象名。这一步确认新部署没有破坏 R2 凭据读取路径。

- [x] **Step 7: 全部验证通过后，删除 Pi 上的旧目录**

**只有 Step 1–6 全绿才执行这一步。**

```bash
ssh pi-hc 'ls ~/workspace/ && rm -rf ~/workspace/tauri-pw-manager && ls ~/workspace/'
```

预期：删除前后对比，`tauri-pw-manager` 消失，`pwvault` 保留。

---

## Task 8: 收尾

- [x] **Step 1: 把本地目录改名（可选但推荐，避免路径继续叫旧名）**

```bash
cd ~
mv workspace/tauri-pw-manager workspace/pwvault
cd workspace/pwvault && git status --short
```

预期：git 正常工作（`.git` 是相对的，改名无影响）。之后所有会话都在新路径下工作。

- [x] **Step 2: 归档旧 GitHub 仓库并加指向说明**

```bash
gh repo edit tonsiasy/tauri-pw-manager \
  --description "Moved to https://github.com/tonsiasy/pwvault"
gh repo archive tonsiasy/tauri-pw-manager --yes
```

预期：旧仓库变为只读归档，描述指向新仓库。**归档而非删除** —— 保留回滚通道和任何外部链接。

- [x] **Step 3: 移除本地的旧 remote**

```bash
git remote remove old-origin
git remote -v
```

预期：只剩 `origin` 指向 `pwvault`。（归档后 `old-origin` 已不可推送，保留无意义。）

- [x] **Step 4: 逐条核对验收标准**

```bash
gh repo view tonsiasy/pwvault --json isFork          # false
git log --oneline | wc -l                            # >= 251
cargo build --release 2>&1 | tail -2                 # Finished
cargo test 2>&1 | tail -5                            # all ok
ls src/main.rs Tauri.toml package.json 2>&1          # No such file (x3)
grep -rn "tauri-pw-manager" --exclude-dir={.git,target,docs} .   # 仅数据路径与 origin 链接
head -4 LICENSE                                      # 两行 copyright
ssh pi-hc '~/.cargo/bin/pw users'                    # 正常返回
```

- [x] **Step 5: 提交计划完成状态**

```bash
git add docs/superpowers/plans/2026-08-23-pwvault-repo-independence.md
git commit -m "docs(plan): mark SP7 repo independence complete"
git push
```

---

## 回滚

| 阶段 | 出问题时怎么回滚 |
|---|---|
| Task 2–4（本地重构） | `git reset --hard <Task 1 时的 HEAD>` |
| Task 6（推送后） | 旧仓库尚未归档，`git remote set-url origin` 指回 `old-origin` 即可继续用旧仓库 |
| Task 7（Pi 部署失败） | Pi 旧目录仍在：`ssh pi-hc 'cd ~/workspace/tauri-pw-manager && bash deploy/pi-install.sh'` 即可恢复原状 |
| Task 8 之后 | `gh repo unarchive tonsiasy/tauri-pw-manager` 解除归档 |

金库数据在 `~/.config/pwvault/`，全程不被任何步骤触碰，且有 R2 备份兜底。
