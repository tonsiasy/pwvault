# SP7: 仓库独立化 — pwvault

日期：2026-08-23

## 背景

当前仓库 `tonsiasy/tauri-pw-manager` 是 `AxlLind/tauri-pw-manager` 的 fork。项目实际形态已经完全脱离上游：

| | 根目录 Tauri 应用 | `pwvault/` workspace |
|---|---|---|
| 最后修改 | 2025-10-19 | 2026-07-23 |
| Rust/TS 行数 | 997 | 4945 |
| 加密方案 | PBKDF2 + AES-256-GCM，`.pwdb` | age X25519 |
| 运行状态 | 不再构建、不部署 | Pi `pi-hc` 上常驻，含 R2 每日备份 |

两者零耦合：根 `Cargo.toml` 无 `[workspace]`，`pwvault/*/Cargo.toml` 无任何指向根目录的 `path` 依赖。唯一血缘是 `core/migrate.rs`（读取旧 `.pwdb` 做一次性迁移），属数据兼容层而非代码继承。251 个 commit 中只有最早 5 个来自上游。

## 目标

1. 去掉 GitHub 的 `forked from` 徽章
2. 项目更名为 `pwvault`，`pwvault/` 提升为仓库根
3. 删除已废弃的 Tauri 桌面端
4. 保留完整 commit 历史（SP1–SP6 的演进记录）
5. Pi 部署无缝切换，金库数据零风险

## 非目标

- 不用 `git filter-repo` 重写历史。收益仅为"干净"，代价是全部 commit hash 变更、已有 clone 作废。上游代码留在历史里不构成问题，靠 LICENSE 署名解决。
- 不在 GitHub 上 rename 旧仓库。rename 保留 fork 徽章，需向官方发工单 detach，不如新建仓库直接。
- 不改动 `core/migrate.rs` 中的旧路径常量（那是磁盘上真实存在的用户数据路径）。

## 方案

### 1. 仓库

新建空仓库 `tonsiasy/pwvault`，把现有历史整个 push 上去，`origin` 切换过去。旧仓库 archive 保留。

依据：GitHub 的 fork 关系只由 Fork 按钮 / Forks API 建立，`git push` 一份历史到新建的空仓库不会产生 fork 关系。

### 2. 目录结构

`pwvault/*` 上移一层到仓库根。

**删除（Tauri 桌面端及其构建链）**
```
src/  ui/  assets/
Tauri.toml  .taurignore  build.rs
package.json  pnpm-lock.yaml  tsconfig.json  vite.config.ts
Cargo.toml（根，pw-manager crate）
BUILD.md  QUICK_START.md
```

**上移到根**
```
pwvault/Cargo.toml   → Cargo.toml   （workspace: core, protocol, backup, daemon, cli）
pwvault/core/        → core/
pwvault/protocol/    → protocol/
pwvault/backup/      → backup/
pwvault/daemon/      → daemon/
pwvault/cli/         → cli/
pwvault/README.md    → README.md
pwvault/DEPLOY.md    → DEPLOY.md
```

**原地保留**
```
deploy/  docs/  LICENSE  CLAUDE.md  .gitignore
```

### 3. 名称与路径引用

| 文件 | 改动 |
|---|---|
| `deploy/deploy.sh` | `REMOTE_DIR="workspace/tauri-pw-manager"` → `"workspace/pwvault"`；去掉脚本内 `cd pwvault` 一层 |
| `deploy/pi-install.sh` | 同上，去掉 `pwvault/` 路径前缀 |
| `CLAUDE.md` | 整体重写。现有内容描述的是 Tauri 应用（PBKDF2/AES、Tauri commands、React 页面），已完全过时 |
| `README.md` | 由 `pwvault/README.md` 替换，补充 origin 说明 |
| `.gitignore` | 新增 `.wrangler/` |
| `core/migrate.rs`、`README.md` 迁移示例中的 `~/.config/tauri-pw-manager/` | **不改** |

### 4. 许可与署名

`LICENSE` 保留原条款，copyright 行改为两行：

```
Copyright (c) 2022 Axel Lindeberg
Copyright (c) 2026 Wang Tong
```

`README.md` 末尾加一段：

> Originally started from [AxlLind/tauri-pw-manager](https://github.com/AxlLind/tauri-pw-manager).
> The current codebase is a rewrite — age X25519 encryption, headless daemon, no Tauri.

### 5. Pi 迁移

金库数据位于 `~/.config/pwvault/`，不在仓库内，因此更换源码目录不触及数据。

执行前置检查（必须实测，不得假设）：
- SSH 到 `pi-hc`，确认 `~/.config/pwvault/` 存在且为真实数据目录
- 确认 `pwvaultd.service` / `pwvaultd.socket` 当前状态与 `WorkingDirectory`
- 备份一次 R2（或确认最近一次自动备份成功）

切换步骤：
1. 本地完成改造并 push 到新仓库
2. 运行 `deploy/deploy.sh`，rsync 到 Pi 的 `~/workspace/pwvault/`
3. 验证：`pw list` 返回正常、Web UI 可登录并读取条目
4. 验证通过后删除 Pi 上的 `~/workspace/tauri-pw-manager/`

**已知影响**：重装 systemd unit 会导致 daemon 数秒中断。单用户场景可接受。

**回滚**：Pi 上旧目录在验证通过前不删除，出问题时 `systemctl` 指回旧路径即可。本地旧 remote 保留，旧 GitHub 仓库 archive 而非删除。

## 验收标准

- [ ] `github.com/tonsiasy/pwvault` 页面无 `forked from` 字样
- [ ] 新仓库 `git log --oneline | wc -l` ≥ 251
- [ ] 仓库根 `cargo build --release` 通过，产出 `target/release/pw` 与 `target/release/pwvaultd`
- [ ] `cargo test` 全绿
- [ ] 仓库内已无 `src/main.rs`、`Tauri.toml`、`package.json`
- [ ] `grep -rn "tauri-pw-manager" --exclude-dir={.git,target,docs}` 只剩迁移用的数据路径
- [ ] Pi 上 `pw list` 与 Web UI 均正常
- [ ] `LICENSE` 含两行 copyright，`README.md` 含 origin 说明
