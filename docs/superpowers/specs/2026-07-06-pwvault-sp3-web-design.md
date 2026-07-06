# pwvault — SP3: Loopback Web UI

**Date:** 2026-07-06
**Status:** Design approved (pending written-spec review)
**Sub-project:** SP3 of 5 (see SP1 spec Roadmap)
**Depends on:** SP1 (`pwvault-core`) + SP2 (`pwvaultd` daemon, `pwvault-protocol`) — both merged to `main`.

## TL;DR (中文摘要)

给 SP2 的 `pwvaultd` 守护进程加一个**进程内的 loopback Web UI**：axum 在 `127.0.0.1` 上托管，与 unix-socket handler 共享同一个 `Arc<AppState>`（会话 + vault 存储）。前端是**服务端渲染**——`askama` 模板 + `htmx` 局部刷新 + 手写 CSS，零 JS 构建链，静态资源用 `rust-embed` 内嵌，单二进制搞定。视觉是深色/终端风（复用 repo 自带的 CascadiaMono + 琥珀强调）。登录用 用户名+主密码 → `unlock` → 发一个 `HttpOnly`/`SameSite=Strict` 的 web 会话 cookie（带 CSRF token）；浏览刷新 daemon 会话保活，空闲 15 分钟自动锁。**关键架构点**：web handler 复用 SP2 的 `handle_request`，在 `spawn_blocking` 里跑，既 DRY 又顺手修掉了终审提的「异步线程跑阻塞加密」隐患。无 TLS（loopback + 隧道信任模型）。TLS/远程暴露/Pi 打包留给 SP4，R2 留给 SP5。

---

## 1. Context & Constraints (locked earlier + in SP3 brainstorming)

| Decision | Choice |
| --- | --- |
| Trust model | Loopback + SSH/Tailscale tunnel; server-side decryption; **no TLS on loopback** |
| Serving topology | axum **inside `pwvaultd`**, sharing `Arc<AppState>` with the unix-socket handler |
| Frontend | **Server-rendered**: `askama` templates + `htmx` + hand-written CSS; **no JS build toolchain**; static assets embedded via `rust-embed` |
| Visual direction | **Dark utilitarian / terminal** — CascadiaMono, amber accent, compact grid |
| Feature scope | Mirror the CLI (login/logout, list + search, view/reveal/copy/TOTP, add, delete, generate). Edit = delete + re-add |
| Auth/session | Login form → `unlock` → random-token web session (`HttpOnly`, `SameSite=Strict`) + CSRF token; browsing refreshes the daemon session; idle 15 min auto-locks |
| Multi-user | Each family member logs into their own vault (username + master password); web sessions isolated by cookie → vault-user |
| Bind address | `PWVAULT_HTTP_ADDR` (default `127.0.0.1:7177`); unset ⇒ HTTP disabled (CLI-only daemon) |

## 2. Scope

### In scope
- An axum HTTP server hosted **inside `pwvaultd`**, bound to loopback, sharing `AppState`.
- Server-rendered UI (askama + htmx + CSS), dark-terminal aesthetic, embedded assets (rust-embed).
- Web session layer: login/logout, `HttpOnly`/`SameSite=Strict` cookie, CSRF tokens, auth middleware that ties web sessions to the daemon's vault sessions (and refreshes idle timers).
- Routes for: list + live search, entry detail (reveal secret, client-side copy, TOTP code + countdown), add, delete, password generation.
- Reuse of SP2 `handle_request` for all vault operations, executed via `spawn_blocking` (also resolving the SP2 review's "blocking crypto on the async runtime" item).
- Tests: web sessions/CSRF/middleware, handler rendering via in-process `oneshot`, one real loopback bind integration test.

### Out of scope (later sub-projects)
- TLS termination and any non-loopback exposure (the tunnel provides transport security; SP4 covers hardening).
- Raspberry Pi cross-compile/install/systemd enablement (SP4).
- R2 backup (SP5).
- Inline editing, tags/category filtering beyond text search, and multi-select bulk actions (kept minimal per scope).
- Zeroizing `Entry` secret `String`s (SP1/SP2 backlog item).

## 3. Architecture

### Crate layout (no new crate — web lives in the daemon)
```
pwvault/
├── core/            # unchanged
├── protocol/        # unchanged
├── daemon/          # MODIFIED: gains an in-process HTTP server
│   ├── Cargo.toml   # + axum, tower-http, askama, askama_axum, rust-embed, axum-extra, rand, urlencoding
│   ├── templates/   # askama .html templates (compile-time checked)
│   │   ├── base.html  login.html  list.html  entry.html
│   │   └── _row.html  _totp.html  _generated.html   (htmx fragments)
│   └── src/
│       ├── main.rs      # also start the HTTP server when PWVAULT_HTTP_ADDR is set
│       ├── server.rs    # unchanged unix-socket path
│       ├── web/
│       │   ├── mod.rs       # router + serve(addr, state)
│       │   ├── auth.rs      # WebSessions, cookie + CSRF, auth middleware
│       │   ├── handlers.rs  # route handlers (translate HTTP → Request → handle_request)
│       │   └── assets.rs    # rust-embed static (CSS, htmx.min.js, CascadiaMono.woff2)
│       └── (session.rs, peer.rs, dispatch.rs unchanged)
└── cli/             # unchanged
```

### The reuse insight (DRY + concurrency fix)
Vault operations are **not** reimplemented for the web. Each handler builds a `pwvault_protocol::Request`, then:
```rust
let state = state.clone(); // Arc<AppState>
let resp = tokio::task::spawn_blocking(move || {
    dispatch::handle_request(&state, req, Instant::now())
}).await?;
```
and renders `resp.data` / `resp.error` into HTML. This reuses SP2's dispatch + error mapping + session-touch/auto-lock semantics, and moves the blocking age/AES work off the async reactor threads — directly closing the SP2 final-review "[Medium] blocking I/O on the async runtime" finding for the concurrent (web) path.

### Shared state
`AppState { store: VaultStore, sessions: Mutex<SessionStore> }` (from SP2) is wrapped in an `Arc` and shared by both the unix-socket accept loop and the axum `Router` (as axum state). A new `WebSessions` map lives alongside it for the browser layer:
```rust
struct WebSession { user: String, csrf: String }
struct WebSessions(Mutex<HashMap<String, WebSession>>); // key = opaque cookie token
```
`WebSessions` only maps a browser cookie to a vault-user + CSRF token; the actual unlocked vault stays in the SP2 `SessionStore`, so the web and CLI share one unlock and one auto-lock timer per user.

## 4. Auth & Session Flow

- **`GET /login`** → render `login.html` (username + master password fields, a fresh CSRF token bound to a pre-session or issued on POST).
- **`POST /login`** (form `user`, `password`) → `spawn_blocking(handle_request(Unlock{user,password}))`.
  - On `ok`: generate a 256-bit random token (`rand`), insert `WebSession{user, csrf=<random>}`, set cookie `pw_session=<token>; HttpOnly; SameSite=Strict; Path=/`, redirect `303 → /`.
  - On error: re-render login with "invalid master password" (no cookie set).
- **Auth middleware** (applied to all routes except `/login` and `/static/*`): read `pw_session` cookie → look up `WebSession` → confirm `sessions.is_unlocked(user)` (vault not auto-locked) → **touch** the daemon session by issuing a `Status`/`List` refresh (or a dedicated `handle_request` call that refreshes `last_activity`). If cookie missing / web session gone / vault locked → clear cookie + redirect `303 → /login`. On success, put the resolved `user` + `csrf` into request extensions for handlers.
- **CSRF**: every mutating route (`POST /new`, `POST /entry/:name/delete`, `POST /logout`) requires a `csrf` form field (or `HX-CSRF` header from htmx) equal to the web session's `csrf`; mismatch → `403`. `SameSite=Strict` + loopback already blocks cross-site POSTs; the token is defense-in-depth.
- **`POST /logout`** → `handle_request(Lock{user})` + remove `WebSession` + clear cookie → redirect `/login`.
- **Idle auto-lock**: because each authenticated request refreshes the daemon session, active browsing stays unlocked; 15 min (`PWVAULT_IDLE_SECS`) of inactivity evicts the vault session (SP2 background tick), after which the next request finds it locked and redirects to `/login`. The list page shows a client-side countdown to the lock deadline.

## 5. Routes & Rendering

| Method + path | Purpose | Returns |
| --- | --- | --- |
| `GET /login` / `POST /login` | Login | full page / redirect |
| `POST /logout` | Lock + clear cookie | redirect |
| `GET /` | Vault list (search box, rows with copy/TOTP/delete, lock button, auto-lock countdown) | full page (`list.html`) |
| `GET /search?q=` | Filtered rows | htmx fragment (`_row.html` × N) |
| `GET /entry/:name` | Entry detail (fields, reveal, copy, TOTP) | full page or fragment (`entry.html`) |
| `GET /entry/:name/totp` | Current TOTP code + seconds remaining | htmx fragment (`_totp.html`) |
| `GET /new` | Add-entry form (name, category, username, password, totp_secret, url, notes) | full page |
| `POST /new` | Create entry (`handle_request(Add{…})`) | redirect `/` (or updated list fragment) |
| `POST /entry/:name/delete` | Remove entry (`handle_request(Remove)`) | redirect `/` / htmx row removal |
| `GET /generate?length=&symbols=&…` | Generate a password (in-process `password::generate`) | htmx fragment (`_generated.html`) — fills the add-form field |
| `GET /static/*path` | Embedded CSS / htmx.min.js / font | asset bytes |

- **Reveal / copy**: secret values are fetched on demand (a `GET /entry/:name` returns masked; a reveal action swaps in the value via htmx) and copied client-side with `navigator.clipboard.writeText`. Values are never in the DOM until the user reveals them.
- **TOTP**: the server computes the code (seed never leaves the daemon); a small inline JS shows the countdown and re-requests `/entry/:name/totp` at the 30 s boundary.
- **Search** is server-side substring match over entry names (and institution), returning row fragments — htmx `hx-get` on `keyup changed delay:150ms`.

## 6. Visual Design (dark utilitarian / terminal)

- **Type**: CascadiaMono (already in `assets/CascadiaMono.woff2`) for everything; a single family, weight contrast for hierarchy.
- **Palette** (CSS custom properties): near-black surface (`oklch(18% 0 0)`), raised rows (`oklch(23% 0 0)`), text (`oklch(92% 0 0)`), muted (`oklch(65% 0 0)`), **amber accent** (`oklch(80% 0.14 80)`), danger (`oklch(64% 0.19 25)`).
- **Layout**: fixed max-width column, compact rows, a persistent top bar (`pwvault · <user> ▾ · locks in mm:ss · [lock]`). Category shown as a small mono tag. Copy/TOTP/delete as inline icon-buttons with designed hover/focus/active states.
- **Motion**: compositor-friendly only (opacity/transform) for row reveal + toast ("copied"); respects `prefers-reduced-motion`.
- Meets the design-quality bar via: scale-contrast hierarchy, intentional rhythm, a committed monospace character, semantic color (amber=action, red=danger), and designed interaction states — not a default template.

## 7. Configuration & Startup

- `pwvaultd` starts the HTTP server **iff** `PWVAULT_HTTP_ADDR` is set (e.g. `127.0.0.1:7177`); otherwise it runs CLI-only exactly as SP2. The address MUST be a loopback address — the daemon refuses to bind a non-loopback IP (guards against accidental LAN exposure) and logs a clear error.
- Runs concurrently with the unix-socket accept loop via `tokio::join!`/`tokio::select!` in `main`.
- The SP4 systemd unit will add `Environment=PWVAULT_HTTP_ADDR=127.0.0.1:7177`.

## 8. Dependencies (added to `daemon` only)

`axum` 0.7, `tower`/`tower-http` (limit/trace as needed), `askama` + `askama_axum`, `rust-embed`, `axum-extra` (cookie jar) or `cookie`, `rand` 0.8 (token generation), `urlencoding`/`percent-encoding` as needed. `core` and `protocol` stay unchanged and network-free.

## 9. Error Handling & Security

- Handlers map `ProtoError` → HTTP: `locked` → `303 /login`; `entry_not_found` → `404`; `invalid_password` → re-render login; others → `500` with a generic message (details logged, never secrets).
- Cookies: `HttpOnly` + `SameSite=Strict` + `Path=/`; not `Secure` (plain HTTP on loopback — documented). Tokens are 256-bit CSPRNG, compared in constant time where feasible.
- No secret is logged or placed in a URL/query. TOTP seeds and passwords cross only the loopback socket, never appear in server logs.
- Body size limit (small) on POST via tower-http to bound abuse; `MAX_FRAME`-style caps not needed for HTTP but request bodies are capped.
- Non-loopback bind refusal (see §7). Peer identity for the web layer is the cookie/session, not `SO_PEERCRED` (HTTP has no peer uid); this is acceptable under the loopback+tunnel trust model and is documented.

## 10. Testing (target ≥ 80% on new web logic)

- **Web sessions/auth** (`auth.rs`): token issue/lookup; middleware redirects when cookie missing / vault locked; middleware passes and touches session when unlocked.
- **CSRF**: a mutating POST without / with a wrong token → `403`; with the correct token → proceeds.
- **Handler rendering** via `tower::ServiceExt::oneshot` against the axum `Router` with a temp `PWVAULT_HOME` (in-process — these DO count toward coverage, unlike the separate-process daemon test): `POST /login` (correct → 303 + Set-Cookie; wrong → login re-render), `GET /` (lists entries), `GET /search` (filters), `POST /new` (adds → entry appears), `GET /entry/:name/totp` (6-digit), `POST /entry/:name/delete` (removes), `GET /generate` (length honored), `POST /logout` (clears cookie + locks).
- **Loopback integration**: bind the server on an ephemeral `127.0.0.1:0`, drive `login → list → add → get` with a real HTTP client (hyper/reqwest), assert cookie + rendered content.
- **Non-loopback refusal**: `serve` with a non-loopback addr returns an error.

## 11. Risks & Mitigations

- **CSRF / session fixation**: `SameSite=Strict` + CSRF token + regenerating the token on login; cookie is `HttpOnly`.
- **Blocking crypto under concurrency**: all vault ops go through `spawn_blocking` (also fixes the SP2 review item).
- **Accidental network exposure**: loopback-only bind enforced in code + documented; real remote access is via SSH/Tailscale tunnel, not by binding `0.0.0.0`.
- **Template/asset drift**: askama is compile-time checked; embedded assets are versioned with the binary.
- **Secrets in browser**: revealed only on explicit action, copied via `navigator.clipboard`, never pre-rendered into the DOM; no `Secure` cookie is acceptable because traffic never leaves loopback unencrypted (tunnel handles the network hop).

## 12. Success Criteria

1. With `PWVAULT_HTTP_ADDR=127.0.0.1:7177`, browsing to it shows a login; logging in with username + master password reaches the vault list **without** re-entering the password on subsequent pages.
2. List/search/view/add/delete/generate/TOTP all work from the browser and reflect on disk (and via the CLI, since they share the daemon session).
3. Idle 15 min → next request redirects to login (shared auto-lock); `logout` locks immediately.
4. All vault operations run via `spawn_blocking` (no blocking crypto on reactor threads).
5. Binding a non-loopback address is refused; cookies are `HttpOnly`+`SameSite=Strict`; no secret is logged.
6. `core` and `protocol` remain unchanged; all new deps live in `daemon`.
7. Tests green, ≥ 80% coverage on the new `web/` logic (in-process `oneshot` tests) + a loopback integration test.
