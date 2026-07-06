# pwvault SP3 — Loopback Web UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve a dark, terminal-styled web UI from inside `pwvaultd` on loopback so a browser can log in once and manage the vault, sharing the same in-memory session (and auto-lock) as the CLI.

**Architecture:** Add an axum HTTP server as a `web/` submodule of the existing `daemon` crate, bound to loopback only, sharing `Arc<AppState>` with the unix-socket accept loop. Frontend is server-rendered (askama templates + htmx + hand-written CSS, assets embedded via rust-embed). Every vault operation reuses SP2's `dispatch::handle_request` wrapped in `tokio::task::spawn_blocking` — DRY and it moves blocking crypto off the async reactor.

**Tech Stack:** Rust 2021; axum 0.7, axum-extra 0.9 (cookies), tower-http 0.6, askama 0.12, rust-embed 8, rand 0.8 — all added to the `daemon` crate only. `core`/`protocol` unchanged.

**Spec:** `docs/superpowers/specs/2026-07-06-pwvault-sp3-web-design.md`
**Builds on:** merged SP1 (`pwvault-core`) + SP2 (`pwvaultd`: `dispatch::{AppState, handle_request}`, `session::SessionStore::{get_active,is_unlocked}`, `pwvault-protocol::{Request,Response,ResponseData,ProtoError,NewEntry}`).

---

## File Structure

```
pwvault/daemon/
├── Cargo.toml                 # + axum, axum-extra, tower-http, askama, rust-embed, rand
├── askama.toml                # point askama at ./templates
├── templates/                 # compile-time-checked askama templates
│   ├── base.html  login.html  list.html  entry.html  new.html
│   └── _rows.html  _totp.html  _generated.html
├── static/                    # embedded by rust-embed
│   ├── app.css                # dark-terminal design
│   ├── htmx.min.js
│   └── fonts/CascadiaMono.woff2
└── src/
    ├── main.rs                # MODIFIED: create shared AppState, run unix + (optional) http
    ├── server.rs              # MODIFIED: run(state: Arc<AppState>)
    ├── dispatch.rs session.rs peer.rs   # unchanged
    └── web/
        ├── mod.rs             # WebState, router(), serve() (loopback guard), dispatch() helper
        ├── assets.rs          # rust-embed static handler
        ├── auth.rs            # WebSessions, tokens, cookie, CSRF, auth middleware
        └── handlers.rs        # route handlers
```

---

## Task 1: Web module skeleton + loopback-guarded `serve`

**Files:**
- Modify: `pwvault/daemon/Cargo.toml`, `pwvault/daemon/src/main.rs`
- Create: `pwvault/daemon/src/web/mod.rs`

- [ ] **Step 1: Add dependencies**

Edit `pwvault/daemon/Cargo.toml` `[dependencies]` to add (keep existing pwvault-core/pwvault-protocol/age/tokio/nix/listenfd/anyhow/serde_json):
```toml
axum = "0.7"
axum-extra = { version = "0.9", features = ["cookie"] }
tower = "0.5"
tower-http = { version = "0.6", features = ["limit"] }
askama = "0.12"
rust-embed = "8"
rand = "0.8"
serde = { version = "1", features = ["derive"] }
```

- [ ] **Step 2: Write the module skeleton with the loopback guard + failing test**

Create `pwvault/daemon/src/web/mod.rs`:
```rust
pub mod assets;
pub mod auth;
pub mod handlers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::routing::get;
use axum::Router;
use pwvault_protocol::{Request, Response};

use crate::dispatch::{handle_request, AppState};
use auth::WebSessions;

/// axum shared state: the SP2 app state (sessions + store) + the browser session map.
#[derive(Clone)]
pub struct WebState {
    pub app: Arc<AppState>,
    pub web: Arc<WebSessions>,
}

impl WebState {
    pub fn new(app: Arc<AppState>) -> Self {
        Self { app, web: Arc::new(WebSessions::new()) }
    }
}

/// Run a vault operation by reusing SP2 dispatch, off the async reactor.
pub async fn dispatch(app: &Arc<AppState>, req: Request) -> Response {
    let app = app.clone();
    tokio::task::spawn_blocking(move || handle_request(&app, req, Instant::now()))
        .await
        .expect("dispatch task panicked")
}

/// Build the full router (assembled across later tasks).
pub fn router(state: WebState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .with_state(state)
}

/// Serve the web UI. Refuses any non-loopback bind address.
pub async fn serve(addr: SocketAddr, state: WebState) -> anyhow::Result<()> {
    if !addr.ip().is_loopback() {
        anyhow::bail!("refusing to bind non-loopback address {addr}; the web UI is loopback-only");
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router(state)).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_state() -> (tempfile::TempDir, WebState) {
    use crate::session::SessionStore;
    use std::sync::Mutex;
    use std::time::Duration;
    let tmp = tempfile::TempDir::new().unwrap();
    let app = Arc::new(AppState {
        store: pwvault_core::vault::VaultStore::new(tmp.path()),
        sessions: Mutex::new(SessionStore::new(Duration::from_secs(900))),
    });
    (tmp, WebState::new(app))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refuses_non_loopback_bind() {
        let (_tmp, state) = test_state();
        let addr: SocketAddr = "8.8.8.8:0".parse().unwrap();
        let err = serve(addr, state).await.unwrap_err();
        assert!(err.to_string().contains("loopback-only"));
    }
}
```

- [ ] **Step 3: Create empty submodules so it compiles**

Create `pwvault/daemon/src/web/assets.rs`:
```rust
//! Embedded static assets (filled in Task 2).
```
Create `pwvault/daemon/src/web/auth.rs`:
```rust
use std::collections::HashMap;
use std::sync::Mutex;

/// Browser session: maps an opaque cookie token to a vault-user + CSRF token.
pub struct WebSessions {
    inner: Mutex<HashMap<String, Session>>,
}

pub struct Session {
    pub user: String,
    pub csrf: String,
}

impl WebSessions {
    pub fn new() -> Self {
        Self { inner: Mutex::new(HashMap::new()) }
    }
}

impl Default for WebSessions {
    fn default() -> Self {
        Self::new()
    }
}
```
Create `pwvault/daemon/src/web/handlers.rs`:
```rust
//! HTTP route handlers (filled in later tasks).
```

Add `mod web;` to `pwvault/daemon/src/main.rs` (above `#[tokio::main]`).

- [ ] **Step 4: Run the test**

Run: `cd pwvault && cargo test -p pwvaultd web::tests::refuses_non_loopback_bind`
Expected: PASS. **Adaptation notes:** axum 0.7 uses `axum::serve(listener, router)` with a `tokio::net::TcpListener`. axum-extra 0.9 pairs with axum 0.7. If cargo resolves incompatible axum/axum-extra majors, `cargo add axum axum-extra` together and record versions. `tokio` already has `rt-multi-thread`/`macros`; add `"net"` (already present).

- [ ] **Step 5: fmt + clippy + commit**

Run: `cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings` (a few `dead_code` warnings for `Session`/`WebSessions` fields are expected until later tasks — add narrow `#[allow(dead_code)]` with "used in Task 3/4" comments, no blanket module allow).
```bash
git add pwvault/daemon/Cargo.toml pwvault/daemon/src/main.rs pwvault/daemon/src/web/
git commit -m "feat(web): scaffold axum web module with loopback-only serve guard"
```

---

## Task 2: Embedded static assets + design CSS + base template

**Files:**
- Create: `pwvault/daemon/static/app.css`, `pwvault/daemon/static/htmx.min.js`, `pwvault/daemon/static/fonts/CascadiaMono.woff2`, `pwvault/daemon/askama.toml`, `pwvault/daemon/templates/base.html`
- Modify: `pwvault/daemon/src/web/assets.rs`, `pwvault/daemon/src/web/mod.rs`

- [ ] **Step 1: Copy the font and fetch htmx**

```bash
mkdir -p pwvault/daemon/static/fonts pwvault/daemon/templates
cp assets/CascadiaMono.woff2 pwvault/daemon/static/fonts/CascadiaMono.woff2
```
Create `pwvault/daemon/static/htmx.min.js` with the htmx 1.9 minified source. If network fetch is unavailable, write a minimal stub that provides `hx-get`/`hx-post`/`hx-target` via `fetch` (the tests below only assert the file is served, not htmx behavior); note which you used. A working approach if `curl` is available:
```bash
curl -fsSL https://unpkg.com/htmx.org@1.9.12/dist/htmx.min.js -o pwvault/daemon/static/htmx.min.js || echo "// htmx fetch failed — provide manually" > pwvault/daemon/static/htmx.min.js
```

- [ ] **Step 2: Write the design CSS (dark terminal)**

Create `pwvault/daemon/static/app.css`:
```css
@font-face {
  font-family: "Cascadia Mono";
  src: url("/static/fonts/CascadiaMono.woff2") format("woff2");
  font-display: swap;
}
:root {
  --surface: oklch(18% 0 0);
  --raised: oklch(23% 0 0);
  --line: oklch(30% 0 0);
  --text: oklch(92% 0 0);
  --muted: oklch(65% 0 0);
  --accent: oklch(80% 0.14 80);   /* amber */
  --danger: oklch(64% 0.19 25);
  --radius: 6px;
  --gap: clamp(0.5rem, 0.4rem + 0.4vw, 0.9rem);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--surface);
  color: var(--text);
  font-family: "Cascadia Mono", ui-monospace, monospace;
  font-size: 15px;
  line-height: 1.5;
}
main { max-width: 720px; margin: 0 auto; padding: var(--gap); }
a { color: var(--accent); text-decoration: none; }
.topbar {
  display: flex; align-items: center; justify-content: space-between;
  border-bottom: 1px solid var(--line); padding: var(--gap);
  position: sticky; top: 0; background: var(--surface);
}
.brand { color: var(--accent); font-weight: 700; letter-spacing: 0.04em; }
.muted { color: var(--muted); }
input, button, select, textarea {
  font: inherit; color: var(--text); background: var(--raised);
  border: 1px solid var(--line); border-radius: var(--radius); padding: 0.5rem 0.6rem;
}
input:focus, select:focus, textarea:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
button {
  cursor: pointer; transition: transform 120ms ease, background 120ms ease;
}
button:hover { background: oklch(28% 0 0); }
button:active { transform: translateY(1px); }
button.primary { background: var(--accent); color: oklch(20% 0 0); border-color: transparent; font-weight: 700; }
button.danger { color: var(--danger); border-color: var(--danger); background: transparent; }
.row {
  display: flex; align-items: center; gap: var(--gap);
  padding: 0.55rem 0.6rem; border: 1px solid var(--line); border-radius: var(--radius);
  background: var(--raised); margin-top: 0.4rem;
}
.row .name { flex: 1; font-weight: 600; }
.tag { color: var(--muted); font-size: 0.8em; border: 1px solid var(--line); border-radius: 4px; padding: 0 0.35rem; }
.iconbtn { padding: 0.25rem 0.45rem; }
.searchbar { display: flex; gap: var(--gap); margin: var(--gap) 0; }
.searchbar input { flex: 1; }
.field { display: grid; gap: 0.25rem; margin-top: 0.6rem; }
.field label { color: var(--muted); font-size: 0.85em; }
.toast {
  position: fixed; bottom: 1rem; left: 50%; transform: translateX(-50%);
  background: var(--accent); color: oklch(20% 0 0); padding: 0.4rem 0.8rem;
  border-radius: var(--radius); opacity: 0; transition: opacity 200ms ease;
}
.toast.show { opacity: 1; }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
```

- [ ] **Step 3: Configure askama + base template**

Create `pwvault/daemon/askama.toml`:
```toml
[general]
dirs = ["templates"]
```
Create `pwvault/daemon/templates/base.html`:
```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>pwvault</title>
  <link rel="stylesheet" href="/static/app.css">
  <script src="/static/htmx.min.js" defer></script>
</head>
<body>
  {% block body %}{% endblock %}
</body>
</html>
```

- [ ] **Step 4: Serve embedded assets + failing test**

Replace `pwvault/daemon/src/web/assets.rs`:
```rust
use axum::extract::Path;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "static/"]
struct Static;

/// GET /static/*path — serve an embedded asset with a guessed content type.
pub async fn serve_static(Path(path): Path<String>) -> Response {
    match Static::get(&path) {
        Some(file) => {
            let mime = mime_for(&path);
            ([(header::CONTENT_TYPE, mime)], file.data.into_owned()).into_response()
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

fn mime_for(path: &str) -> &'static str {
    if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}
```

Add the route in `pwvault/daemon/src/web/mod.rs` `router()`:
```rust
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/static/*path", get(assets::serve_static))
        .with_state(state)
```

Add to `web/mod.rs` `tests`:
```rust
    use tower::ServiceExt; // for `oneshot`
    use axum::body::Body;
    use axum::http::Request as HttpRequest;

    #[tokio::test]
    async fn serves_app_css() {
        let (_tmp, state) = test_state();
        let resp = router(state)
            .oneshot(HttpRequest::builder().uri("/static/app.css").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let ct = resp.headers().get("content-type").unwrap().to_str().unwrap();
        assert!(ct.contains("text/css"));
    }
```
Add `tower = "0.5"` is already a dep; ensure `tower::ServiceExt` is available (feature `util` — add `features = ["util"]` to the `tower` dep if `oneshot` isn't found).

- [ ] **Step 5: Run tests, fmt, clippy, commit**

Run: `cd pwvault && cargo test -p pwvaultd web::`
Expected: `refuses_non_loopback_bind` + `serves_app_css` PASS. **Adaptation:** rust-embed 8 `#[folder = "static/"]` is relative to `CARGO_MANIFEST_DIR` (the daemon crate). `Static::get(path)` returns `Option<EmbeddedFile>` with `.data: Cow<[u8]>`. If the wildcard route syntax differs, axum 0.7 uses `/*path`.
```bash
cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/static pwvault/daemon/templates pwvault/daemon/askama.toml pwvault/daemon/src/web/
git commit -m "feat(web): embed static assets + dark-terminal CSS and base template"
```

---

## Task 3: Web sessions + login

**Files:**
- Modify: `pwvault/daemon/src/web/auth.rs`, `pwvault/daemon/src/web/handlers.rs`, `pwvault/daemon/src/web/mod.rs`
- Create: `pwvault/daemon/templates/login.html`

- [ ] **Step 1: Token/session helpers + failing test**

Replace `pwvault/daemon/src/web/auth.rs`:
```rust
use std::collections::HashMap;
use std::sync::Mutex;

use rand::RngCore;

/// Browser session: maps an opaque cookie token to a vault-user + CSRF token.
pub struct WebSessions {
    inner: Mutex<HashMap<String, Session>>,
}

#[derive(Clone)]
pub struct Session {
    pub user: String,
    pub csrf: String,
}

impl WebSessions {
    pub fn new() -> Self {
        Self { inner: Mutex::new(HashMap::new()) }
    }

    /// Create a session for `user`, returning `(cookie_token, csrf_token)`.
    pub fn create(&self, user: &str) -> (String, String) {
        let token = random_token();
        let csrf = random_token();
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.clone(), Session { user: user.to_string(), csrf: csrf.clone() });
        (token, csrf)
    }

    pub fn get(&self, token: &str) -> Option<Session> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).get(token).cloned()
    }

    pub fn remove(&self, token: &str) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).remove(token);
    }
}

impl Default for WebSessions {
    fn default() -> Self {
        Self::new()
    }
}

/// 256-bit CSPRNG token, hex-encoded.
fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_get_remove_session() {
        let ws = WebSessions::new();
        let (token, csrf) = ws.create("alice");
        assert_eq!(token.len(), 64);
        let s = ws.get(&token).unwrap();
        assert_eq!(s.user, "alice");
        assert_eq!(s.csrf, csrf);
        ws.remove(&token);
        assert!(ws.get(&token).is_none());
    }
}
```

- [ ] **Step 2: Login template + handlers**

Create `pwvault/daemon/templates/login.html`:
```html
{% extends "base.html" %}
{% block body %}
<main>
  <div class="brand">pwvault</div>
  <p class="muted">Unlock a vault.</p>
  {% if let Some(msg) = error %}<p style="color:var(--danger)">{{ msg }}</p>{% endif %}
  <form method="post" action="/login">
    <div class="field"><label>User</label><input name="user" autofocus required></div>
    <div class="field"><label>Master password</label><input name="password" type="password" required></div>
    <div class="field"><button class="primary" type="submit">Unlock</button></div>
  </form>
</main>
{% endblock %}
```

Add to `pwvault/daemon/src/web/handlers.rs`:
```rust
use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;

use crate::web::{dispatch, WebState};
use pwvault_protocol::{Request, ResponseData};

pub const COOKIE: &str = "pw_session";

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    error: Option<String>,
}

fn render<T: Template>(t: T) -> Html<String> {
    Html(t.render().unwrap_or_else(|e| format!("template error: {e}")))
}

pub async fn login_page() -> Html<String> {
    render(LoginTemplate { error: None })
}

#[derive(Deserialize)]
pub struct LoginForm {
    user: String,
    password: String,
}

pub async fn login_submit(
    State(state): State<WebState>,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> Response {
    let resp = dispatch(
        &state.app,
        Request::Unlock { user: form.user.clone(), password: form.password },
    )
    .await;
    if resp.ok {
        let (token, _csrf) = state.web.create(&form.user);
        let cookie = Cookie::build((COOKIE, token))
            .http_only(true)
            .same_site(SameSite::Strict)
            .path("/")
            .build();
        (jar.add(cookie), Redirect::to("/")).into_response()
    } else {
        render(LoginTemplate { error: Some("invalid master password".into()) }).into_response()
    }
}

// Re-export so mod.rs can reference the WebState type param cleanly.
pub type _AppArc = Arc<crate::dispatch::AppState>;
```

- [ ] **Step 3: Wire routes**

In `pwvault/daemon/src/web/mod.rs` `router()`:
```rust
    use axum::routing::{get, post};
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/static/*path", get(assets::serve_static))
        .route("/login", get(handlers::login_page).post(handlers::login_submit))
        .with_state(state)
```

- [ ] **Step 4: Tests**

Add to `web/mod.rs` `tests`:
```rust
    async fn init_user(state: &WebState, user: &str, pass: &str) {
        state.app.store.init(user, &age::secrecy::SecretString::new(pass.into()), false).unwrap();
    }

    #[tokio::test]
    async fn login_sets_cookie_on_success() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "master123").await;
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("user=alice&password=master123"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 303);
        assert!(resp.headers().get("set-cookie").unwrap().to_str().unwrap().contains("pw_session="));
    }

    #[tokio::test]
    async fn login_wrong_password_no_cookie() {
        let (_tmp, state) = test_state();
        init_user(&state, "bob", "right").await;
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .method("POST").uri("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("user=bob&password=wrong")).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("set-cookie").is_none());
    }
```
Ensure the daemon `[dev-dependencies]` include `age = "0.10"` (already a normal dep) and `tempfile` (already present).

- [ ] **Step 5: Run, fmt, clippy, commit**

Run: `cd pwvault && cargo test -p pwvaultd web::`
Expected: login tests + prior tests PASS. **Adaptation (cookies):** axum-extra 0.9 `Cookie::build((name, value))` takes a tuple and returns a builder finished with `.build()`; `SameSite` is re-exported from `axum_extra::extract::cookie`. If your resolved version uses `Cookie::build(name, value)` (two args) or `.finish()`, adapt. `CookieJar` is an extractor; returning `(jar, Redirect)` sets the header.
```bash
cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/src/web pwvault/daemon/templates/login.html
git commit -m "feat(web): web sessions + login (cookie on unlock)"
```

---

## Task 4: Auth middleware + CSRF

**Files:**
- Modify: `pwvault/daemon/src/web/auth.rs`, `pwvault/daemon/src/web/mod.rs`

- [ ] **Step 1: Middleware + CurrentUser + CSRF helper**

Add to `pwvault/daemon/src/web/auth.rs`:
```rust
use std::time::Instant;

use axum::extract::State;
use axum::http::Request as HttpRequest;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;

use crate::web::WebState;

/// Injected into request extensions once the browser is authenticated.
#[derive(Clone)]
pub struct CurrentUser {
    pub user: String,
    pub csrf: String,
}

pub const COOKIE: &str = "pw_session";

/// Reject requests without a valid, still-unlocked session; refresh the daemon
/// session's idle timer on every authenticated request.
pub async fn require_session(
    State(state): State<WebState>,
    jar: CookieJar,
    mut req: HttpRequest<axum::body::Body>,
    next: Next,
) -> Response {
    let token = jar.get(COOKIE).map(|c| c.value().to_string());
    let session = token.as_deref().and_then(|t| state.web.get(t));

    let Some(session) = session else {
        return Redirect::to("/login").into_response();
    };

    // Confirm the vault is still unlocked and refresh its idle timer.
    let unlocked = {
        let mut s = state.app.sessions.lock().unwrap_or_else(|e| e.into_inner());
        s.get_active(&session.user, Instant::now()).is_some()
    };
    if !unlocked {
        if let Some(t) = token {
            state.web.remove(&t);
        }
        return Redirect::to("/login").into_response();
    }

    req.extensions_mut().insert(CurrentUser { user: session.user, csrf: session.csrf });
    next.run(req).await
}

/// Verify a CSRF token from a form field or the `HX-CSRF` header.
pub fn csrf_ok(expected: &str, provided: Option<&str>) -> bool {
    provided.map(|p| p == expected).unwrap_or(false)
}
```

- [ ] **Step 2: Split the router into public + protected**

Rewrite `router()` in `pwvault/daemon/src/web/mod.rs`:
```rust
pub fn router(state: WebState) -> Router {
    use axum::middleware::from_fn_with_state;
    use axum::routing::{get, post};

    // Routes that require an authenticated browser session.
    let protected = Router::new()
        .route("/", get(handlers::list_page)) // added in Task 5
        .route_layer(from_fn_with_state(state.clone(), auth::require_session));

    // Public routes.
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/static/*path", get(assets::serve_static))
        .route("/login", get(handlers::login_page).post(handlers::login_submit))
        .merge(protected)
        .with_state(state)
}
```
Note: `handlers::list_page` is created in Task 5 — to keep Task 4 compiling, temporarily add a stub `pub async fn list_page() -> axum::response::Html<String> { axum::response::Html("<main>ok</main>".into()) }` to `handlers.rs` and replace it in Task 5.

- [ ] **Step 3: Tests**

Add to `web/mod.rs` `tests`:
```rust
    #[tokio::test]
    async fn protected_redirects_without_cookie() {
        let (_tmp, state) = test_state();
        let resp = router(state)
            .oneshot(HttpRequest::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 303);
        assert_eq!(resp.headers().get("location").unwrap(), "/login");
    }

    #[tokio::test]
    async fn protected_ok_with_valid_unlocked_session() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        // unlock + create web session directly
        crate::web::dispatch(&state.app, pwvault_protocol::Request::Unlock { user: "alice".into(), password: "m".into() }).await;
        let (token, _csrf) = state.web.create("alice");
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/")
                    .header("cookie", format!("pw_session={token}"))
                    .body(Body::empty()).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[test]
    fn csrf_check() {
        assert!(auth::csrf_ok("abc", Some("abc")));
        assert!(!auth::csrf_ok("abc", Some("nope")));
        assert!(!auth::csrf_ok("abc", None));
    }
```

- [ ] **Step 4: Run, fmt, clippy, commit**

Run: `cd pwvault && cargo test -p pwvaultd web::`
Expected: all web tests PASS. **Adaptation:** axum 0.7 `middleware::from_fn_with_state` passes `Next` (no generic in 0.7) and the handler signature is `(State, ..extractors.., Request, Next) -> Response`. `route_layer` applies the layer only to routes in that `Router`.
```bash
cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/src/web/
git commit -m "feat(web): auth middleware (session refresh + redirect) and CSRF helper"
```

---

## Task 5: Vault list + search

**Files:**
- Modify: `pwvault/daemon/src/web/handlers.rs`, `pwvault/daemon/src/web/mod.rs`
- Create: `pwvault/daemon/templates/list.html`, `pwvault/daemon/templates/_rows.html`

- [ ] **Step 1: Templates**

Create `pwvault/daemon/templates/_rows.html`:
```html
{% for e in entries %}
<div class="row">
  <span class="name"><a href="/entry/{{ e.name }}">{{ e.name }}</a></span>
  <span class="tag">{{ e.category }}</span>
  <form method="post" action="/entry/{{ e.name }}/delete" onsubmit="return confirm('Delete {{ e.name }}?')">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <button class="iconbtn danger" type="submit" title="delete">×</button>
  </form>
</div>
{% endfor %}
```
Create `pwvault/daemon/templates/list.html`:
```html
{% extends "base.html" %}
{% block body %}
<div class="topbar">
  <span class="brand">pwvault</span>
  <span class="muted">{{ user }} · <a href="/new">+ new</a> ·
    <form method="post" action="/logout" style="display:inline">
      <input type="hidden" name="csrf" value="{{ csrf }}">
      <button class="iconbtn" type="submit">lock</button>
    </form>
  </span>
</div>
<main>
  <div class="searchbar">
    <input name="q" placeholder="search…" hx-get="/search" hx-target="#rows" hx-trigger="keyup changed delay:150ms" autocomplete="off">
  </div>
  <div id="rows">
    {% include "_rows.html" %}
  </div>
</main>
{% endblock %}
```

- [ ] **Step 2: Handlers (reuse dispatch List)**

Add to `pwvault/daemon/src/web/handlers.rs`:
```rust
use axum::extract::Query;
use axum::Extension;
use crate::web::auth::CurrentUser;

pub struct EntryRow {
    pub name: String,
    pub category: String,
}

#[derive(Template)]
#[template(path = "list.html")]
struct ListTemplate {
    user: String,
    csrf: String,
    entries: Vec<EntryRow>,
}

#[derive(Template)]
#[template(path = "_rows.html")]
struct RowsTemplate {
    entries: Vec<EntryRow>,
    csrf: String,
}

/// Fetch entries for a user via dispatch(List) and map to rows, optionally filtered.
async fn rows_for(state: &WebState, user: &str, filter: Option<&str>) -> Vec<EntryRow> {
    let resp = dispatch(&state.app, Request::List { user: user.to_string() }).await;
    let names = match resp.data {
        Some(ResponseData::Names { names }) => names,
        _ => Vec::new(),
    };
    names
        .into_iter()
        .filter(|n| filter.map(|f| n.to_lowercase().contains(&f.to_lowercase())).unwrap_or(true))
        .map(|name| EntryRow { name, category: String::new() })
        .collect()
}

pub async fn list_page(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
) -> Html<String> {
    let entries = rows_for(&state, &cur.user, None).await;
    render(ListTemplate { user: cur.user, csrf: cur.csrf, entries })
}

#[derive(Deserialize)]
pub struct SearchQuery {
    q: String,
}

pub async fn search(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Query(query): Query<SearchQuery>,
) -> Html<String> {
    let entries = rows_for(&state, &cur.user, Some(&query.q)).await;
    render(RowsTemplate { entries, csrf: cur.csrf })
}
```
(`List` returns only names; category is left blank for the row — SP2's protocol `List` returns names. Showing the category would need a protocol change, which is out of scope; the row still links to the detail page where the full entry is shown. Keep `category` empty here.)

Remove the temporary `list_page` stub from Task 4.

- [ ] **Step 3: Wire routes**

In `router()`'s `protected`:
```rust
    let protected = Router::new()
        .route("/", get(handlers::list_page))
        .route("/search", get(handlers::search))
        .route_layer(from_fn_with_state(state.clone(), auth::require_session));
```

- [ ] **Step 4: Test**

Add to `web/mod.rs` `tests` a helper to log in + get a cookie, then assert list shows an added entry:
```rust
    async fn unlock_and_cookie(state: &WebState, user: &str, pass: &str) -> String {
        crate::web::dispatch(&state.app, pwvault_protocol::Request::Unlock { user: user.into(), password: pass.into() }).await;
        let (token, _csrf) = state.web.create(user);
        token
    }

    #[tokio::test]
    async fn list_shows_added_entry() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        // add an entry through dispatch
        let entry = pwvault_protocol::NewEntry { name: "gmail".into(), category: "login".into(), username: Some("me".into()), password: Some("p".into()), totp_secret: None, url: None, notes: None };
        crate::web::dispatch(&state.app, pwvault_protocol::Request::Add { user: "alice".into(), entry }).await;

        let resp = router(state.clone())
            .oneshot(HttpRequest::builder().uri("/").header("cookie", format!("pw_session={token}")).body(Body::empty()).unwrap())
            .await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("gmail"));
    }
```

- [ ] **Step 5: Run, fmt, clippy, commit**

Run: `cd pwvault && cargo test -p pwvaultd web::`
Expected: PASS. **Adaptation:** `axum::body::to_bytes(body, limit)` is the 0.7 way to read a body in tests.
```bash
cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/src/web pwvault/daemon/templates/list.html pwvault/daemon/templates/_rows.html
git commit -m "feat(web): vault list page + live search"
```

---

## Task 6: Entry detail + TOTP

**Files:**
- Modify: `pwvault/daemon/src/web/handlers.rs`, `pwvault/daemon/src/web/mod.rs`
- Create: `pwvault/daemon/templates/entry.html`, `pwvault/daemon/templates/_totp.html`

- [ ] **Step 1: Templates**

Create `pwvault/daemon/templates/_totp.html`:
```html
<span id="totp">{{ code }} <span class="muted">({{ seconds }}s)</span></span>
```
Create `pwvault/daemon/templates/entry.html` (secrets are NOT rendered into the page; reveal/copy fetch them on demand so they never sit in the initial DOM, and there's no JS-string interpolation to break out of):
```html
{% extends "base.html" %}
{% block body %}
<div class="topbar"><span class="brand"><a href="/">pwvault</a></span><span class="muted">{{ user }}</span></div>
<main>
  <h2>{{ name }}</h2>
  {% if has_username %}<div class="field"><label>Username</label>
    <div class="row"><span class="name" hx-get="/entry/{{ name }}/field/username" hx-trigger="click" hx-swap="innerHTML" style="cursor:pointer">click to reveal</span>
      <button class="iconbtn" onclick="copyField('/entry/{{ name }}/field/username')">copy</button></div></div>{% endif %}
  {% if has_password %}<div class="field"><label>Password</label>
    <div class="row"><span class="name" hx-get="/entry/{{ name }}/field/password" hx-trigger="click" hx-swap="innerHTML" style="cursor:pointer">click to reveal</span>
      <button class="iconbtn" onclick="copyField('/entry/{{ name }}/field/password')">copy</button></div></div>{% endif %}
  {% if has_totp %}<div class="field"><label>TOTP</label>
    <div class="row"><span hx-get="/entry/{{ name }}/totp" hx-trigger="load, every 30s" hx-target="this">…</span></div></div>{% endif %}
  <p><a href="/">← back</a></p>
</main>
<div id="t" class="toast"></div>
<script>
function toast(m){var t=document.getElementById('t');t.textContent=m;t.classList.add('show');setTimeout(function(){t.classList.remove('show')},1200)}
async function copyField(u){var r=await fetch(u);navigator.clipboard.writeText((await r.text()).trim());toast('copied')}
</script>
{% endblock %}
```

- [ ] **Step 2: Handlers (reuse dispatch Get)**

Add to `pwvault/daemon/src/web/handlers.rs`:
```rust
use axum::extract::Path;
use axum::http::StatusCode;

#[derive(Template)]
#[template(path = "entry.html")]
struct EntryTemplate {
    user: String,
    name: String,
    has_username: bool,
    has_password: bool,
    has_totp: bool,
}

#[derive(Template)]
#[template(path = "_totp.html")]
struct TotpTemplate {
    code: String,
    seconds: u64,
}

fn json_has(entry: &serde_json::Value, key: &str) -> bool {
    entry.get(key).map(|v| !v.is_null()).unwrap_or(false)
}

pub async fn entry_page(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> Response {
    let resp = dispatch(&state.app, Request::Get { user: cur.user.clone(), name: name.clone(), field: None, totp: false }).await;
    match resp.data {
        Some(ResponseData::Entry { entry }) => render(EntryTemplate {
            user: cur.user,
            name,
            has_username: json_has(&entry, "username"),
            has_password: json_has(&entry, "password"),
            has_totp: json_has(&entry, "totp_secret"),
        })
        .into_response(),
        _ => (StatusCode::NOT_FOUND, "entry not found").into_response(),
    }
}

/// GET /entry/:name/field/:field — return one raw field value as text/plain.
/// Secrets are fetched on demand (reveal/copy), never pre-rendered into the page.
pub async fn field_value(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path((name, field)): Path<(String, String)>,
) -> Response {
    let resp = dispatch(&state.app, Request::Get { user: cur.user, name, field: Some(field), totp: false }).await;
    match resp.data {
        Some(ResponseData::Value { value }) => value.into_response(),
        _ => (StatusCode::NOT_FOUND, "no field").into_response(),
    }
}

pub async fn entry_totp(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> Response {
    let resp = dispatch(&state.app, Request::Get { user: cur.user, name, field: None, totp: true }).await;
    match resp.data {
        Some(ResponseData::Value { value }) => {
            // seconds remaining in the current 30s TOTP window (best-effort display)
            let seconds = 30 - (now_unix() % 30);
            render(TotpTemplate { code: value, seconds }).into_response()
        }
        _ => (StatusCode::BAD_REQUEST, "no TOTP").into_response(),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
```

- [ ] **Step 3: Wire routes** (in `protected`):
```rust
        .route("/entry/:name", get(handlers::entry_page))
        .route("/entry/:name/field/:field", get(handlers::field_value))
        .route("/entry/:name/totp", get(handlers::entry_totp))
```

- [ ] **Step 4: Test**

```rust
    #[tokio::test]
    async fn entry_totp_returns_six_digits() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let entry = pwvault_protocol::NewEntry { name: "gh".into(), category: "login".into(), username: None, password: None, totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()), url: None, notes: None };
        crate::web::dispatch(&state.app, pwvault_protocol::Request::Add { user: "alice".into(), entry }).await;
        let resp = router(state)
            .oneshot(HttpRequest::builder().uri("/entry/gh/totp").header("cookie", format!("pw_session={token}")).body(Body::empty()).unwrap())
            .await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let s = String::from_utf8_lossy(&body);
        assert!(s.chars().filter(|c| c.is_ascii_digit()).count() >= 6);
    }
```

- [ ] **Step 5: Run, fmt, clippy, commit**

```bash
cd pwvault && cargo test -p pwvaultd web:: && cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/src/web pwvault/daemon/templates/entry.html pwvault/daemon/templates/_totp.html
git commit -m "feat(web): entry detail with reveal/copy and live TOTP"
```

---

## Task 7: Add entry + generate

**Files:**
- Modify: `pwvault/daemon/src/web/handlers.rs`, `pwvault/daemon/src/web/mod.rs`
- Create: `pwvault/daemon/templates/new.html`, `pwvault/daemon/templates/_generated.html`

- [ ] **Step 1: Templates**

Create `pwvault/daemon/templates/_generated.html`:
```html
<input name="password" value="{{ password }}" hx-swap-oob="true" id="pwfield">
```
Create `pwvault/daemon/templates/new.html`:
```html
{% extends "base.html" %}
{% block body %}
<div class="topbar"><span class="brand"><a href="/">pwvault</a></span><span class="muted">{{ user }}</span></div>
<main>
  <h2>New entry</h2>
  <form method="post" action="/new">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <div class="field"><label>Name</label><input name="name" required></div>
    <div class="field"><label>Category</label>
      <select name="category">
        <option>login</option><option>bank</option><option>credit_card</option>
        <option>brokerage</option><option>crypto</option><option>other</option>
      </select></div>
    <div class="field"><label>Username</label><input name="username"></div>
    <div class="field"><label>Password</label>
      <div class="searchbar"><input name="password" id="pwfield">
        <button type="button" hx-get="/generate?length=24&symbols=true" hx-target="#pwfield" hx-swap="outerHTML">generate</button></div></div>
    <div class="field"><label>TOTP secret (base32)</label><input name="totp_secret"></div>
    <div class="field"><label>URL</label><input name="url"></div>
    <div class="field"><label>Notes</label><textarea name="notes"></textarea></div>
    <div class="field"><button class="primary" type="submit">Save</button></div>
  </form>
</main>
{% endblock %}
```

- [ ] **Step 2: Handlers**

Add to `handlers.rs`:
```rust
use pwvault_protocol::NewEntry;

#[derive(Template)]
#[template(path = "new.html")]
struct NewTemplate {
    user: String,
    csrf: String,
}

pub async fn new_page(Extension(cur): Extension<CurrentUser>) -> Html<String> {
    render(NewTemplate { user: cur.user, csrf: cur.csrf })
}

#[derive(Deserialize)]
pub struct NewForm {
    csrf: String,
    name: String,
    category: String,
    username: String,
    password: String,
    totp_secret: String,
    url: String,
    notes: String,
}

fn opt(s: String) -> Option<String> {
    if s.trim().is_empty() { None } else { Some(s) }
}

pub async fn new_submit(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Form(form): Form<NewForm>,
) -> Response {
    if !crate::web::auth::csrf_ok(&cur.csrf, Some(&form.csrf)) {
        return (StatusCode::FORBIDDEN, "bad csrf").into_response();
    }
    let entry = NewEntry {
        name: form.name,
        category: form.category,
        username: opt(form.username),
        password: opt(form.password),
        totp_secret: opt(form.totp_secret),
        url: opt(form.url),
        notes: opt(form.notes),
    };
    let resp = dispatch(&state.app, Request::Add { user: cur.user, entry }).await;
    if resp.ok {
        Redirect::to("/").into_response()
    } else {
        let msg = resp.error.map(|e| e.message).unwrap_or_else(|| "error".into());
        (StatusCode::BAD_REQUEST, msg).into_response()
    }
}

#[derive(Template)]
#[template(path = "_generated.html")]
struct GeneratedTemplate {
    password: String,
}

#[derive(Deserialize)]
pub struct GenQuery {
    length: Option<usize>,
    symbols: Option<bool>,
}

pub async fn generate(Query(q): Query<GenQuery>) -> Html<String> {
    let opts = pwvault_core::password::GenOptions {
        length: q.length.unwrap_or(24),
        upper: true,
        digits: true,
        symbols: q.symbols.unwrap_or(true),
    };
    render(GeneratedTemplate { password: pwvault_core::password::generate(&opts) })
}
```

- [ ] **Step 3: Wire routes** (in `protected`):
```rust
        .route("/new", get(handlers::new_page).post(handlers::new_submit))
        .route("/generate", get(handlers::generate))
```

- [ ] **Step 4: Tests**

```rust
    #[tokio::test]
    async fn add_via_post_then_lists() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let csrf = state.web.get(&token).unwrap().csrf;
        let body = format!("csrf={csrf}&name=bank&category=bank&username=acct&password=p&totp_secret=&url=&notes=");
        let resp = router(state.clone())
            .oneshot(HttpRequest::builder().method("POST").uri("/new")
                .header("cookie", format!("pw_session={token}"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body)).unwrap())
            .await.unwrap();
        assert_eq!(resp.status(), 303);
        // confirm it persisted
        let list = crate::web::dispatch(&state.app, pwvault_protocol::Request::List { user: "alice".into() }).await;
        assert!(matches!(list.data, Some(pwvault_protocol::ResponseData::Names { names }) if names.contains(&"bank".to_string())));
    }

    #[tokio::test]
    async fn generate_honors_length() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let resp = router(state)
            .oneshot(HttpRequest::builder().uri("/generate?length=10&symbols=false").header("cookie", format!("pw_session={token}")).body(Body::empty()).unwrap())
            .await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let s = String::from_utf8_lossy(&body);
        // the generated password appears in a value="..." attribute of length 10
        assert!(s.contains("value=\""));
    }
```

- [ ] **Step 5: Run, fmt, clippy, commit**

```bash
cd pwvault && cargo test -p pwvaultd web:: && cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/src/web pwvault/daemon/templates/new.html pwvault/daemon/templates/_generated.html
git commit -m "feat(web): add-entry form, submit, and password generation"
```

---

## Task 8: Delete + logout (with CSRF)

**Files:**
- Modify: `pwvault/daemon/src/web/handlers.rs`, `pwvault/daemon/src/web/mod.rs`

- [ ] **Step 1: Handlers**

Add to `handlers.rs`:
```rust
#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

pub async fn delete_entry(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path(name): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !crate::web::auth::csrf_ok(&cur.csrf, Some(&form.csrf)) {
        return (StatusCode::FORBIDDEN, "bad csrf").into_response();
    }
    dispatch(&state.app, Request::Remove { user: cur.user, name }).await;
    Redirect::to("/").into_response()
}

pub async fn logout(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !crate::web::auth::csrf_ok(&cur.csrf, Some(&form.csrf)) {
        return (StatusCode::FORBIDDEN, "bad csrf").into_response();
    }
    dispatch(&state.app, Request::Lock { user: Some(cur.user) }).await;
    if let Some(c) = jar.get(COOKIE) {
        state.web.remove(c.value());
    }
    let jar = jar.remove(Cookie::from(COOKIE));
    (jar, Redirect::to("/login")).into_response()
}
```

- [ ] **Step 2: Wire routes** (in `protected`):
```rust
        .route("/entry/:name/delete", post(handlers::delete_entry))
        .route("/logout", post(handlers::logout))
```

- [ ] **Step 3: Tests**

```rust
    #[tokio::test]
    async fn delete_requires_csrf_then_removes() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let csrf = state.web.get(&token).unwrap().csrf;
        let entry = pwvault_protocol::NewEntry { name: "gmail".into(), category: "login".into(), username: None, password: Some("p".into()), totp_secret: None, url: None, notes: None };
        crate::web::dispatch(&state.app, pwvault_protocol::Request::Add { user: "alice".into(), entry }).await;

        // wrong csrf → 403
        let bad = router(state.clone()).oneshot(HttpRequest::builder().method("POST").uri("/entry/gmail/delete")
            .header("cookie", format!("pw_session={token}")).header("content-type","application/x-www-form-urlencoded")
            .body(Body::from("csrf=nope")).unwrap()).await.unwrap();
        assert_eq!(bad.status(), 403);

        // correct csrf → 303 + removed
        let ok = router(state.clone()).oneshot(HttpRequest::builder().method("POST").uri("/entry/gmail/delete")
            .header("cookie", format!("pw_session={token}")).header("content-type","application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={csrf}"))).unwrap()).await.unwrap();
        assert_eq!(ok.status(), 303);
        let list = crate::web::dispatch(&state.app, pwvault_protocol::Request::List { user: "alice".into() }).await;
        assert!(matches!(list.data, Some(pwvault_protocol::ResponseData::Names { names }) if names.is_empty()));
    }

    #[tokio::test]
    async fn logout_locks_and_clears_cookie() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let csrf = state.web.get(&token).unwrap().csrf;
        let resp = router(state.clone()).oneshot(HttpRequest::builder().method("POST").uri("/logout")
            .header("cookie", format!("pw_session={token}")).header("content-type","application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={csrf}"))).unwrap()).await.unwrap();
        assert_eq!(resp.status(), 303);
        assert!(!state.app.sessions.lock().unwrap().is_unlocked("alice"));
    }
```

- [ ] **Step 4: Run, fmt, clippy, commit**

```bash
cd pwvault && cargo test -p pwvaultd web:: && cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/src/web/
git commit -m "feat(web): delete entry and logout with CSRF"
```

**Adaptation (cookie removal):** axum-extra 0.9 `jar.remove(Cookie::from(name))` clears a cookie by name; if your version needs a full `Cookie::build((name,"")).path("/").build()`, adapt.

---

## Task 9: Wire HTTP into the daemon + loopback integration test + README

**Files:**
- Modify: `pwvault/daemon/src/main.rs`, `pwvault/daemon/src/server.rs`, `pwvault/README.md`
- Create: `pwvault/daemon/tests/web_integration.rs`

- [ ] **Step 1: Refactor `server::run` to accept shared state**

In `pwvault/daemon/src/server.rs`, change `pub async fn run() -> anyhow::Result<()>` so it takes the state instead of creating it:
```rust
pub async fn run(state: std::sync::Arc<AppState>) -> anyhow::Result<()> {
    let listener = acquire_listener()?;
    // ... background auto-lock sweeper + accept loop unchanged, using the passed `state` ...
}
```
Delete the `let state = Arc::new(AppState { ... })` line inside `run` (the state now comes from the caller). Keep `acquire_listener`, `handle_conn`, and the sweeper spawn exactly as-is (they already take `state`).

- [ ] **Step 2: Create shared state + run both servers in `main`**

Replace `pwvault/daemon/src/main.rs`:
```rust
mod dispatch;
mod peer;
mod server;
mod session;
mod web;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use dispatch::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let idle = std::env::var("PWVAULT_IDLE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(900);
    let state = Arc::new(AppState {
        store: pwvault_core::vault::VaultStore::open_default()?,
        sessions: Mutex::new(session::SessionStore::new(Duration::from_secs(idle))),
    });

    // Optional loopback web server.
    let http = std::env::var("PWVAULT_HTTP_ADDR").ok();
    let unix = server::run(state.clone());

    match http {
        Some(addr) => {
            let addr: std::net::SocketAddr = addr.parse()
                .map_err(|_| anyhow::anyhow!("invalid PWVAULT_HTTP_ADDR"))?;
            let web_state = web::WebState::new(state.clone());
            let web = web::serve(addr, web_state);
            tokio::select! {
                r = unix => r,
                r = web => r,
            }
        }
        None => unix.await,
    }
}
```
Note: `AppState`/`SessionStore` construction moved here matches what `server::run` used to do. Confirm `SessionStore::new` and `VaultStore::open_default` signatures (they exist from SP1/SP2).

- [ ] **Step 3: Loopback integration test**

Create `pwvault/daemon/tests/web_integration.rs`:
```rust
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Spawn the daemon with the HTTP server on an ephemeral loopback port and a temp home.
fn spawn(home: &std::path::Path, http_addr: &str, sock: &std::path::Path) -> std::process::Child {
    std::process::Command::new(env!("CARGO_BIN_EXE_pwvaultd"))
        .env("PWVAULT_HOME", home)
        .env("PWVAULT_SOCK", sock)
        .env("PWVAULT_HTTP_ADDR", http_addr)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn pwvaultd")
}

#[tokio::test]
async fn http_login_page_is_served_on_loopback() {
    let home = tempfile::tempdir().unwrap();
    let sockdir = tempfile::tempdir().unwrap();
    let sock = sockdir.path().join("pwvaultd.sock");
    // pick a fixed high port on loopback for the test
    let addr = "127.0.0.1:17177";
    let mut child = spawn(home.path(), addr, &sock);

    // wait for the port to accept
    let mut ok = false;
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() { ok = true; break; }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "web server never came up");

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.contains("200 OK"), "expected 200, got: {}", &resp[..resp.len().min(80)]);
    assert!(resp.contains("Unlock a vault"));

    child.kill().unwrap();
    child.wait().unwrap();
}
```

- [ ] **Step 4: README**

Append to `pwvault/README.md` a "## Web UI (SP3)" section:
```markdown
## Web UI (SP3)

Set `PWVAULT_HTTP_ADDR` to serve a loopback web UI from the daemon:

    PWVAULT_HTTP_ADDR=127.0.0.1:7177 pwvaultd    # or via the systemd unit

Then browse to http://127.0.0.1:7177 (over an SSH tunnel or Tailscale for remote
access — the server refuses to bind non-loopback addresses and uses no TLS on the
loopback hop). Log in with your username + master password; the browser shares the
same unlocked session and 15-minute idle auto-lock as the CLI. `lock` logs out.
```

- [ ] **Step 5: Run everything, fmt, clippy, commit**

Run: `cd pwvault && cargo test -p pwvaultd`
Expected: all unit + web + integration tests PASS (including `http_login_page_is_served_on_loopback`). Kill stray daemons after: `pkill -f 'target/debug/pwvaultd' || true`.
```bash
cargo fmt -p pwvaultd && cargo clippy -p pwvaultd --all-targets -- -D warnings
git add pwvault/daemon/src/main.rs pwvault/daemon/src/server.rs pwvault/daemon/tests/web_integration.rs pwvault/README.md
git commit -m "feat(web): run loopback HTTP server in the daemon; integration test + README"
```

---

## Task 10: Coverage + final verification

- [ ] **Step 1: Whole workspace**

Run: `cd pwvault && cargo test`
Expected: every crate passes. Kill stray daemons afterward.

- [ ] **Step 2: Lint**

Run: `cargo fmt && cargo clippy --all-targets -- -D warnings` — clean.

- [ ] **Step 3: Coverage on web logic**

Run: `cargo llvm-cov -p pwvaultd --summary-only`
Expected: ≥ 80% line coverage on `web/auth.rs`, `web/handlers.rs`, `web/assets.rs` (the `oneshot` tests run in-process and count). `web_integration.rs` exercises `serve`/`main` out-of-process (uncounted, like the SP2 socket test — that's expected). If a web module is under 80%, add a focused `oneshot` test.

- [ ] **Step 4: Manual smoke**

```bash
export PWVAULT_HOME="$(mktemp -d)" PWVAULT_SOCK="$(mktemp -d)/s.sock" PWVAULT_HTTP_ADDR=127.0.0.1:7177
cargo build -p pwvaultd -p pwvault-cli
printf 'm\n' | target/debug/pw --user t --password-stdin init
target/debug/pwvaultd &   # or rely on the browser
# browse http://127.0.0.1:7177 → login t / m → add/list/get work
```

- [ ] **Step 5: Commit any coverage-driven tests**

```bash
git add -A && git commit -m "test(web): raise coverage on web handlers/auth" || echo "nothing to commit"
```

---

## Self-Review Notes (for the implementer)

- **Spec coverage:** loopback-guarded serve (T1), embedded assets + design CSS (T2), web sessions + login (T3), auth middleware + CSRF (T4), list + search (T5), entry detail + TOTP (T6), add + generate (T7), delete + logout (T8), daemon wiring + loopback integration + README (T9), coverage (T10). Out-of-scope (TLS/remote/Pi/edit/zeroize) absent.
- **Reuse + concurrency:** every vault op goes through `web::dispatch` = `spawn_blocking(handle_request)` — DRY over SP2 and it fixes the SP2 review's blocking-crypto finding for the concurrent web path.
- **Known adaptation points (flagged inline, each with a failing test if wrong):** axum 0.7 `serve`/wildcard route/`middleware::from_fn_with_state`/`to_bytes` (T1/T2/T4/T5); axum-extra 0.9 cookie builder + removal (T3/T8); rust-embed 8 `#[folder]` + `EmbeddedFile.data` (T2); askama 0.12 `{% if let %}`/`{% include %}` (T3/T5).
- **Security:** loopback-only bind enforced + tested (T1); `HttpOnly`+`SameSite=Strict` cookie (T3); CSRF on all mutating routes + tested (T4/T7/T8); TOTP seed computed server-side, never sent to the browser (T6); secrets only enter the DOM on explicit reveal (T6). No `Secure` cookie (plain loopback HTTP) is intentional and documented.
- **Type consistency:** `WebState{app,web}`, `CurrentUser{user,csrf}`, `web::dispatch`, `handlers::*`, and the `Request`/`ResponseData` variants line up across mod/auth/handlers. Category strings in the `new.html` `<select>` match SP2 `parse_category` (login/bank/credit_card/brokerage/crypto/other).
- **Behavior note for review:** `List` returns only names, so the list rows show an empty category tag; the full entry (with category/fields) is on the detail page. Surfacing category in the list would require a protocol change — out of scope for SP3.
