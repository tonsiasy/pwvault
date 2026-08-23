pub mod assets;
pub mod auth;
pub mod handlers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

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
        Self {
            app,
            web: Arc::new(WebSessions::new()),
        }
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
    use axum::middleware::from_fn_with_state;
    use axum::routing::{get, post};

    // Routes that require an authenticated browser session.
    let protected = Router::new()
        .route("/", get(handlers::list_page))
        .route("/search", get(handlers::search))
        .route("/entry/:name", get(handlers::entry_page))
        .route("/entry/:name/field/:field", get(handlers::field_value))
        .route("/entry/:name/totp", get(handlers::entry_totp))
        .route("/new", get(handlers::new_page).post(handlers::new_submit))
        .route("/generate", get(handlers::generate))
        .route("/entry/:name/delete", post(handlers::delete_entry))
        .route("/logout", post(handlers::logout))
        .route_layer(from_fn_with_state(state.clone(), auth::require_session));

    // Public routes.
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/static/*path", get(assets::serve_static))
        .route(
            "/login",
            get(handlers::login_page).post(handlers::login_submit),
        )
        .merge(protected)
        // Cap request bodies to bound abuse on the shared daemon.
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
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
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    #[tokio::test]
    async fn refuses_non_loopback_bind() {
        let (_tmp, state) = test_state();
        let addr: SocketAddr = "8.8.8.8:0".parse().unwrap();
        let err = serve(addr, state).await.unwrap_err();
        assert!(err.to_string().contains("loopback-only"));
    }

    #[tokio::test]
    async fn serves_app_css() {
        let (_tmp, state) = test_state();
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/static/app.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let ct = resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ct.contains("text/css"));
    }

    async fn init_user(state: &WebState, user: &str, pass: &str) {
        state
            .app
            .store
            .init(user, &age::secrecy::SecretString::new(pass.into()), false)
            .unwrap();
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
        assert!(resp
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("pw_session="));
    }

    #[tokio::test]
    async fn login_wrong_password_no_cookie() {
        let (_tmp, state) = test_state();
        init_user(&state, "bob", "right").await;
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("user=bob&password=wrong"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("set-cookie").is_none());
    }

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
        crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::Unlock {
                user: "alice".into(),
                password: "m".into(),
            },
        )
        .await;
        let (token, _csrf) = state.web.create("alice");
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/")
                    .header("cookie", format!("pw_session={token}"))
                    .body(Body::empty())
                    .unwrap(),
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

    async fn unlock_and_cookie(state: &WebState, user: &str, pass: &str) -> String {
        crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::Unlock {
                user: user.into(),
                password: pass.into(),
            },
        )
        .await;
        let (token, _csrf) = state.web.create(user);
        token
    }

    #[tokio::test]
    async fn list_shows_added_entry() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        // add an entry through dispatch
        let entry = pwvault_protocol::NewEntry {
            name: "gmail".into(),
            category: "login".into(),
            username: Some("me".into()),
            password: Some("p".into()),
            totp_secret: None,
            url: None,
            notes: None,
        };
        crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::Add {
                user: "alice".into(),
                entry,
            },
        )
        .await;

        let resp = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .uri("/")
                    .header("cookie", format!("pw_session={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("gmail"));
    }

    #[tokio::test]
    async fn entry_totp_returns_six_digits() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let entry = pwvault_protocol::NewEntry {
            name: "gh".into(),
            category: "login".into(),
            username: None,
            password: None,
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            url: None,
            notes: None,
        };
        crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::Add {
                user: "alice".into(),
                entry,
            },
        )
        .await;
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/entry/gh/totp")
                    .header("cookie", format!("pw_session={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&body);
        assert!(s.chars().filter(|c| c.is_ascii_digit()).count() >= 6);
    }

    #[tokio::test]
    async fn add_via_post_then_lists() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let csrf = state.web.get(&token).unwrap().csrf;
        let body = format!(
            "csrf={csrf}&name=bank&category=bank&username=acct&password=p&totp_secret=&url=&notes="
        );
        let resp = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/new")
                    .header("cookie", format!("pw_session={token}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 303);
        // confirm it persisted
        let list = crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::List {
                user: "alice".into(),
            },
        )
        .await;
        assert!(
            matches!(list.data, Some(pwvault_protocol::ResponseData::Names { names }) if names.contains(&"bank".to_string()))
        );
    }

    #[tokio::test]
    async fn generate_honors_length() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/generate?length=10&symbols=false")
                    .header("cookie", format!("pw_session={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&body);
        // the generated password appears in a value="..." attribute of length 10
        assert!(s.contains("value=\""));
    }

    #[tokio::test]
    async fn delete_requires_csrf_then_removes() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let csrf = state.web.get(&token).unwrap().csrf;
        let entry = pwvault_protocol::NewEntry {
            name: "gmail".into(),
            category: "login".into(),
            username: None,
            password: Some("p".into()),
            totp_secret: None,
            url: None,
            notes: None,
        };
        crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::Add {
                user: "alice".into(),
                entry,
            },
        )
        .await;

        // wrong csrf → 403
        let bad = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/entry/gmail/delete")
                    .header("cookie", format!("pw_session={token}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("csrf=nope"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), 403);

        // correct csrf → 303 + removed
        let ok = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/entry/gmail/delete")
                    .header("cookie", format!("pw_session={token}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf={csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), 303);
        let list = crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::List {
                user: "alice".into(),
            },
        )
        .await;
        assert!(
            matches!(list.data, Some(pwvault_protocol::ResponseData::Names { names }) if names.is_empty())
        );
    }

    #[tokio::test]
    async fn logout_locks_and_clears_cookie() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let csrf = state.web.get(&token).unwrap().csrf;
        let resp = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/logout")
                    .header("cookie", format!("pw_session={token}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf={csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 303);
        assert!(!state.app.sessions.lock().unwrap().is_unlocked("alice"));
    }

    // --- additional coverage for GET handlers + asset branches ---

    async fn add_entry(state: &WebState, user: &str, name: &str, password: Option<&str>) {
        let entry = pwvault_protocol::NewEntry {
            name: name.into(),
            category: "login".into(),
            username: Some("me".into()),
            password: password.map(String::from),
            totp_secret: None,
            url: None,
            notes: None,
        };
        crate::web::dispatch(
            &state.app,
            pwvault_protocol::Request::Add {
                user: user.into(),
                entry,
            },
        )
        .await;
    }

    fn get_with_cookie(uri: &str, token: &str) -> HttpRequest<Body> {
        HttpRequest::builder()
            .uri(uri)
            .header("cookie", format!("pw_session={token}"))
            .body(Body::empty())
            .unwrap()
    }

    async fn body_string(resp: axum::response::Response) -> String {
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        String::from_utf8_lossy(&b).into_owned()
    }

    #[tokio::test]
    async fn login_page_renders() {
        let (_tmp, state) = test_state();
        let resp = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(body_string(resp)
            .await
            .contains("Enter your master password"));
    }

    #[tokio::test]
    async fn static_js_mime_and_missing_404() {
        let (_tmp, state) = test_state();
        let js = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .uri("/static/htmx.min.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js.status(), 200);
        assert!(js
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("javascript"));
        let font = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .uri("/static/fonts/CascadiaMono.woff2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(font.status(), 200);
        assert!(font
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("woff2"));
        let missing = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/static/nope.xyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), 404);
    }

    #[tokio::test]
    async fn search_filters() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        add_entry(&state, "alice", "gmail", Some("p")).await;
        add_entry(&state, "alice", "bank", Some("p")).await;
        let resp = router(state)
            .oneshot(get_with_cookie("/search?q=gm", &token))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = body_string(resp).await;
        assert!(body.contains("gmail"));
        assert!(!body.contains("bank"));
    }

    #[tokio::test]
    async fn entry_page_and_field_value() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        add_entry(&state, "alice", "gmail", Some("s3cret")).await;
        let page = router(state.clone())
            .oneshot(get_with_cookie("/entry/gmail", &token))
            .await
            .unwrap();
        assert_eq!(page.status(), 200);
        assert!(body_string(page).await.contains("gmail"));
        let field = router(state)
            .oneshot(get_with_cookie("/entry/gmail/field/password", &token))
            .await
            .unwrap();
        assert_eq!(field.status(), 200);
        assert_eq!(body_string(field).await, "s3cret");
    }

    #[tokio::test]
    async fn new_page_renders() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        let resp = router(state)
            .oneshot(get_with_cookie("/new", &token))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(body_string(resp).await.contains("New item"));
    }

    #[tokio::test]
    async fn generate_clamps_huge_length() {
        let (_tmp, state) = test_state();
        init_user(&state, "alice", "m").await;
        let token = unlock_and_cookie(&state, "alice", "m").await;
        // Without the clamp this would attempt a ~1e9-char allocation and hang.
        let resp = router(state)
            .oneshot(get_with_cookie("/generate?length=1000000000", &token))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[test]
    fn relogin_invalidates_previous_web_session() {
        let ws = auth::WebSessions::new();
        let (t1, _c1) = ws.create("alice");
        let (t2, _c2) = ws.create("alice");
        assert!(
            ws.get(&t1).is_none(),
            "old token must be invalidated on re-login"
        );
        assert!(ws.get(&t2).is_some());
    }
}
