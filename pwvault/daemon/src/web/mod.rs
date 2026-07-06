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
// Constructed from main.rs in Task 9; fields are read by handlers starting Task 3.
#[allow(dead_code)]
#[derive(Clone)]
pub struct WebState {
    pub app: Arc<AppState>,
    pub web: Arc<WebSessions>,
}

impl WebState {
    // Called from main.rs in Task 9 (and by the test_state helper below).
    #[allow(dead_code)]
    pub fn new(app: Arc<AppState>) -> Self {
        Self {
            app,
            web: Arc::new(WebSessions::new()),
        }
    }
}

/// Run a vault operation by reusing SP2 dispatch, off the async reactor.
// Called by web handlers starting Task 3.
#[allow(dead_code)]
pub async fn dispatch(app: &Arc<AppState>, req: Request) -> Response {
    let app = app.clone();
    tokio::task::spawn_blocking(move || handle_request(&app, req, Instant::now()))
        .await
        .expect("dispatch task panicked")
}

/// Build the full router (assembled across later tasks).
// Called by serve() below and directly by oneshot tests starting Task 2.
#[allow(dead_code)]
pub fn router(state: WebState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/static/*path", get(assets::serve_static))
        .with_state(state)
}

/// Serve the web UI. Refuses any non-loopback bind address.
// Called from main.rs in Task 9.
#[allow(dead_code)]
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
}
