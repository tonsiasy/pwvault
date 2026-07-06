use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use axum::extract::State;
use axum::http::Request as HttpRequest;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar};
use rand::RngCore;

use crate::web::WebState;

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
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Create a session for `user`, returning `(cookie_token, csrf_token)`.
    pub fn create(&self, user: &str) -> (String, String) {
        let token = random_token();
        let csrf = random_token();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Invalidate any prior sessions for this user: one active web session per
        // user bounds map growth on the long-running daemon and prevents an old
        // cookie from becoming valid again after a re-login.
        map.retain(|_, s| s.user != user);
        map.insert(
            token.clone(),
            Session {
                user: user.to_string(),
                csrf: csrf.clone(),
            },
        );
        (token, csrf)
    }

    pub fn get(&self, token: &str) -> Option<Session> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(token)
            .cloned()
    }

    pub fn remove(&self, token: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(token);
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
        return (jar.remove(Cookie::from(COOKIE)), Redirect::to("/login")).into_response();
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
        return (jar.remove(Cookie::from(COOKIE)), Redirect::to("/login")).into_response();
    }

    req.extensions_mut().insert(CurrentUser {
        user: session.user,
        csrf: session.csrf,
    });
    next.run(req).await
}

/// Verify a CSRF token from a form field or the `HX-CSRF` header, in constant
/// time for equal-length inputs.
pub fn csrf_ok(expected: &str, provided: Option<&str>) -> bool {
    match provided {
        Some(p) if p.len() == expected.len() => {
            p.bytes()
                .zip(expected.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
        }
        _ => false,
    }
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
