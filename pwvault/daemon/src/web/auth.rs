use std::collections::HashMap;
use std::sync::Mutex;

use rand::RngCore;

/// Browser session: maps an opaque cookie token to a vault-user + CSRF token.
pub struct WebSessions {
    inner: Mutex<HashMap<String, Session>>,
}

// Fields are read by the auth middleware and handlers starting Task 4.
#[allow(dead_code)]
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
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).insert(
            token.clone(),
            Session {
                user: user.to_string(),
                csrf: csrf.clone(),
            },
        );
        (token, csrf)
    }

    // Called by the auth middleware starting Task 4.
    #[allow(dead_code)]
    pub fn get(&self, token: &str) -> Option<Session> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(token)
            .cloned()
    }

    // Called by the auth middleware / logout handler starting Task 4/8.
    #[allow(dead_code)]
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
