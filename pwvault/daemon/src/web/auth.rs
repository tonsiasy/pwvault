use std::collections::HashMap;
use std::sync::Mutex;

/// Browser session: maps an opaque cookie token to a vault-user + CSRF token.
// Constructed via WebState::new; methods (create/get/remove) land in Task 3.
#[allow(dead_code)]
pub struct WebSessions {
    inner: Mutex<HashMap<String, Session>>,
}

// Session fields are read by the auth middleware and handlers starting Task 3/4.
#[allow(dead_code)]
pub struct Session {
    pub user: String,
    pub csrf: String,
}

impl WebSessions {
    // Called by WebState::new (see mod.rs), used starting Task 9 / test_state.
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for WebSessions {
    fn default() -> Self {
        Self::new()
    }
}
