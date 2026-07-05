// SessionStore is wired into the request dispatcher (Task 6) and the server
// accept/tick loop (Task 7); until then it is only exercised by this module's
// own tests, so clippy's dead-code lint is a false positive at this stage.
#![allow(dead_code)]

use std::collections::HashMap;
use std::time::{Duration, Instant};

use pwvault_core::vault::UnlockedVault;
use pwvault_protocol::SessionInfo;

/// One unlocked vault held in memory.
pub struct Session {
    pub unlocked: UnlockedVault,
    last_activity: Instant,
    created_at: Instant,
}

/// In-memory store of unlocked vaults, keyed by vault-user, with idle auto-lock.
/// All time-dependent methods take an explicit `now: Instant` for deterministic tests.
pub struct SessionStore {
    sessions: HashMap<String, Session>,
    idle_timeout: Duration,
}

impl SessionStore {
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            sessions: HashMap::new(),
            idle_timeout,
        }
    }

    pub fn insert(&mut self, user: String, unlocked: UnlockedVault, now: Instant) {
        self.sessions.insert(
            user,
            Session {
                unlocked,
                last_activity: now,
                created_at: now,
            },
        );
    }

    /// Fetch a session, refreshing its activity timestamp. `None` if locked.
    pub fn get_active(&mut self, user: &str, now: Instant) -> Option<&mut Session> {
        let s = self.sessions.get_mut(user)?;
        s.last_activity = now;
        Some(s)
    }

    pub fn is_unlocked(&self, user: &str) -> bool {
        self.sessions.contains_key(user)
    }

    pub fn remove(&mut self, user: &str) -> bool {
        self.sessions.remove(user).is_some()
    }

    pub fn lock_all(&mut self) -> Vec<String> {
        let users: Vec<String> = self.sessions.keys().cloned().collect();
        self.sessions.clear();
        users
    }

    /// Remove sessions idle longer than the timeout. Returns the evicted users.
    pub fn evict_expired(&mut self, now: Instant) -> Vec<String> {
        let timeout = self.idle_timeout;
        let expired: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_activity) > timeout)
            .map(|(u, _)| u.clone())
            .collect();
        for u in &expired {
            self.sessions.remove(u);
        }
        expired
    }

    pub fn status(&self, now: Instant) -> Vec<SessionInfo> {
        let mut out: Vec<SessionInfo> = self
            .sessions
            .iter()
            .map(|(user, s)| SessionInfo {
                user: user.clone(),
                idle_secs: now.duration_since(s.last_activity).as_secs(),
                age_secs: now.duration_since(s.created_at).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.user.cmp(&b.user));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::SecretString;
    use pwvault_core::vault::VaultStore;
    use tempfile::TempDir;

    fn make_unlocked(tmp: &TempDir, user: &str) -> UnlockedVault {
        let store = VaultStore::new(tmp.path());
        store
            .init(user, &SecretString::new("m".into()), false)
            .unwrap();
        store.unlock(user, &SecretString::new("m".into())).unwrap()
    }

    #[test]
    fn evicts_only_sessions_past_idle_timeout() {
        let tmp = TempDir::new().unwrap();
        let mut store = SessionStore::new(Duration::from_secs(60));
        let t0 = Instant::now();
        store.insert("alice".into(), make_unlocked(&tmp, "alice"), t0);

        // Not yet expired.
        assert!(store.evict_expired(t0 + Duration::from_secs(30)).is_empty());
        assert!(store.is_unlocked("alice"));

        // Past the idle timeout.
        let evicted = store.evict_expired(t0 + Duration::from_secs(61));
        assert_eq!(evicted, vec!["alice".to_string()]);
        assert!(!store.is_unlocked("alice"));
    }

    #[test]
    fn activity_refresh_prevents_eviction() {
        let tmp = TempDir::new().unwrap();
        let mut store = SessionStore::new(Duration::from_secs(60));
        let t0 = Instant::now();
        store.insert("bob".into(), make_unlocked(&tmp, "bob"), t0);

        // Touch at t0+40s resets last_activity.
        assert!(store
            .get_active("bob", t0 + Duration::from_secs(40))
            .is_some());
        // At t0+70s only 30s have passed since the touch → still alive.
        assert!(store.evict_expired(t0 + Duration::from_secs(70)).is_empty());
        assert!(store.is_unlocked("bob"));
    }

    #[test]
    fn lock_all_clears_and_reports() {
        let tmp = TempDir::new().unwrap();
        let mut store = SessionStore::new(Duration::from_secs(60));
        let t0 = Instant::now();
        store.insert("a".into(), make_unlocked(&tmp, "a"), t0);
        store.insert("b".into(), make_unlocked(&tmp, "b"), t0);
        let mut locked = store.lock_all();
        locked.sort();
        assert_eq!(locked, vec!["a".to_string(), "b".to_string()]);
        assert!(!store.is_unlocked("a"));
    }
}
