// AppState/handle_request are wired into the connection handler in Task 7
// (server.rs); until then they are only exercised by this module's own tests,
// so clippy's dead-code lint is a false positive at this stage.
#![allow(dead_code)]

use std::sync::Mutex;
use std::time::Instant;

use age::secrecy::SecretString;
use pwvault_core::model::{Category, Entry};
use pwvault_core::vault::VaultStore;
use pwvault_protocol::{NewEntry, ProtoError, Request, Response, ResponseData};

use crate::session::SessionStore;

/// Shared daemon state: the vault store (file access) + the in-memory sessions.
pub struct AppState {
    pub store: VaultStore,
    pub sessions: Mutex<SessionStore>,
}

/// Map a core error into a protocol error (never leaks secrets).
fn proto_err(e: pwvault_core::Error) -> ProtoError {
    use pwvault_core::Error as E;
    let key = match &e {
        E::InvalidPassword => "invalid_password",
        E::EntryNotFound(_) => "entry_not_found",
        E::EntryExists(_) => "entry_exists",
        E::VaultNotFound(_) => "vault_not_found",
        E::VaultExists(_) => "vault_exists",
        E::UnsupportedSchemaVersion(_) => "unsupported_schema_version",
        E::Corrupt(_) => "corrupt",
        E::Migration(_) => "migration",
        E::Io(_) => "io",
        E::Age(_) => "crypto",
    };
    ProtoError::new(key, e.to_string())
}

fn parse_category(s: &str) -> Result<Category, ProtoError> {
    match s {
        "bank" => Ok(Category::Bank),
        "credit_card" => Ok(Category::CreditCard),
        "brokerage" => Ok(Category::Brokerage),
        "login" => Ok(Category::Login),
        "crypto" => Ok(Category::Crypto),
        "other" => Ok(Category::Other),
        _ => Err(ProtoError::new(
            "invalid_parameter",
            format!("unknown category: {s}"),
        )),
    }
}

/// Handle one request against the shared state. Pure w.r.t. transport.
pub fn handle_request(state: &AppState, req: Request, now: Instant) -> Response {
    match req {
        Request::Unlock { user, password } => {
            match state.store.unlock(&user, &SecretString::new(password)) {
                Ok(unlocked) => {
                    let mut s = state.sessions.lock().unwrap();
                    s.insert(user.clone(), unlocked, now);
                    Response::ok(ResponseData::Unlocked { user, idle_secs: 0 })
                }
                Err(e) => Response::err(proto_err(e)),
            }
        }
        Request::Lock { user } => {
            let mut s = state.sessions.lock().unwrap();
            let locked = match user {
                Some(u) => {
                    if s.remove(&u) {
                        vec![u]
                    } else {
                        vec![]
                    }
                }
                None => s.lock_all(),
            };
            Response::ok(ResponseData::Locked { locked })
        }
        Request::Status => {
            let s = state.sessions.lock().unwrap();
            Response::ok(ResponseData::Status {
                sessions: s.status(now),
            })
        }
        Request::List { user } => {
            let mut s = state.sessions.lock().unwrap();
            match s.get_active(&user, now) {
                Some(sess) => {
                    let names = sess
                        .unlocked
                        .vault
                        .names()
                        .iter()
                        .map(|n| n.to_string())
                        .collect();
                    Response::ok(ResponseData::Names { names })
                }
                None => Response::err(ProtoError::locked()),
            }
        }
        Request::Get {
            user,
            name,
            field,
            totp,
        } => {
            let mut s = state.sessions.lock().unwrap();
            let sess = match s.get_active(&user, now) {
                Some(sess) => sess,
                None => return Response::err(ProtoError::locked()),
            };
            let entry = match sess.unlocked.vault.get(&name) {
                Some(e) => e,
                None => return Response::err(proto_err(pwvault_core::Error::EntryNotFound(name))),
            };
            if totp {
                match &entry.totp_secret {
                    Some(secret) => match pwvault_core::totp::current_code(secret) {
                        Ok(code) => Response::ok(ResponseData::Value { value: code }),
                        Err(e) => Response::err(proto_err(e)),
                    },
                    None => Response::err(ProtoError::new("no_totp", "entry has no TOTP secret")),
                }
            } else if let Some(f) = field {
                let value = match f.as_str() {
                    "username" => entry.username.clone().unwrap_or_default(),
                    "password" => entry.password.clone().unwrap_or_default(),
                    other => match entry.fields.iter().find(|x| x.label == other) {
                        Some(x) => x.value.clone(),
                        None => {
                            return Response::err(ProtoError::new(
                                "no_field",
                                format!("no such field: {other}"),
                            ))
                        }
                    },
                };
                Response::ok(ResponseData::Value { value })
            } else {
                match serde_json::to_value(entry) {
                    Ok(v) => Response::ok(ResponseData::Entry { entry: v }),
                    Err(e) => Response::err(ProtoError::new("serialize", e.to_string())),
                }
            }
        }
        Request::Add { user, entry } => {
            let mut s = state.sessions.lock().unwrap();
            let sess = match s.get_active(&user, now) {
                Some(sess) => sess,
                None => return Response::err(ProtoError::locked()),
            };
            let NewEntry {
                name,
                category,
                username,
                password,
                totp_secret,
                url,
                notes,
            } = entry;
            let cat = match parse_category(&category) {
                Ok(c) => c,
                Err(e) => return Response::err(e),
            };
            let mut e = Entry::new(&name, cat);
            e.username = username;
            e.password = password;
            e.totp_secret = totp_secret;
            e.url = url;
            e.notes = notes;
            if let Err(err) = sess.unlocked.vault.add(e) {
                return Response::err(proto_err(err));
            }
            if let Err(err) = state.store.save(&user, &sess.unlocked) {
                return Response::err(proto_err(err));
            }
            Response::ok(ResponseData::Added { added: name })
        }
        Request::Remove { user, name } => {
            let mut s = state.sessions.lock().unwrap();
            let sess = match s.get_active(&user, now) {
                Some(sess) => sess,
                None => return Response::err(ProtoError::locked()),
            };
            if let Err(err) = sess.unlocked.vault.remove(&name) {
                return Response::err(proto_err(err));
            }
            if let Err(err) = state.store.save(&user, &sess.unlocked) {
                return Response::err(proto_err(err));
            }
            Response::ok(ResponseData::Removed { removed: name })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pwvault_protocol::ResponseData;
    use std::time::Duration;
    use tempfile::TempDir;

    fn state_with_user(tmp: &TempDir, user: &str) -> AppState {
        let store = VaultStore::new(tmp.path());
        store
            .init(user, &SecretString::new("m".into()), false)
            .unwrap();
        AppState {
            store,
            sessions: Mutex::new(SessionStore::new(Duration::from_secs(900))),
        }
    }

    #[test]
    fn locked_until_unlocked_then_full_flow() {
        let tmp = TempDir::new().unwrap();
        let state = state_with_user(&tmp, "alice");
        let now = Instant::now();

        // list before unlock → locked
        let r = handle_request(
            &state,
            Request::List {
                user: "alice".into(),
            },
            now,
        );
        assert_eq!(r.error.unwrap().key, "locked");

        // unlock
        let r = handle_request(
            &state,
            Request::Unlock {
                user: "alice".into(),
                password: "m".into(),
            },
            now,
        );
        assert!(r.ok);

        // add
        let entry = NewEntry {
            name: "gmail".into(),
            category: "login".into(),
            username: Some("me".into()),
            password: Some("p".into()),
            totp_secret: None,
            url: None,
            notes: None,
        };
        let r = handle_request(
            &state,
            Request::Add {
                user: "alice".into(),
                entry,
            },
            now,
        );
        assert!(matches!(r.data, Some(ResponseData::Added { .. })));

        // list shows it
        let r = handle_request(
            &state,
            Request::List {
                user: "alice".into(),
            },
            now,
        );
        assert!(
            matches!(r.data, Some(ResponseData::Names { names }) if names == vec!["gmail".to_string()])
        );

        // get --field username
        let r = handle_request(
            &state,
            Request::Get {
                user: "alice".into(),
                name: "gmail".into(),
                field: Some("username".into()),
                totp: false,
            },
            now,
        );
        assert!(matches!(r.data, Some(ResponseData::Value { value }) if value == "me"));

        // wrong password unlock → invalid_password
        let r = handle_request(
            &state,
            Request::Unlock {
                user: "alice".into(),
                password: "wrong".into(),
            },
            now,
        );
        // already unlocked with "m"; unlock re-runs and replaces. wrong pw fails:
        assert_eq!(r.error.unwrap().key, "invalid_password");

        // lock → subsequent list locked
        let r = handle_request(
            &state,
            Request::Lock {
                user: Some("alice".into()),
            },
            now,
        );
        assert!(r.ok);
        let r = handle_request(
            &state,
            Request::List {
                user: "alice".into(),
            },
            now,
        );
        assert_eq!(r.error.unwrap().key, "locked");
    }

    #[test]
    fn add_persists_across_relock() {
        let tmp = TempDir::new().unwrap();
        let state = state_with_user(&tmp, "bob");
        let now = Instant::now();
        handle_request(
            &state,
            Request::Unlock {
                user: "bob".into(),
                password: "m".into(),
            },
            now,
        );
        let entry = NewEntry {
            name: "bank".into(),
            category: "bank".into(),
            username: None,
            password: Some("x".into()),
            totp_secret: None,
            url: None,
            notes: None,
        };
        handle_request(
            &state,
            Request::Add {
                user: "bob".into(),
                entry,
            },
            now,
        );
        handle_request(
            &state,
            Request::Lock {
                user: Some("bob".into()),
            },
            now,
        );

        // Re-unlock and confirm the entry was saved to disk.
        handle_request(
            &state,
            Request::Unlock {
                user: "bob".into(),
                password: "m".into(),
            },
            now,
        );
        let r = handle_request(&state, Request::List { user: "bob".into() }, now);
        assert!(
            matches!(r.data, Some(ResponseData::Names { names }) if names == vec!["bank".to_string()])
        );
    }
}
