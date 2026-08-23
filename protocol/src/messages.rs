use serde::{Deserialize, Serialize};

/// A request from a client (CLI/web) to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Request {
    Unlock {
        user: String,
        password: String,
    },
    Lock {
        user: Option<String>,
    }, // None => lock all
    Status,
    List {
        user: String,
    },
    Get {
        user: String,
        name: String,
        field: Option<String>,
        totp: bool,
    },
    Add {
        user: String,
        entry: NewEntry,
    },
    Remove {
        user: String,
        name: String,
    },
}

/// Entry fields accepted over the wire (mirrors the SP1 `pw add` flags).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewEntry {
    pub name: String,
    pub category: String, // "login" | "bank" | "credit_card" | "brokerage" | "crypto" | "other"
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionInfo {
    pub user: String,
    pub idle_secs: u64,
    pub age_secs: u64,
}

/// Successful payloads, tagged by kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseData {
    Unlocked { user: String, idle_secs: u64 },
    Locked { locked: Vec<String> },
    Status { sessions: Vec<SessionInfo> },
    Names { names: Vec<String> },
    Value { value: String },
    Entry { entry: serde_json::Value },
    Added { added: String },
    Removed { removed: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProtoError {
    pub key: String,
    pub message: String,
}

impl ProtoError {
    pub fn new(key: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            message: message.into(),
        }
    }
    pub fn locked() -> Self {
        Self::new("locked", "vault is locked; run `pw unlock`")
    }
}

/// The response envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<ResponseData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProtoError>,
}

impl Response {
    pub fn ok(data: ResponseData) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }
    pub fn err(error: ProtoError) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrips_through_json() {
        let req = Request::Get {
            user: "alice".into(),
            name: "gmail".into(),
            field: Some("password".into()),
            totp: false,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"method\":\"get\""));
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(req, back);
    }

    #[test]
    fn response_ok_omits_error_field() {
        let resp = Response::ok(ResponseData::Names {
            names: vec!["a".into()],
        });
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"ok\":true"));
        assert!(!json.contains("error"));
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
    }
}
