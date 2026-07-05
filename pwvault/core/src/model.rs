use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Bank,
    CreditCard,
    Brokerage,
    Login,
    Crypto,
    Other,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Secret,
    AccountNumber,
    RoutingNumber,
    Iban,
    Swift,
    CardNumber,
    Cvv,
    Pin,
    Expiry,
    CardholderName,
    SecurityQuestion,
    Custom,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub label: String,
    pub value: String,
    pub kind: FieldKind,
    pub secret: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: Uuid,
    pub name: String,
    pub category: Category,
    pub institution: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
    pub tags: Vec<String>,
    pub totp_secret: Option<String>,
    pub fields: Vec<Field>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Entry {
    /// Create a minimal entry with generated id and `now` timestamps.
    pub fn new(name: impl Into<String>, category: Category) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            category,
            institution: None,
            url: None,
            username: None,
            password: None,
            notes: None,
            tags: Vec::new(),
            totp_secret: None,
            fields: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Vault {
    pub schema_version: u32,
    pub username: String,
    pub entries: Vec<Entry>,
}

impl Vault {
    pub fn new(username: impl Into<String>) -> Self {
        Self { schema_version: SCHEMA_VERSION, username: username.into(), entries: Vec::new() }
    }

    /// Serialize to JSON bytes (the plaintext that gets age-encrypted).
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(self).map_err(|e| Error::Corrupt(e.to_string()))
    }

    /// Deserialize from JSON bytes, rejecting unknown future schema versions.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let vault: Vault = serde_json::from_slice(bytes).map_err(|e| Error::Corrupt(e.to_string()))?;
        if vault.schema_version > SCHEMA_VERSION {
            return Err(Error::UnsupportedSchemaVersion(vault.schema_version));
        }
        Ok(vault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip_preserves_vault() {
        let mut vault = Vault::new("wangtong");
        vault.entries.push(Entry::new("gmail", Category::Login));
        let bytes = vault.to_json().unwrap();
        let back = Vault::from_json(&bytes).unwrap();
        assert_eq!(vault, back);
    }

    #[test]
    fn future_schema_version_is_rejected() {
        let json = br#"{"schema_version":999,"username":"x","entries":[]}"#;
        assert!(matches!(Vault::from_json(json), Err(Error::UnsupportedSchemaVersion(999))));
    }
}
