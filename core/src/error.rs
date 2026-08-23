use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid master password")]
    InvalidPassword,
    #[error("entry not found: {0}")]
    EntryNotFound(String),
    #[error("entry already exists: {0}")]
    EntryExists(String),
    #[error("vault not found for user: {0}")]
    VaultNotFound(String),
    #[error("vault already exists for user: {0}")]
    VaultExists(String),
    #[error("unsupported schema version: {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("corrupt data: {0}")]
    Corrupt(String),
    #[error("migration failed: {0}")]
    Migration(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Age(String),
    #[error("backup error: {0}")]
    Backup(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_render() {
        assert_eq!(
            Error::InvalidPassword.to_string(),
            "invalid master password"
        );
        assert_eq!(
            Error::EntryNotFound("gmail".into()).to_string(),
            "entry not found: gmail"
        );
    }
}
