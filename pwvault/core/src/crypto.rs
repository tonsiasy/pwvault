use std::io::{Read, Write};
use std::str::FromStr;

use age::secrecy::{ExposeSecret, SecretString};

use crate::error::Error;

/// Wrapper around an age X25519 identity (secret key).
pub struct Identity(pub(crate) age::x25519::Identity);

impl Identity {
    pub fn generate() -> Self {
        Self(age::x25519::Identity::generate())
    }

    pub fn recipient(&self) -> age::x25519::Recipient {
        self.0.to_public()
    }

    /// Public recipient string, e.g. `age1...`.
    pub fn recipient_string(&self) -> String {
        self.recipient().to_string()
    }

    pub fn from_secret_str(s: &str) -> Result<Self, Error> {
        age::x25519::Identity::from_str(s)
            .map(Self)
            .map_err(|e| Error::Corrupt(format!("invalid identity: {e}")))
    }
}

/// Encrypt the identity secret key under a passphrase (age scrypt mode) → `identity.age` bytes.
pub fn encrypt_identity(id: &Identity, passphrase: &SecretString) -> Result<Vec<u8>, Error> {
    let secret = id.0.to_string(); // SecretString "AGE-SECRET-KEY-1..."
    let encryptor = age::Encryptor::with_user_passphrase(passphrase.clone());
    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out).map_err(|e| Error::Age(e.to_string()))?;
    writer
        .write_all(secret.expose_secret().as_bytes())
        .map_err(|e| Error::Age(e.to_string()))?;
    writer.finish().map_err(|e| Error::Age(e.to_string()))?;
    Ok(out)
}

/// Decrypt `identity.age` bytes with a passphrase. Wrong passphrase → `InvalidPassword`.
pub fn decrypt_identity(bytes: &[u8], passphrase: &SecretString) -> Result<Identity, Error> {
    let decryptor = age::Decryptor::new(bytes).map_err(|e| Error::Age(e.to_string()))?;
    let d = match decryptor {
        age::Decryptor::Passphrase(d) => d,
        _ => return Err(Error::Corrupt("expected passphrase-encrypted identity".into())),
    };
    let mut reader = d.decrypt(passphrase, None).map_err(|_| Error::InvalidPassword)?;
    let mut s = String::new();
    reader.read_to_string(&mut s).map_err(|e| Error::Age(e.to_string()))?;
    Identity::from_secret_str(s.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(s: &str) -> SecretString {
        SecretString::new(s.to_string())
    }

    #[test]
    fn identity_passphrase_roundtrip() {
        let id = Identity::generate();
        let pub_before = id.recipient_string();
        let bytes = encrypt_identity(&id, &pass("hunter2")).unwrap();
        let back = decrypt_identity(&bytes, &pass("hunter2")).unwrap();
        assert_eq!(pub_before, back.recipient_string());
    }

    #[test]
    fn wrong_passphrase_fails() {
        let id = Identity::generate();
        let bytes = encrypt_identity(&id, &pass("right")).unwrap();
        assert!(matches!(decrypt_identity(&bytes, &pass("wrong")), Err(Error::InvalidPassword)));
    }
}
