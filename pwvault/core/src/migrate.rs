use std::collections::HashMap;

use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::model::{Category, Entry, Vault};

type Aes256Ctr = Ctr128BE<Aes256>;

const AAD_MESSAGE: &[u8] = b"Tauri PW Manager v0.0.1";
const PBKDF2_ITERS: u32 = 100_000;

#[derive(Deserialize)]
struct LegacyDb {
    username: String,
    credentials: HashMap<String, LegacyCred>,
}

#[derive(Deserialize)]
struct LegacyCred {
    username: String,
    password: String,
}

fn derive_master_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password, salt, PBKDF2_ITERS, &mut key);
    key
}

/// Decode + decrypt a legacy `.pwdb` blob into a new `Vault`.
/// `username`/`password` are the OLD master credentials.
pub fn migrate_legacy(bytes: &[u8], username: &str, password: &str) -> Result<Vault, Error> {
    // Layout: nonce(16) | wrapped_dek(32) | iv(12) | tag(16) | data(n)
    if bytes.len() < 16 + 32 + 12 + 16 {
        return Err(Error::Migration("legacy file too short".into()));
    }
    let nonce: [u8; 16] = bytes[0..16].try_into().unwrap();
    let wrapped_dek: [u8; 32] = bytes[16..48].try_into().unwrap();
    let blob = &bytes[48..];
    let iv: [u8; 12] = blob[0..12].try_into().unwrap();
    let tag = &blob[12..28];
    let data = &blob[28..];

    // Unwrap the DEK: AES-256-CTR (128-bit counter) with the PBKDF2 master key.
    let master_key = Zeroizing::new(derive_master_key(password.as_bytes(), username.as_bytes()));
    let mut dek = Zeroizing::new(wrapped_dek);
    let mut ctr = Aes256Ctr::new((&*master_key).into(), (&nonce).into());
    ctr.apply_keystream(&mut *dek);

    // Decrypt the DB: AES-256-GCM. `aes-gcm` expects ciphertext with the tag appended.
    let mut msg = Vec::with_capacity(data.len() + tag.len());
    msg.extend_from_slice(data);
    msg.extend_from_slice(tag);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*dek));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &msg,
                aad: AAD_MESSAGE,
            },
        )
        .map_err(|_| Error::InvalidPassword)?;

    let legacy: LegacyDb =
        serde_json::from_slice(&plaintext).map_err(|e| Error::Migration(e.to_string()))?;

    let mut vault = Vault::new(&legacy.username);
    // Deterministic order for testability.
    let mut names: Vec<&String> = legacy.credentials.keys().collect();
    names.sort();
    for name in names {
        let cred = &legacy.credentials[name];
        let mut entry = Entry::new(name.clone(), Category::Login);
        entry.username = Some(cred.username.clone());
        entry.password = Some(cred.password.clone());
        vault
            .add(entry)
            .map_err(|e| Error::Migration(e.to_string()))?;
    }
    Ok(vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reproduce the OLD encryption to synthesize a known-good `.pwdb` blob.
    fn build_legacy_blob(username: &str, password: &str, db_json: &[u8]) -> Vec<u8> {
        let master_key = derive_master_key(password.as_bytes(), username.as_bytes());
        // Fixed key material for determinism.
        let dek = [7u8; 32];
        let nonce = [3u8; 16];
        let iv = [5u8; 12];

        // Wrap the DEK with AES-256-CTR.
        let mut wrapped = dek;
        let mut ctr = Aes256Ctr::new((&master_key).into(), (&nonce).into());
        ctr.apply_keystream(&mut wrapped);

        // Encrypt the DB with AES-256-GCM → ciphertext || tag.
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&dek));
        let ct_and_tag = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: db_json,
                    aad: AAD_MESSAGE,
                },
            )
            .unwrap();
        let (data, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);

        // Assemble: nonce | wrapped_dek | iv | tag | data
        let mut out = Vec::new();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&wrapped);
        out.extend_from_slice(&iv);
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn migrates_known_legacy_blob() {
        let db_json = br#"{"username":"wangtong","credentials":{"gmail":{"username":"me@gmail.com","password":"p1"},"bank":{"username":"acct","password":"p2"}}}"#;
        let blob = build_legacy_blob("wangtong", "master-pw", db_json);

        let vault = migrate_legacy(&blob, "wangtong", "master-pw").unwrap();

        assert_eq!(vault.username, "wangtong");
        assert_eq!(vault.entries.len(), 2);
        let gmail = vault.get("gmail").unwrap();
        assert_eq!(gmail.username.as_deref(), Some("me@gmail.com"));
        assert_eq!(gmail.password.as_deref(), Some("p1"));
        assert_eq!(gmail.category, Category::Login);
        let bank = vault.get("bank").unwrap();
        assert_eq!(bank.password.as_deref(), Some("p2"));
    }

    #[test]
    fn wrong_password_fails_authentication() {
        let db_json = br#"{"username":"u","credentials":{}}"#;
        let blob = build_legacy_blob("u", "right-pw", db_json);
        assert!(matches!(
            migrate_legacy(&blob, "u", "wrong-pw"),
            Err(Error::InvalidPassword)
        ));
    }

    #[test]
    fn truncated_blob_errors() {
        assert!(matches!(
            migrate_legacy(&[0u8; 10], "u", "p"),
            Err(Error::Migration(_))
        ));
    }
}
