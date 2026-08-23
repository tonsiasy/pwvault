use totp_rs::{Algorithm, Secret, TOTP};

use crate::error::Error;

/// Generate the current 6-digit TOTP code (SHA1, 30s step) from a base32 secret.
pub fn current_code(base32_secret: &str) -> Result<String, Error> {
    let bytes = Secret::Encoded(base32_secret.to_string())
        .to_bytes()
        .map_err(|e| Error::Corrupt(format!("bad totp secret: {e:?}")))?;
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, bytes)
        .map_err(|e| Error::Corrupt(format!("bad totp params: {e}")))?;
    totp.generate_current()
        .map_err(|e| Error::Corrupt(format!("totp clock error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_six_digit_code() {
        // RFC 6238 test seed "12345678901234567890" in base32.
        let code = current_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn rejects_invalid_base32() {
        assert!(current_code("not valid base32!!!").is_err());
    }
}
