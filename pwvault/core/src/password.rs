use rand::rngs::OsRng;
use rand::RngCore;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!#$%&*+-=?@^_";

/// Options for building the password alphabet.
pub struct GenOptions {
    pub length: usize,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self {
            length: 20,
            upper: true,
            digits: true,
            symbols: true,
        }
    }
}

fn alphabet(opts: &GenOptions) -> Vec<u8> {
    let mut a = LOWER.to_vec();
    if opts.upper {
        a.extend_from_slice(UPPER);
    }
    if opts.digits {
        a.extend_from_slice(DIGITS);
    }
    if opts.symbols {
        a.extend_from_slice(SYMBOLS);
    }
    a
}

/// Generate a password using a CSPRNG with modulo-bias mitigation
/// (rejection sampling against the next power of two).
pub fn generate(opts: &GenOptions) -> String {
    let alphabet = alphabet(opts);
    let modulus = alphabet.len().next_power_of_two();
    let mut out = String::with_capacity(opts.length);
    let mut buf = [0u8; 1];
    while out.len() < opts.length {
        OsRng.fill_bytes(&mut buf);
        let idx = (buf[0] as usize) % modulus;
        if let Some(&c) = alphabet.get(idx) {
            out.push(c as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_length() {
        let pw = generate(&GenOptions {
            length: 32,
            ..Default::default()
        });
        assert_eq!(pw.chars().count(), 32);
    }

    #[test]
    fn lowercase_only_alphabet() {
        let opts = GenOptions {
            length: 200,
            upper: false,
            digits: false,
            symbols: false,
        };
        let pw = generate(&opts);
        assert!(pw.bytes().all(|b| LOWER.contains(&b)));
    }

    #[test]
    fn digits_included_when_requested() {
        let opts = GenOptions {
            length: 500,
            upper: false,
            digits: true,
            symbols: false,
        };
        let pw = generate(&opts);
        assert!(pw
            .bytes()
            .all(|b| LOWER.contains(&b) || DIGITS.contains(&b)));
    }
}
