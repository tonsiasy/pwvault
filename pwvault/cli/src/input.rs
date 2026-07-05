use std::io::Read;

use age::secrecy::SecretString;

/// Obtain the master password: from stdin if `password_stdin`, else an interactive prompt.
// Unused until Task 12 wires up commands that need the master password.
#[allow(dead_code)]
pub fn master_password(password_stdin: bool, prompt: &str) -> anyhow::Result<SecretString> {
    let raw = if password_stdin {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s.trim_end_matches(['\n', '\r']).to_string()
    } else {
        rpassword::prompt_password(prompt)?
    };
    Ok(SecretString::new(raw))
}
