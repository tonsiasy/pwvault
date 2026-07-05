use age::secrecy::SecretString;

/// Obtain the master password: from stdin if `password_stdin`, else an interactive prompt.
///
/// In stdin mode, only a single line is consumed so that later prompts or
/// arguments (e.g. `add`'s username/password) aren't starved by reading to EOF.
pub fn master_password(password_stdin: bool, prompt: &str) -> anyhow::Result<SecretString> {
    let raw = if password_stdin {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s)?;
        s.trim_end_matches(['\n', '\r']).to_string()
    } else {
        rpassword::prompt_password(prompt)?
    };
    Ok(SecretString::new(raw))
}
