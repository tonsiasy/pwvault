use std::path::PathBuf;

use crate::error::Error;

/// Default root: `$PWVAULT_HOME` if set, else `$HOME/.config/pwvault`
/// (or `%APPDATA%\pwvault` on Windows).
pub fn default_root() -> Result<PathBuf, Error> {
    if let Ok(dir) = std::env::var("PWVAULT_HOME") {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(target_os = "windows")]
    {
        let appdata =
            std::env::var("APPDATA").map_err(|_| Error::Corrupt("APPDATA not set".into()))?;
        Ok([&appdata, "pwvault"].iter().collect())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let home = std::env::var("HOME").map_err(|_| Error::Corrupt("HOME not set".into()))?;
        Ok([&home, ".config", "pwvault"].iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_pwvault_home_override() {
        std::env::set_var("PWVAULT_HOME", "/tmp/pwvault-test-root");
        assert_eq!(
            default_root().unwrap(),
            PathBuf::from("/tmp/pwvault-test-root")
        );
        std::env::remove_var("PWVAULT_HOME");
    }
}
