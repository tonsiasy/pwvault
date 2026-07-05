use std::path::PathBuf;

/// Resolve the daemon socket path (first that applies):
/// `$PWVAULT_SOCK` → `$XDG_RUNTIME_DIR/pwvault/pwvaultd.sock`
/// → `/run/user/<uid>/pwvault/pwvaultd.sock` → `/tmp/pwvault-<uid>/pwvaultd.sock`.
pub fn socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("PWVAULT_SOCK") {
        return PathBuf::from(p);
    }
    // SAFETY: geteuid() is always safe and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        return PathBuf::from(rt).join("pwvault").join("pwvaultd.sock");
    }
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if run_user.is_dir() {
        return run_user.join("pwvault").join("pwvaultd.sock");
    }
    PathBuf::from(format!("/tmp/pwvault-{uid}")).join("pwvaultd.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honors_explicit_sock_override() {
        std::env::set_var("PWVAULT_SOCK", "/tmp/custom/pwvaultd.sock");
        assert_eq!(socket_path(), PathBuf::from("/tmp/custom/pwvaultd.sock"));
        std::env::remove_var("PWVAULT_SOCK");
    }
}
