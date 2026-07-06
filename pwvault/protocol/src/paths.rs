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

    // A single test covers the precedence chain sequentially so the process-global
    // env vars can't race with a parallel test (this is the only test that touches them).
    #[test]
    fn resolves_socket_path_by_precedence() {
        let saved_sock = std::env::var("PWVAULT_SOCK").ok();
        let saved_xdg = std::env::var("XDG_RUNTIME_DIR").ok();

        // 1. explicit override wins over everything.
        std::env::set_var("PWVAULT_SOCK", "/tmp/custom/pwvaultd.sock");
        assert_eq!(socket_path(), PathBuf::from("/tmp/custom/pwvaultd.sock"));

        // 2. with no override, XDG_RUNTIME_DIR is used.
        std::env::remove_var("PWVAULT_SOCK");
        std::env::set_var("XDG_RUNTIME_DIR", "/tmp/xdg-pwvault-test");
        assert_eq!(
            socket_path(),
            PathBuf::from("/tmp/xdg-pwvault-test/pwvault/pwvaultd.sock")
        );

        // restore prior environment
        match saved_sock {
            Some(v) => std::env::set_var("PWVAULT_SOCK", v),
            None => std::env::remove_var("PWVAULT_SOCK"),
        }
        match saved_xdg {
            Some(v) => std::env::set_var("XDG_RUNTIME_DIR", v),
            None => std::env::remove_var("XDG_RUNTIME_DIR"),
        }
    }
}
