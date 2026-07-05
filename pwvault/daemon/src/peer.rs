// The peer-uid check is wired into the connection handler in Task 7 (server.rs);
// until then it is only exercised by this module's own tests, so clippy's
// dead-code lint is a false positive at this stage.
#![allow(dead_code)]

use std::os::fd::AsFd;

/// The daemon's own effective uid.
pub fn own_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Read the connected peer's uid from a unix socket.
/// Linux uses `SO_PEERCRED`; macOS/BSD use `LOCAL_PEERCRED`.
#[cfg(target_os = "linux")]
pub fn peer_uid<T: AsFd>(sock: &T) -> anyhow::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let cred = getsockopt(sock, PeerCredentials)?;
    Ok(cred.uid())
}

#[cfg(not(target_os = "linux"))]
pub fn peer_uid<T: AsFd>(sock: &T) -> anyhow::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::LocalPeerCred};
    let cred = getsockopt(sock, LocalPeerCred)?;
    Ok(cred.uid())
}

/// True if the peer is the same OS user as the daemon.
pub fn peer_is_owner<T: AsFd>(sock: &T) -> bool {
    match peer_uid(sock) {
        Ok(uid) => uid == own_uid(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn own_connection_is_owner() {
        // A socketpair's peer is this same process/uid.
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), own_uid());
        assert!(peer_is_owner(&a));
    }
}
