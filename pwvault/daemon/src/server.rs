use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use pwvault_protocol::{read_frame, write_frame, ProtoError, Request, Response};
use tokio::net::{UnixListener, UnixStream};

use crate::dispatch::{handle_request, AppState};
use crate::peer::peer_is_owner;

const AUTO_LOCK_TICK: Duration = Duration::from_secs(30);

/// Acquire a listener: prefer a systemd socket-activated fd; else bind our own
/// (creating the parent dir `0700` and the socket `0600`, replacing a stale socket).
fn acquire_listener() -> anyhow::Result<UnixListener> {
    let mut fds = listenfd::ListenFd::from_env();
    if let Some(std_listener) = fds.take_unix_listener(0).context("listenfd")? {
        std_listener.set_nonblocking(true)?;
        return Ok(UnixListener::from_std(std_listener)?);
    }

    let path = pwvault_protocol::socket_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    // If a live daemon already owns the socket, refuse to start a second one.
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            anyhow::bail!("pwvaultd already running at {}", path.display());
        }
        std::fs::remove_file(&path)?; // stale socket
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Run the daemon until the process is terminated.
pub async fn run(state: Arc<AppState>) -> anyhow::Result<()> {
    let listener = acquire_listener()?;

    // Background auto-lock sweeper.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(AUTO_LOCK_TICK);
            loop {
                tick.tick().await;
                let mut s = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
                let _ = s.evict_expired(Instant::now());
            }
        });
    }

    loop {
        let (stream, _addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, state).await {
                eprintln!("connection error: {e}");
            }
        });
    }
}

async fn handle_conn(mut stream: UnixStream, state: Arc<AppState>) -> anyhow::Result<()> {
    if !peer_is_owner(&stream) {
        let resp = Response::err(ProtoError::new("peer_rejected", "peer uid mismatch"));
        let _ = write_frame(&mut stream, &resp).await;
        return Ok(());
    }
    loop {
        let req: Request = match read_frame(&mut stream).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let resp = handle_request(&state, req, Instant::now());
        write_frame(&mut stream, &resp).await?;
    }
}
