//! Graceful-shutdown signal handling.

/// Resolves when the process receives SIGTERM or SIGINT (Ctrl-C).
/// Used by `main` to stop the servers and wipe in-memory sessions cleanly.
pub async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // If either handler can't be installed, fall back to never resolving
        // (the servers still run; we just won't catch that particular signal).
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => return std::future::pending::<()>().await,
        };
        let mut interrupt = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(_) => return std::future::pending::<()>().await,
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = interrupt.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
