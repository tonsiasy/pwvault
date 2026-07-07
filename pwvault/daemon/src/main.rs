mod autobackup;
mod dispatch;
mod peer;
mod server;
mod session;
mod shutdown;
mod web;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use dispatch::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let idle = std::env::var("PWVAULT_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(900);
    let state = Arc::new(AppState {
        store: pwvault_core::vault::VaultStore::open_default()?,
        sessions: Mutex::new(session::SessionStore::new(Duration::from_secs(idle))),
    });

    // Optional scheduled auto-backup to R2 (PWVAULT_BACKUP_INTERVAL_SECS).
    if let Some(interval) = autobackup::interval_from_env() {
        let bstate = state.clone();
        tokio::spawn(async move { autobackup::run(bstate, interval).await });
    }

    let http = std::env::var("PWVAULT_HTTP_ADDR").ok();
    let unix = server::run(state.clone());

    let result = match http {
        Some(addr) => {
            let addr: std::net::SocketAddr = addr
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid PWVAULT_HTTP_ADDR"))?;
            let web = web::serve(addr, web::WebState::new(state.clone()));
            tokio::select! {
                r = unix => r,
                r = web => r,
                _ = shutdown::signal() => Ok(()),
            }
        }
        None => {
            tokio::select! {
                r = unix => r,
                _ = shutdown::signal() => Ok(()),
            }
        }
    };

    // On any exit path (signal or a server ending), wipe unlocked vaults from memory.
    {
        let mut s = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let _ = s.lock_all();
    }
    result
}
