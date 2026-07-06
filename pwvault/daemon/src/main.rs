mod dispatch;
mod peer;
mod server;
mod session;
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

    // Optional loopback web server.
    let http = std::env::var("PWVAULT_HTTP_ADDR").ok();
    let unix = server::run(state.clone());

    match http {
        Some(addr) => {
            let addr: std::net::SocketAddr = addr
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid PWVAULT_HTTP_ADDR"))?;
            let web_state = web::WebState::new(state.clone());
            let web = web::serve(addr, web_state);
            tokio::select! {
                r = unix => r,
                r = web => r,
            }
        }
        None => unix.await,
    }
}
