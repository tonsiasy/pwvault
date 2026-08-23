//! Scheduled auto-backup: periodically upload all on-disk vaults to R2.
//!
//! Enabled only when `PWVAULT_BACKUP_INTERVAL_SECS` is a positive integer. The
//! backup path is synchronous (age ciphertext → object_store), so each cycle runs
//! in `spawn_blocking` off the async reactor. Missing config or an R2 error logs a
//! line and skips the cycle — the daemon and its sessions are never affected.

use std::sync::Arc;
use std::time::Duration;

use crate::dispatch::AppState;

/// Delay before the first backup after startup, so a fresh boot gets one soon
/// without racing service startup.
const STARTUP_DELAY: Duration = Duration::from_secs(10);
const DEFAULT_KEEP: usize = 30;

/// The configured interval, or `None` if auto-backup is disabled
/// (`PWVAULT_BACKUP_INTERVAL_SECS` unset, unparsable, or `0`).
pub fn interval_from_env() -> Option<Duration> {
    let secs: u64 = std::env::var("PWVAULT_BACKUP_INTERVAL_SECS")
        .ok()?
        .parse()
        .ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

fn keep_from_env() -> usize {
    std::env::var("PWVAULT_BACKUP_KEEP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_KEEP)
}

/// Run the auto-backup loop forever. Spawn this only when `interval` is set.
pub async fn run(state: Arc<AppState>, interval: Duration) {
    tokio::time::sleep(STARTUP_DELAY).await;
    let mut tick = tokio::time::interval(interval);
    loop {
        tick.tick().await;
        run_once(&state).await;
    }
}

async fn run_once(state: &Arc<AppState>) {
    let state = state.clone();
    let keep = keep_from_env();
    // Build the backend + timestamp inside spawn_blocking: it does blocking I/O
    // and its own current-thread runtime, so it must not run on the reactor.
    let outcome = tokio::task::spawn_blocking(move || {
        let ts = chrono::Utc::now().format("%Y-%m-%dT%H-%M-%SZ").to_string();
        let backend = pwvault_backup::R2Backend::from_config().map_err(|e| e.to_string())?;
        pwvault_core::backup::backup_all_users(&state.store, &backend, &ts, keep)
            .map(|results| (ts, results))
            .map_err(|e| e.to_string())
    })
    .await;

    match outcome {
        Ok(Ok((ts, results))) => {
            for r in results {
                match r.result {
                    Ok(s) => eprintln!("auto-backup: '{}' @ {ts} (pruned {})", r.user, s.pruned),
                    Err(e) => eprintln!("auto-backup: FAILED for '{}': {e}", r.user),
                }
            }
        }
        // Reason is a missing/malformed config or an R2 error string — never a secret.
        Ok(Err(reason)) => eprintln!("auto-backup: skipped this cycle ({reason})"),
        Err(join) => eprintln!("auto-backup: task panicked ({join})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_env_parsing() {
        std::env::set_var("PWVAULT_BACKUP_INTERVAL_SECS", "3600");
        assert_eq!(interval_from_env(), Some(Duration::from_secs(3600)));
        std::env::set_var("PWVAULT_BACKUP_INTERVAL_SECS", "0");
        assert_eq!(interval_from_env(), None);
        std::env::remove_var("PWVAULT_BACKUP_INTERVAL_SECS");
        assert_eq!(interval_from_env(), None);
    }
}
