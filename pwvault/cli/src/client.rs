use std::time::Duration;

use pwvault_protocol::{read_frame, socket_path, write_frame, Request, Response};
use tokio::net::UnixStream;

/// Synchronous entry point used by the CLI command arms: send one request,
/// starting the daemon on demand if it isn't reachable.
pub fn call_daemon(req: &Request) -> anyhow::Result<Response> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async { call_async(req).await })
}

/// Best-effort variant: talk to the daemon only if it is ALREADY running; never
/// spawns it. Used for fire-and-forget cleanup (e.g. dropping a stale session
/// after `migrate --force`). Returns Err if the daemon isn't reachable.
pub fn try_call_daemon(req: &Request) -> anyhow::Result<Response> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let sock = socket_path();
        let mut stream = UnixStream::connect(&sock).await?;
        write_frame(&mut stream, req).await?;
        let resp: Response = read_frame(&mut stream).await?;
        Ok(resp)
    })
}

async fn call_async(req: &Request) -> anyhow::Result<Response> {
    let sock = socket_path();
    let mut stream = match UnixStream::connect(&sock).await {
        Ok(s) => s,
        Err(_) => {
            spawn_daemon()?;
            connect_with_retry(&sock).await?
        }
    };
    write_frame(&mut stream, req).await?;
    let resp: Response = read_frame(&mut stream).await?;
    Ok(resp)
}

fn spawn_daemon() -> anyhow::Result<()> {
    // Prefer a `pwvaultd` next to the running `pw`; else rely on PATH.
    let exe = std::env::current_exe().ok();
    let candidate = exe
        .as_ref()
        .and_then(|p| p.parent())
        .map(|d| d.join("pwvaultd"));
    let program = match &candidate {
        Some(p) if p.exists() => p.as_os_str().to_owned(),
        _ => std::ffi::OsString::from("pwvaultd"),
    };
    // Detach the daemon's stdio: it outlives this `pw` process, so if it inherited
    // our stdout/stderr it would hold those pipes open and make callers that capture
    // output (e.g. the test harness) block on EOF forever.
    let mut cmd = std::process::Command::new(program);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // Detach into a new session so a SIGHUP to the invoking shell (e.g. an SSH
    // disconnect) does not also kill the daemon, which must persist across commands.
    // SAFETY: setsid() is async-signal-safe and valid to call in the post-fork child.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map_err(|e| anyhow::anyhow!("could not start pwvaultd: {e}"))?;
    Ok(())
}

async fn connect_with_retry(sock: &std::path::Path) -> anyhow::Result<UnixStream> {
    for _ in 0..40 {
        if let Ok(s) = UnixStream::connect(sock).await {
            return Ok(s);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("could not connect to pwvaultd at {}", sock.display())
}
