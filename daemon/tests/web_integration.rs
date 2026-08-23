use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Spawn the daemon with the HTTP server on an ephemeral loopback port and a temp home.
fn spawn(home: &std::path::Path, http_addr: &str, sock: &std::path::Path) -> std::process::Child {
    std::process::Command::new(env!("CARGO_BIN_EXE_pwvaultd"))
        .env("PWVAULT_HOME", home)
        .env("PWVAULT_SOCK", sock)
        .env("PWVAULT_HTTP_ADDR", http_addr)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn pwvaultd")
}

#[tokio::test]
async fn http_login_page_is_served_on_loopback() {
    let home = tempfile::tempdir().unwrap();
    let sockdir = tempfile::tempdir().unwrap();
    let sock = sockdir.path().join("pwvaultd.sock");
    // pick a fixed high port on loopback for the test
    let addr = "127.0.0.1:17177";
    let mut child = spawn(home.path(), addr, &sock);

    // wait for the port to accept
    let mut ok = false;
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "web server never came up");

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(
        resp.contains("200 OK"),
        "expected 200, got: {}",
        &resp[..resp.len().min(80)]
    );
    assert!(resp.contains("Enter your master password"));

    child.kill().unwrap();
    child.wait().unwrap();
}
