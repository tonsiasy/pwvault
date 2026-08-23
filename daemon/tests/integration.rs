use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use pwvault_protocol::{read_frame, write_frame, NewEntry, Request, Response, ResponseData};
use tokio::net::UnixStream;

/// Spawn the daemon binary against a temp socket + temp PWVAULT_HOME, returning the child.
fn spawn_daemon(sock: &std::path::Path, home: &std::path::Path) -> std::process::Child {
    std::process::Command::new(env!("CARGO_BIN_EXE_pwvaultd"))
        .env("PWVAULT_SOCK", sock)
        .env("PWVAULT_HOME", home)
        .env("PWVAULT_IDLE_SECS", "900")
        .spawn()
        .expect("spawn pwvaultd")
}

async fn call(sock: &std::path::Path, req: &Request) -> Response {
    let mut s = UnixStream::connect(sock).await.unwrap();
    write_frame(&mut s, req).await.unwrap();
    read_frame(&mut s).await.unwrap()
}

async fn wait_for_socket(sock: &std::path::Path) {
    for _ in 0..50 {
        if UnixStream::connect(sock).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("daemon socket never appeared");
}

#[tokio::test]
async fn end_to_end_unlock_add_get_lock() {
    let home = tempfile::tempdir().unwrap();
    let sockdir = tempfile::tempdir().unwrap();
    let sock = sockdir.path().join("pwvaultd.sock");

    // Pre-create the vault (init is an in-process/core op; here use core directly).
    {
        use age::secrecy::SecretString;
        use pwvault_core::vault::VaultStore;
        let store = VaultStore::new(home.path());
        store
            .init("alice", &SecretString::new("m".into()), false)
            .unwrap();
    }

    let mut child = spawn_daemon(&sock, home.path());
    wait_for_socket(&sock).await;

    // socket perms are 0600
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket must be 0600");

    // list before unlock → locked
    let r = call(
        &sock,
        &Request::List {
            user: "alice".into(),
        },
    )
    .await;
    assert_eq!(r.error.unwrap().key, "locked");

    // unlock → add → get
    assert!(
        call(
            &sock,
            &Request::Unlock {
                user: "alice".into(),
                password: "m".into()
            }
        )
        .await
        .ok
    );
    let entry = NewEntry {
        name: "gmail".into(),
        category: "login".into(),
        username: Some("me".into()),
        password: Some("p".into()),
        totp_secret: None,
        url: None,
        notes: None,
    };
    assert!(
        call(
            &sock,
            &Request::Add {
                user: "alice".into(),
                entry
            }
        )
        .await
        .ok
    );
    let r = call(
        &sock,
        &Request::Get {
            user: "alice".into(),
            name: "gmail".into(),
            field: Some("password".into()),
            totp: false,
        },
    )
    .await;
    assert!(matches!(r.data, Some(ResponseData::Value { value }) if value == "p"));

    // lock → list locked again
    assert!(
        call(
            &sock,
            &Request::Lock {
                user: Some("alice".into())
            }
        )
        .await
        .ok
    );
    let r = call(
        &sock,
        &Request::List {
            user: "alice".into(),
        },
    )
    .await;
    assert_eq!(r.error.unwrap().key, "locked");

    child.kill().unwrap();
    child.wait().unwrap();
}
