use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn pw(home: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("pw").unwrap();
    cmd.env("PWVAULT_HOME", home);
    cmd
}

#[test]
fn init_then_users_lists_the_user() {
    let home = TempDir::new().unwrap();
    pw(home.path())
        .args(["--user", "alice", "--password-stdin", "init"])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("created vault for 'alice'"));

    pw(home.path())
        .args(["users"])
        .assert()
        .success()
        .stdout(predicate::str::contains("alice"));
}

#[test]
fn gen_produces_requested_length() {
    let home = TempDir::new().unwrap();
    pw(home.path())
        .args(["gen", "--length", "16"])
        .assert()
        .success()
        .stdout(predicate::function(|s: &str| s.trim().len() == 16));
}

#[test]
fn unlock_with_wrong_password_fails() {
    let home = TempDir::new().unwrap();
    let sockdir = TempDir::new().unwrap();
    let sock = sockdir.path().join("pwvaultd.sock");
    // The CLI auto-spawns `pwvaultd` as a sibling of the `pw` binary; no PATH wiring
    // needed. `cargo test` (whole workspace) builds pwvaultd before these tests run.
    let pw = || {
        let mut c = Command::cargo_bin("pw").unwrap();
        c.env("PWVAULT_HOME", home.path())
            .env("PWVAULT_SOCK", &sock);
        c
    };
    pw().args(["--user", "bob", "--password-stdin", "init"])
        .write_stdin("right\n")
        .assert()
        .success();
    pw().args(["--user", "bob", "--password-stdin", "unlock"])
        .write_stdin("wrong\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid master password"));
}
