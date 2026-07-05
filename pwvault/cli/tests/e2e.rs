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
    pw(home.path())
        .args(["--user", "bob", "--password-stdin", "init"])
        .write_stdin("right\n")
        .assert()
        .success();

    pw(home.path())
        .args(["--user", "bob", "--password-stdin", "list"])
        .write_stdin("wrong\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid master password"));
}
