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

#[test]
fn add_get_totp_rm_roundtrip() {
    let home = TempDir::new().unwrap();
    let init = || {
        pw(home.path())
            .args(["--user", "carol", "--password-stdin", "init"])
            .write_stdin("master123\n")
            .assert()
            .success();
    };
    init();

    // Add a Login entry with a TOTP seed, fully via flags + stdin master password.
    pw(home.path())
        .args([
            "--user",
            "carol",
            "--password-stdin",
            "add",
            "gmail",
            "--username",
            "me@example.com",
            "--password",
            "p1",
            "--totp-secret",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("added 'gmail'"));

    // list shows it
    pw(home.path())
        .args(["--user", "carol", "--password-stdin", "list"])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("gmail"));

    // get --field username returns the stored username
    pw(home.path())
        .args([
            "--user",
            "carol",
            "--password-stdin",
            "get",
            "gmail",
            "--field",
            "username",
        ])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("me@example.com"));

    // get --totp returns a 6-digit code (SP1 success criterion 4)
    pw(home.path())
        .args([
            "--user",
            "carol",
            "--password-stdin",
            "get",
            "gmail",
            "--totp",
        ])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::function(|s: &str| {
            let t = s.trim();
            t.len() == 6 && t.chars().all(|c| c.is_ascii_digit())
        }));

    // rm removes it
    pw(home.path())
        .args(["--user", "carol", "--password-stdin", "rm", "gmail"])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("removed 'gmail'"));

    pw(home.path())
        .args(["--user", "carol", "--password-stdin", "list"])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("gmail").not());
}
