use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

/// Build a `pw` command sharing a temp PWVAULT_HOME + PWVAULT_SOCK so the CLI
/// auto-spawns its own private daemon (the `pwvaultd` binary is built by cargo).
struct Env {
    _home: TempDir,
    _sockdir: TempDir,
    home: std::path::PathBuf,
    sock: std::path::PathBuf,
}

impl Env {
    fn new() -> Self {
        let home = TempDir::new().unwrap();
        let sockdir = TempDir::new().unwrap();
        let home_path = home.path().to_path_buf();
        let sock = sockdir.path().join("pwvaultd.sock");
        Self {
            home: home_path,
            sock,
            _home: home,
            _sockdir: sockdir,
        }
    }
    fn pw(&self) -> Command {
        let mut c = Command::cargo_bin("pw").unwrap();
        c.env("PWVAULT_HOME", &self.home);
        c.env("PWVAULT_SOCK", &self.sock);
        c
    }
}
// The CLI auto-spawns `pwvaultd` from the directory of the running `pw` binary
// (via `current_exe`), and assert_cmd runs `target/<profile>/pw`, whose sibling
// is `target/<profile>/pwvaultd`. So no PATH wiring is needed — the daemon just
// has to be built (the test command below runs `cargo build -p pwvaultd` first).

#[test]
fn unlock_then_operate_then_lock() {
    let env = Env::new();

    // init is in-process
    env.pw()
        .args(["--user", "alice", "--password-stdin", "init"])
        .write_stdin("master123\n")
        .assert()
        .success();

    // unlock creates a daemon session (auto-spawns the daemon)
    env.pw()
        .args(["--user", "alice", "--password-stdin", "unlock"])
        .write_stdin("master123\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("unlocked 'alice'"));

    // add via daemon (no password prompt now)
    env.pw()
        .args([
            "--user",
            "alice",
            "add",
            "gmail",
            "--username",
            "me@example.com",
            "--password",
            "p1",
            "--totp-secret",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("added 'gmail'"));

    // list via daemon
    env.pw()
        .args(["--user", "alice", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("gmail"));

    // get --totp via daemon → 6 digits
    env.pw()
        .args(["--user", "alice", "get", "gmail", "--totp"])
        .assert()
        .success()
        .stdout(predicate::function(|s: &str| {
            let t = s.trim();
            t.len() == 6 && t.chars().all(|c| c.is_ascii_digit())
        }));

    // status shows alice
    env.pw()
        .args(["status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("alice"));

    // lock, then list should fail with the locked hint
    env.pw()
        .args(["--user", "alice", "lock"])
        .assert()
        .success();
    env.pw()
        .args(["--user", "alice", "list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("vault locked"));
}
