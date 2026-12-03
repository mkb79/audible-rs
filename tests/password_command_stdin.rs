//! What is piped into `audible` must not reach a `password_command`: the
//! command runs without stdin. Stdin belongs to the process, so this test
//! runs the built binary instead of calling into the library.
#![cfg(unix)]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// `audible` with nothing of the caller's environment but `PATH`, and with
/// config and data under `dir`.
fn audible(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_audible"));
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("AUDIBLE_CONFIG_DIR", dir.join("config"))
        .args(args);
    command
}

fn run_with_stdin(mut command: Command, stdin: &str) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn config(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("config/config.toml")).unwrap()
}

#[test]
fn password_command_does_not_read_what_is_piped_into_audible() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/legacy_plain.json"
    );
    let imported = run_with_stdin(
        audible(
            dir.path(),
            &["account", "import", fixture, "--name", "alice", "--plain"],
        ),
        "",
    );
    assert!(imported.status.success(), "{imported:?}");
    let mut set = audible(dir.path(), &["account", "password", "set"]);
    set.env("AUDIBLE_NEW_AUTH_PASSWORD", "pw1");
    let set = run_with_stdin(set, "");
    assert!(set.status.success(), "{set:?}");

    // `head -n1` would print the passphrase if it could read the pipe.
    let source = ["account", "password", "source", "command", "--command"];
    let piped = run_with_stdin(
        audible(dir.path(), &[&source[..], &["head -n1"]].concat()),
        "pw1\n",
    );
    assert!(!piped.status.success(), "{piped:?}");
    let stderr = String::from_utf8_lossy(&piped.stderr);
    assert!(
        stderr.contains("did not produce a working passphrase"),
        "{stderr}"
    );
    assert!(!config(dir.path()).contains("password_source = \"command\""));

    // The same account with a command that prints the passphrase itself: the
    // refusal above is about stdin, not about the setup.
    let printed = run_with_stdin(
        audible(dir.path(), &[&source[..], &["echo pw1"]].concat()),
        "",
    );
    assert!(printed.status.success(), "{printed:?}");
    assert!(config(dir.path()).contains("password_source = \"command\""));
}
