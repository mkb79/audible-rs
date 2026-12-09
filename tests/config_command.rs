//! Integration tests for `audible config` against a temp config dir.

use audible_rs::commands::Command as _;
use audible_rs::commands::config::ConfigCommand;
use audible_rs::config::Config;
use audible_rs::config::ctx::{Ctx, Selectors};

async fn run(dir: &std::path::Path, argv: &[&str]) -> anyhow::Result<()> {
    let command = ConfigCommand;
    let mut full = vec!["config"];
    full.extend_from_slice(argv);
    let matches = command.clap().try_get_matches_from(full)?;
    let ctx = Ctx::with_dir(dir.to_path_buf(), Selectors::default())?;
    command.run(&ctx, &matches).await
}

#[tokio::test]
async fn set_get_unset_roundtrip() {
    let dir = tempfile::tempdir().unwrap();

    run(
        dir.path(),
        &["set", "settings.default.download_dir", "/audio"],
    )
    .await
    .unwrap();
    run(dir.path(), &["set", "db.page_size", "250"])
        .await
        .unwrap();
    run(dir.path(), &["get", "settings.default.download_dir"])
        .await
        .unwrap();
    run(dir.path(), &["list"]).await.unwrap();

    let config = Config::load(&dir.path().join("config.toml")).unwrap();
    assert_eq!(
        config.settings["default"].download_dir.as_deref(),
        Some(std::path::Path::new("/audio"))
    );
    assert_eq!(config.db.page_size, 250);

    run(dir.path(), &["unset", "settings.default.download_dir"])
        .await
        .unwrap();
    let config = Config::load(&dir.path().join("config.toml")).unwrap();
    assert!(
        config
            .settings
            .get("default")
            .is_none_or(|s| s.download_dir.is_none())
    );
}

#[tokio::test]
async fn invalid_values_never_reach_disk() {
    let dir = tempfile::tempdir().unwrap();
    run(
        dir.path(),
        &["set", "settings.default.download_dir", "/audio"],
    )
    .await
    .unwrap();
    let before = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();

    // Unknown key, type mismatch, dangling reference, bad duration.
    for (key, value) in [
        ("settings.default.download_dirr", "/x"),
        ("db.page_size", "many"),
        ("default_account", "ghost"),
        ("db.sync_max_age", "soon"),
    ] {
        assert!(
            run(dir.path(), &["set", key, value]).await.is_err(),
            "set {key}={value} should fail"
        );
    }

    let after = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
    assert_eq!(before, after, "file must be untouched after rejected sets");
}

#[tokio::test]
async fn get_unset_key_fails() {
    let dir = tempfile::tempdir().unwrap();
    let error = run(dir.path(), &["get", "default_account"])
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("not set"));
}

/// Under `-o json` stdout carries only the envelope: whatever the editor
/// prints goes to stderr (AUD-358). `echo` stands in for an editor that
/// writes to stdout; it leaves the config as it was.
#[cfg(unix)]
#[test]
fn json_edit_keeps_the_editor_off_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let config_dir = dir.path().join("config");
    std::fs::create_dir(&config_dir).unwrap();
    std::fs::write(config_dir.join("config.toml"), "version = 1\n").unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_audible"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("AUDIBLE_CONFIG_DIR", &config_dir)
        .env("VISUAL", "echo")
        .args(["-o", "json", "config", "edit"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("stdout is not one envelope ({error}): {stdout:?}"));
    assert_eq!(
        envelope,
        serde_json::json!({"error": null, "result": null, "warnings": []})
    );
    assert!(stderr.contains("audible-config-edit.toml"), "{stderr}");
}
