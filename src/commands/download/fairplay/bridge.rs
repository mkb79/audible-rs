//! Drives the account's configured external FairPlay licensing helper to turn
//! a key request into a title's content key.
//!
//! The helper runs as a short-lived child process, one per call. This module
//! only feeds it a request and reads its reply; both carry key material and
//! are never logged. A failing call surfaces the helper's own one-line error,
//! never its raw output. The licensing crypto is the helper's; none of it
//! lives here.

use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde::Deserialize;
use tokio::io::AsyncWriteExt as _;
use zeroize::Zeroizing;

/// How long a single helper call may run before it is killed.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// A license challenge for one title, plus the opaque state its reply needs.
pub(crate) struct Challenge {
    /// The challenge to send to the license server (Base64 on the wire).
    pub(crate) message: String,
    /// Opaque per-request state, passed back verbatim to [`FairPlayBridge::content_key`].
    state: String,
}

// The state is opaque to this crate and carries no readable key material;
// keep it out of any debug output all the same.
impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Challenge")
            .field("message", &format_args!("<{} bytes>", self.message.len()))
            .finish_non_exhaustive()
    }
}

/// A title's content key and its IV. `key` is secret.
pub(crate) struct FpKey {
    /// The 16-byte content key. Secret — zeroized on drop, never logged.
    pub(crate) key: Zeroizing<Vec<u8>>,
    /// The content IV the media declares for the track.
    pub(crate) iv: [u8; 16],
}

impl std::fmt::Debug for FpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FpKey")
            .field("key", &"<redacted>")
            .field("iv", &hex::encode(self.iv))
            .finish()
    }
}

/// The account's configured FairPlay licensing helper.
///
/// Holds the command that runs it; each call runs that command through the
/// shell with a mode argument appended.
#[derive(Clone)]
pub(crate) struct FairPlayBridge {
    command: String,
}

// The command is the account's own configuration, not a secret, but keep it
// out of any debug output all the same.
impl std::fmt::Debug for FairPlayBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FairPlayBridge").finish_non_exhaustive()
    }
}

impl FairPlayBridge {
    /// Takes the configured helper command. Errors clearly when it is empty.
    pub(crate) fn new(command: &str) -> Result<Self> {
        let command = command.trim();
        if command.is_empty() {
            bail!(
                "the account's FairPlay helper command is not set \
                 (set it with `account fairplay set <COMMAND>`)"
            );
        }
        Ok(Self {
            command: command.to_owned(),
        })
    }

    /// Builds the license challenge for a title's key request. `cert` is the
    /// server certificate from the license grant, passed through to the helper.
    pub(crate) async fn challenge(
        &self,
        serial: &str,
        content_id: &str,
        cert: &str,
    ) -> Result<Challenge> {
        #[derive(Deserialize)]
        struct Built {
            spc: String,
            enc_secret: String,
        }
        let built: Built = self
            .call(
                "build",
                &serde_json::json!({
                    "serial": serial,
                    "content_id": content_id,
                    "cert": cert,
                }),
            )
            .await?;
        Ok(Challenge {
            message: built.spc,
            state: built.enc_secret,
        })
    }

    /// Turns the license server's reply into the title's content key and IV.
    pub(crate) async fn content_key(&self, challenge: &Challenge, license: &str) -> Result<FpKey> {
        #[derive(Deserialize)]
        struct Opened {
            content_key: String,
            content_iv: String,
        }
        let opened: Opened = self
            .call(
                "open",
                &serde_json::json!({ "enc_secret": challenge.state, "ckc": license }),
            )
            .await?;
        let key = Zeroizing::new(
            hex::decode(opened.content_key.trim())
                .map_err(|_| anyhow!("the FairPlay helper returned a non-hex key"))?,
        );
        if key.len() != 16 {
            bail!(
                "the FairPlay helper returned a {}-byte key (expected 16)",
                key.len()
            );
        }
        let iv: [u8; 16] = hex::decode(&opened.content_iv)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| anyhow!("the FairPlay helper returned a malformed IV"))?;
        Ok(FpKey { key, iv })
    }

    /// Runs one helper call: run the configured command through the shell with
    /// the mode appended, write the request, close stdin, read the reply. stdin
    /// and stdout carry key material and are never logged; a non-zero exit
    /// surfaces the helper's own error line.
    async fn call<T: for<'de> Deserialize<'de>>(
        &self,
        mode: &str,
        request: &serde_json::Value,
    ) -> Result<T> {
        let body = serde_json::to_vec(request).expect("request serializes");
        // The mode is a fixed literal, so appending it to the command is safe;
        // the shell parses the whole line (the account owns the command).
        let mut cmd = crate::config::ctx::shell(&format!("{} {mode}", self.command));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().context("running the FairPlay helper")?;
        #[cfg(windows)]
        let pid = child.id();
        let mut stdin = child.stdin.take().expect("stdin is piped");

        // The request is small and stdin is drained by the helper, so this does
        // not block; closing stdin lets the helper's read return.
        stdin
            .write_all(&body)
            .await
            .context("the FairPlay helper could not be run")?;
        stdin
            .shutdown()
            .await
            .context("the FairPlay helper could not be run")?;
        drop(stdin);

        // Keep the wait pinned (not moved into a droppable future) so that on a
        // timeout the process tree is still alive to be ended.
        let wait = child.wait_with_output();
        tokio::pin!(wait);
        let output = match tokio::time::timeout(CALL_TIMEOUT, &mut wait).await {
            Ok(result) => result.context("the FairPlay helper could not be run")?,
            Err(_) => {
                #[cfg(windows)]
                crate::config::ctx::end_process_tree(pid).await;
                bail!(
                    "the FairPlay helper timed out after {}s",
                    CALL_TIMEOUT.as_secs()
                );
            }
        };

        if !output.status.success() {
            bail!("{}", helper_failure(output.status.code(), &output.stderr));
        }
        serde_json::from_slice(&output.stdout)
            .context("the FairPlay helper returned an unexpected response")
    }
}

/// The message for a helper call that exited non-zero. Prefers the helper's
/// own `{"error": …}` line. When there is none, a shell that could not start
/// the configured command (exit 126/127 on Unix, 9009 on Windows) is pointed
/// back at that command, since a command that is not runnable is the likely
/// cause; any other exit gets a plain note with the code. The raw stderr is
/// never included — it could carry a path or other detail.
fn helper_failure(code: Option<i32>, stderr: &[u8]) -> String {
    if let Some(message) = helper_error(stderr) {
        return format!("the FairPlay helper failed: {message}");
    }
    match code {
        Some(code @ (126 | 127 | 9009)) => format!(
            "the FairPlay helper command could not be started (exit {code}); \
             check that it is a runnable command \
             (set it with `account fairplay set <COMMAND>`)"
        ),
        Some(code) => format!("the FairPlay helper failed (exit {code})"),
        None => "the FairPlay helper failed (terminated by a signal)".to_owned(),
    }
}

/// The helper's own `{"error": …}` message, if its stderr carries one.
fn helper_error(stderr: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct HelperError {
        error: String,
    }
    serde_json::from_slice::<HelperError>(stderr)
        .ok()
        .map(|parsed| parsed.error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_failure_prefers_the_json_message() {
        assert_eq!(
            helper_failure(Some(1), br#"{"error": "bad input"}"#),
            "the FairPlay helper failed: bad input"
        );
    }

    #[test]
    fn helper_failure_points_at_the_command_when_it_cannot_start() {
        // A shell that cannot start the command exits 126/127 (Unix) or 9009
        // (Windows); its stderr is the shell's own text, not the helper's JSON.
        for code in [126, 127, 9009] {
            let message = helper_failure(Some(code), b"shell complaint about the command");
            assert!(message.contains("could not be started"), "{message}");
            assert!(
                message.contains("account fairplay set <COMMAND>"),
                "{message}"
            );
            // The raw stderr is never echoed — it could carry a path.
            assert!(!message.contains("shell complaint"), "{message}");
        }
    }

    #[test]
    fn helper_failure_falls_back_to_the_exit_code() {
        // Non-JSON stderr from a helper that started but then failed.
        assert_eq!(
            helper_failure(Some(2), b"some diagnostic the helper printed"),
            "the FairPlay helper failed (exit 2)"
        );
        assert_eq!(
            helper_failure(None, b""),
            "the FairPlay helper failed (terminated by a signal)"
        );
    }

    #[test]
    fn debug_never_shows_the_key() {
        let key = FpKey {
            key: Zeroizing::new(vec![0xAB; 16]),
            iv: [0x11; 16],
        };
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("abab"), "{rendered}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(rendered.contains(&hex::encode([0x11u8; 16])), "{rendered}");

        let challenge = Challenge {
            message: "AAAA".into(),
            state: "secret-state".into(),
        };
        assert!(!format!("{challenge:?}").contains("secret-state"));
    }
}
