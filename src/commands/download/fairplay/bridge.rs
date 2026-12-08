//! Drives the account's configured external FairPlay licensing helper to turn
//! a key request into a title's content key.
//!
//! The helper runs as one long-lived child process per session, over the
//! generic JSON-Lines protocol in [`crate::helper`]: the helper is started with
//! no mode argument and every session opens with a `check` handshake that proves
//! it speaks the FairPlay API at a contract version this build supports and
//! reports which optional capabilities it offers. The bridge then asks it to
//! begin (`fairplay_start`): the helper either returns an SPC to take online, or
//! — when it advertised a cache and already holds the title's key — the key
//! itself, which skips the online exchange. A `fairplay_license` on the **same**
//! process turns the license reply into the content key. This module only feeds
//! the helper requests and reads its replies; both carry key material and are
//! never logged. A failing exchange surfaces the helper's own structured error,
//! never its raw output. The licensing crypto is the helper's; none of it lives
//! here.

use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::helper::{BridgeError, Message, Session};

/// The FairPlay contract version this build speaks. The helper reports the
/// version it speaks in its `check_ok`; any other value is refused. Independent
/// of the generic transport's envelope version.
const CONTRACT_VERSION: u32 = 1;

/// A license challenge for one title: the SPC to send to the license server.
/// The session that produced it holds the secrets needed to open the reply.
pub(crate) struct Challenge {
    /// The challenge to send to the license server (Base64 on the wire).
    pub(crate) message: String,
}

// The challenge carries no readable key material, but keep its contents out of
// any debug output all the same.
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

/// The helper's first substantive reply to `fairplay_start`: either a challenge
/// to take online for the license, or a key the helper already held and offered
/// as an advertised cache hit (which skips the online exchange entirely).
#[derive(Debug)]
pub(crate) enum StartOutcome {
    /// The helper produced an SPC; take it online for the CKC, then
    /// [`FairPlaySession::content_key`].
    Challenge(Challenge),
    /// The helper already held this title's key; no online exchange is needed.
    Cached(FpKey),
}

/// The account's configured FairPlay licensing helper.
///
/// Holds the command that runs it. Each session starts that command through the
/// shell as one child process, with no argument added.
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

    /// Starts one helper session: run the configured command through the shell
    /// as a single child process (no mode argument). The returned session must
    /// open with [`FairPlaySession::check`] and then carry the whole exchange on
    /// the one process, since the helper keeps the per-title secrets in its own
    /// memory between messages.
    pub(crate) async fn start(&self) -> Result<FairPlaySession> {
        let command = crate::config::ctx::helper_shell(&self.command);
        let session = Session::start(command).map_err(map_bridge_error)?;
        Ok(FairPlaySession {
            session,
            cache: false,
        })
    }
}

/// One live helper session for a single title's key exchange.
///
/// The exchanges run on the same process, in order: `check` first, then
/// `fairplay_start`, then — unless the helper answered with a cached key —
/// `fairplay_license`. The helper holds the session secrets between them and
/// never returns them to this crate.
pub(crate) struct FairPlaySession {
    session: Session,
    /// Whether this session's `check_ok` advertised the `cache` capability. A
    /// `cache_hit` reply is only honoured when it did.
    cache: bool,
}

impl FairPlaySession {
    /// Runs the capability + version handshake that opens every session: proves
    /// the configured command is a FairPlay helper speaking a contract version
    /// this build supports, and records which optional capabilities it
    /// advertised for this session. Must be the first exchange.
    pub(crate) async fn check(&mut self) -> Result<()> {
        #[derive(Deserialize)]
        struct CheckOk {
            api: String,
            contract: u32,
            capabilities: Vec<String>,
        }
        let reply = self.send("check", json!({ "api": "fairplay" })).await?;
        if reply.message != "check_ok" {
            bail!("the configured command is not a FairPlay helper");
        }
        let ok: CheckOk = parse_data(reply.data)?;
        if ok.api != "fairplay" {
            bail!("the configured command is not a FairPlay helper");
        }
        if ok.contract != CONTRACT_VERSION {
            bail!(
                "the FairPlay helper speaks an unsupported protocol version \
                 ({}, this build needs {CONTRACT_VERSION})",
                ok.contract
            );
        }
        self.cache = ok.capabilities.iter().any(|c| c == "cache");
        Ok(())
    }

    /// Asks the helper to begin acquiring the key for a title. `cert` is the
    /// server certificate from the license grant, passed through to the helper.
    /// `asin` is the title the exchange belongs to; the helper may record it
    /// next to the cached key as a human-readable label, but it is never used to
    /// select a key or decide a cache hit (that stays keyed on `content_id`).
    /// The helper answers with either an SPC to take online, or — only when it
    /// advertised the `cache` capability in this session's handshake — a key it
    /// already held for this content id. An unadvertised cached reply, or any
    /// other reply type, is rejected as unexpected.
    pub(crate) async fn fairplay_start(
        &mut self,
        serial: &str,
        content_id: &str,
        cert: &str,
        asin: &str,
    ) -> Result<StartOutcome> {
        let reply = self
            .send(
                "fairplay_start",
                json!({
                    "serial": serial,
                    "content_id": content_id,
                    "cert": cert,
                    "asin": asin,
                }),
            )
            .await?;
        match reply.message.as_str() {
            "spc_created" => {
                #[derive(Deserialize)]
                struct Started {
                    spc: String,
                }
                let started: Started = parse_data(reply.data)?;
                Ok(StartOutcome::Challenge(Challenge {
                    message: started.spc,
                }))
            }
            "cache_hit" if self.cache => {
                let key = open_key(
                    reply.data,
                    content_id,
                    "the FairPlay helper returned a cached key for a different track",
                )?;
                Ok(StartOutcome::Cached(key))
            }
            _ => Err(anyhow!(
                "the FairPlay helper returned an unexpected response"
            )),
        }
    }

    /// Turns the license server's reply into the title's content key and IV, on
    /// the same session that began the exchange. `content_id` is the track the
    /// key must belong to; a reply for any other track is rejected.
    pub(crate) async fn content_key(&mut self, license: &str, content_id: &str) -> Result<FpKey> {
        let reply = self
            .send("fairplay_license", json!({ "ckc": license }))
            .await?;
        if reply.message != "key_ready" {
            return Err(anyhow!(
                "the FairPlay helper returned an unexpected response"
            ));
        }
        open_key(
            reply.data,
            content_id,
            "the fresh FairPlay license produced no key for the selected track",
        )
    }

    /// Closes the session: signal end-of-input and verify a clean exit. A helper
    /// that writes anything more, or exits non-zero, fails here.
    pub(crate) async fn finish(self) -> Result<()> {
        self.session.finish().await.map_err(map_bridge_error)
    }

    /// Sends one request and returns the reply, mapping a transport/protocol
    /// fault to a user-facing message. stdin and stdout carry key material and
    /// are never logged; a structured error reply or a transport fault surfaces
    /// as the mapped message, never raw output. The caller inspects
    /// `reply.message` to decide whether the reply is the expected one for the
    /// step (the per-step type check).
    async fn send(&mut self, message: &str, data: Value) -> Result<Message> {
        let Value::Object(data) = data else {
            unreachable!("a request body is always a JSON object");
        };
        let request = Message {
            message: message.to_owned(),
            data,
            state: None,
        };
        self.session
            .exchange(&request)
            .await
            .map_err(map_bridge_error)
    }
}

/// Parses a reply's `data` object into `T`, mapping any shape mismatch to the
/// stable, input-free message.
fn parse_data<T: for<'de> Deserialize<'de>>(data: Map<String, Value>) -> Result<T> {
    serde_json::from_value(Value::Object(data))
        .map_err(|_| anyhow!("the FairPlay helper returned an unexpected response"))
}

/// Validates a terminal key-bearing reply (`cache_hit` or `key_ready`) and turns
/// it into an [`FpKey`]. The reply's `content_id` must equal the one the session
/// is acquiring a key for, by exact string equality; otherwise `mismatch` is
/// raised and the session ends with no retry. The key must decode to 16 bytes of
/// hex, and the IV to 16 bytes.
fn open_key(data: Map<String, Value>, expected_content_id: &str, mismatch: &str) -> Result<FpKey> {
    #[derive(Deserialize)]
    struct Opened {
        content_key: String,
        content_iv: String,
        content_id: String,
    }
    let opened: Opened = parse_data(data)?;
    // The hex content key is secret too: hold it in `Zeroizing` immediately —
    // before the track check can return — so a key for a mismatched content_id
    // is wiped as well, not only the decoded bytes (AUD-348).
    let content_key_hex = Zeroizing::new(opened.content_key);
    if opened.content_id != expected_content_id {
        bail!("{mismatch}");
    }
    let key = Zeroizing::new(
        hex::decode(content_key_hex.trim())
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

/// Maps a transport/protocol failure to a user-facing message. Prefers the
/// helper's own structured error text; otherwise a stable, input-free message.
/// Raw helper output and protocol internals are never surfaced.
fn map_bridge_error(err: BridgeError) -> anyhow::Error {
    match err {
        BridgeError::Reported { code, message } => {
            anyhow!(reported_message(&code, message.as_deref()))
        }
        BridgeError::Timeout(_) => anyhow!("the FairPlay helper timed out"),
        // A command that never comes up surfaces here: the transport reaps the
        // child and reports its exit (e.g. 127) rather than a write error, so
        // this deterministically carries the config hint for the start codes.
        BridgeError::Exit(status) => anyhow!(exit_message(status.code())),
        // The shell could not even spawn the command: always a config fault.
        BridgeError::Start(_) => anyhow!(not_runnable_message()),
        // The helper replied with something unusable, spoke an unsupported
        // version, or a genuine pipe I/O fault interrupted the exchange.
        BridgeError::Io(_)
        | BridgeError::Protocol(_)
        | BridgeError::Version(_)
        | BridgeError::Closed => {
            anyhow!("the FairPlay helper returned an unexpected response")
        }
    }
}

/// The message for a helper that replied with a structured error. Prefers the
/// helper's own user-facing text; falls back to the stable machine code. The
/// code is the helper's own contract (e.g. `cert_stale`), not raw output.
fn reported_message(code: &str, text: Option<&str>) -> String {
    match text {
        Some(text) if !text.trim().is_empty() => format!("the FairPlay helper failed: {text}"),
        _ => format!("the FairPlay helper failed ({code})"),
    }
}

/// The message for a child that exited without a reply. A shell that could not
/// start the configured command (exit 126/127 on Unix, 9009 on Windows) is
/// pointed back at that command; a helper that started and then exited non-zero
/// is reported with its code; a signal termination says so. The config hint is
/// reserved for the start-failure codes. The raw stderr is never included.
fn exit_message(code: Option<i32>) -> String {
    match code {
        Some(code @ (126 | 127 | 9009)) => format!(
            "the FairPlay helper command could not be started (exit {code}); \
             check that it is a runnable command (set it with `account fairplay set <COMMAND>`)"
        ),
        Some(code) => format!("the FairPlay helper failed (exit {code})"),
        None => "the FairPlay helper failed (terminated by a signal)".to_owned(),
    }
}

/// The message for a command that could not be run at all (the shell could not
/// spawn it, or it vanished before the request was written).
fn not_runnable_message() -> String {
    "the FairPlay helper command could not be run; check that it is a runnable \
     command (set it with `account fairplay set <COMMAND>`)"
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reported_message_prefers_the_helper_text() {
        assert_eq!(
            reported_message("ckc_rejected", Some("bad CKC")),
            "the FairPlay helper failed: bad CKC"
        );
    }

    #[test]
    fn reported_message_falls_back_to_the_code() {
        // No text, and empty/whitespace text, both fall back to the stable code.
        assert_eq!(
            reported_message("cert_stale", None),
            "the FairPlay helper failed (cert_stale)"
        );
        assert_eq!(
            reported_message("cert_stale", Some("   ")),
            "the FairPlay helper failed (cert_stale)"
        );
    }

    #[test]
    fn exit_message_points_at_the_command_when_it_cannot_start() {
        for code in [126, 127, 9009] {
            let message = exit_message(Some(code));
            assert!(message.contains("could not be started"), "{message}");
            assert!(
                message.contains("account fairplay set <COMMAND>"),
                "{message}"
            );
        }
    }

    #[test]
    fn exit_message_reports_other_failures_without_a_config_hint() {
        // A non-start exit code is the helper's own failure, not a config
        // problem; a signal termination says so. Neither carries the config hint.
        let failed = exit_message(Some(2));
        assert_eq!(failed, "the FairPlay helper failed (exit 2)");
        assert!(!failed.contains("account fairplay set"), "{failed}");
        assert_eq!(
            exit_message(None),
            "the FairPlay helper failed (terminated by a signal)"
        );
    }

    #[test]
    fn not_runnable_message_points_at_the_command() {
        let message = not_runnable_message();
        assert!(
            message.contains("account fairplay set <COMMAND>"),
            "{message}"
        );
        assert!(message.contains("runnable command"), "{message}");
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
        };
        // The challenge debug shows only a byte count, not the SPC itself.
        assert!(!format!("{challenge:?}").contains("AAAA"));
        assert!(format!("{challenge:?}").contains("bytes"));
    }

    // End-to-end wiring against a fake helper that speaks the v1 contract over a
    // real child process: it asserts the outgoing request fields, proves the
    // three exchanges share one session, that the reply fields are parsed, and
    // that `finish` sees a clean exit. The licensing crypto is not involved. The
    // fake helper exits non-zero if any request field is wrong, so a field
    // regression surfaces as a failed exchange.
    #[cfg(unix)]
    #[tokio::test]
    async fn check_start_license_send_and_parse_the_contract_on_one_session() {
        let script = r#"
            need() { case "$2" in *"$1"*) ;; *) echo "missing $1" >&2; exit 11 ;; esac; }
            IFS= read -r check || exit 1
            need '"message":"check"' "$check"
            need '"api":"fairplay"' "$check"
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":1,"capabilities":[]}}'
            IFS= read -r start || exit 2
            need '"message":"fairplay_start"' "$start"
            need '"serial":"DEVICE-SERIAL"' "$start"
            need '"content_id":"content-id"' "$start"
            need '"cert":"cert-base64"' "$start"
            need '"asin":"ASIN1"' "$start"
            echo '{"version":1,"message":"spc_created","data":{"spc":"QUJD"}}'
            IFS= read -r lic || exit 3
            need '"message":"fairplay_license"' "$lic"
            need '"ckc":"ckc-base64"' "$lic"
            echo '{"version":1,"message":"key_ready","data":{"content_key":"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b","content_iv":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","content_id":"content-id"}}'
            if IFS= read -r extra; then exit 4; fi
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();

        session.check().await.unwrap();
        let outcome = session
            .fairplay_start("DEVICE-SERIAL", "content-id", "cert-base64", "ASIN1")
            .await
            .unwrap();
        let challenge = match outcome {
            StartOutcome::Challenge(challenge) => challenge,
            StartOutcome::Cached(_) => panic!("expected a challenge, got a cache hit"),
        };
        assert_eq!(challenge.message, "QUJD");

        let fpkey = session
            .content_key("ckc-base64", "content-id")
            .await
            .unwrap();
        assert_eq!(&*fpkey.key, &[0x0b; 16]);
        assert_eq!(fpkey.iv, [0x5a; 16]);

        session.finish().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_advertised_cache_hit_skips_the_online_exchange() {
        // The helper advertises `cache` and answers `fairplay_start` with the
        // key directly. The script exits non-zero if a second request arrives,
        // so the test also proves no `fairplay_license` is ever sent.
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":1,"capabilities":["cache"]}}'
            IFS= read -r start || exit 2
            case "$start" in *'"message":"fairplay_start"'*) ;; *) exit 3 ;; esac
            echo '{"version":1,"message":"cache_hit","data":{"content_key":"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b","content_iv":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","content_id":"content-id"}}'
            if IFS= read -r extra; then exit 4; fi
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        let outcome = session
            .fairplay_start("serial", "content-id", "cert", "ASIN1")
            .await
            .unwrap();
        let fpkey = match outcome {
            StartOutcome::Cached(fpkey) => fpkey,
            StartOutcome::Challenge(_) => panic!("expected a cache hit, got a challenge"),
        };
        assert_eq!(&*fpkey.key, &[0x0b; 16]);
        assert_eq!(fpkey.iv, [0x5a; 16]);
        session.finish().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unadvertised_cache_hit_is_rejected() {
        // The helper did NOT advertise `cache`, so a `cache_hit` is an
        // unexpected reply for this step and must be rejected.
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":1,"capabilities":[]}}'
            IFS= read -r start || exit 2
            echo '{"version":1,"message":"cache_hit","data":{"content_key":"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b","content_iv":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","content_id":"content-id"}}'
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        let err = session
            .fairplay_start("serial", "content-id", "cert", "ASIN1")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("unexpected response"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cache_hit_for_a_different_track_is_a_mismatch() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":1,"capabilities":["cache"]}}'
            IFS= read -r start || exit 2
            echo '{"version":1,"message":"cache_hit","data":{"content_key":"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b","content_iv":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","content_id":"other-track"}}'
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        let err = session
            .fairplay_start("serial", "content-id", "cert", "ASIN1")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("different track"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_key_for_a_different_track_is_rejected() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":1,"capabilities":[]}}'
            IFS= read -r start || exit 2
            echo '{"version":1,"message":"spc_created","data":{"spc":"QUJD"}}'
            IFS= read -r lic || exit 3
            echo '{"version":1,"message":"key_ready","data":{"content_key":"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b","content_iv":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","content_id":"other-track"}}'
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        session
            .fairplay_start("serial", "content-id", "cert", "ASIN1")
            .await
            .unwrap();
        let err = session
            .content_key("ckc", "content-id")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("selected track"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unsupported_contract_version_is_refused() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":2,"capabilities":[]}}'
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        let err = session.check().await.unwrap_err().to_string();
        assert!(err.contains("unsupported protocol version"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_non_fairplay_api_is_refused() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"widevine","contract":1,"capabilities":[]}}'
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        let err = session.check().await.unwrap_err().to_string();
        assert!(err.contains("not a FairPlay helper"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reported_error_surfaces_the_helper_text() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":1,"capabilities":[]}}'
            IFS= read -r start || exit 2
            echo '{"version":1,"message":"error","error_code":"cert_stale","error":"pinned key material is stale"}'
        "#;
        let bridge = FairPlayBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        let err = session
            .fairplay_start("serial", "content-id", "cert", "ASIN1")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("pinned key material is stale"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_that_cannot_start_is_pointed_at_the_config() {
        let bridge = FairPlayBridge::new("audible-rs-no-such-helper-xyzzy").unwrap();
        let mut session = bridge.start().await.unwrap();
        // `check` is the first exchange, so the failure to start surfaces here.
        let err = session.check().await.unwrap_err().to_string();
        // The transport reaps the child and reports its exit (127) regardless of
        // the write/exit race, so the message deterministically points back at
        // the configured command.
        assert!(err.contains("account fairplay set"), "{err}");
        assert!(err.contains("runnable command"), "{err}");
    }
}
