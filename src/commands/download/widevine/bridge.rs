//! Drives the account's configured external Widevine licensing helper to turn a
//! title's PSSH into its content keys.
//!
//! The helper runs as one long-lived child process per session, over the
//! generic JSON-Lines protocol in [`crate::helper`]: it is started with no mode
//! argument and every session opens with a `check` handshake that proves it
//! speaks the Widevine API at a contract version this build supports and reports
//! which optional capabilities it offers. The bridge then asks it to begin
//! (`widevine_start`): the helper either returns a license challenge to take
//! online, or — when it advertised a cache and already holds the title's keys —
//! the keys themselves, which skips the online exchange. A `license_response` on
//! the **same** process turns the license reply into the content keys. This
//! module only feeds the helper requests and reads its replies; both carry key
//! material and are never logged. A failing exchange surfaces the helper's own
//! structured error, never its raw output. The licensing crypto is the
//! helper's; none of it lives here.

use anyhow::{Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::helper::{BridgeError, Message, Session};
use crate::widevine::ContentKey;

/// The Widevine contract version this build speaks. The helper reports the
/// version it speaks in its `check_ok`; any other value is refused. Independent
/// of the generic transport's envelope version and of the FairPlay contract.
const CONTRACT_VERSION: u32 = 1;

/// Each decoded key id and content key is AES-128: 16 bytes.
const KEY_LEN: usize = 16;

/// A license challenge for one title: the opaque bytes to take to `drmlicense`.
/// The session that produced it holds the provider secrets needed to open the
/// reply.
pub(crate) struct LicenseChallenge {
    /// The raw challenge bytes to send to the license server.
    pub(crate) message: Vec<u8>,
}

// The challenge carries no readable key material, but keep its contents out of
// any debug output all the same.
impl std::fmt::Debug for LicenseChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicenseChallenge")
            .field("message", &format_args!("<{} bytes>", self.message.len()))
            .finish_non_exhaustive()
    }
}

/// The helper's first substantive reply to `widevine_start`: either a license
/// challenge to take online, or keys it already held and offered as an
/// advertised cache hit (which skips the online exchange entirely).
pub(crate) enum StartOutcome {
    /// The helper produced a license challenge; take it online for the license,
    /// then [`WidevineSession::content_keys`].
    Challenge(LicenseChallenge),
    /// The helper already held this title's keys; no online exchange is needed.
    Cached(Vec<ContentKey>),
}

// `ContentKey` has no `Debug` (it holds a secret), so derive none: show only the
// variant and a key count, never the keys themselves.
impl std::fmt::Debug for StartOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartOutcome::Challenge(challenge) => {
                f.debug_tuple("Challenge").field(challenge).finish()
            }
            StartOutcome::Cached(keys) => {
                f.debug_struct("Cached").field("keys", &keys.len()).finish()
            }
        }
    }
}

/// The account's configured Widevine licensing helper.
///
/// Holds the command that runs it. Each session starts that command through the
/// shell as one child process, with no argument added.
#[derive(Clone)]
pub(crate) struct WidevineBridge {
    command: String,
}

// The command is the account's own configuration, not a secret, but keep it out
// of any debug output all the same.
impl std::fmt::Debug for WidevineBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WidevineBridge").finish_non_exhaustive()
    }
}

impl WidevineBridge {
    /// Takes the configured helper command. Errors clearly when it is empty.
    pub(crate) fn new(command: &str) -> Result<Self> {
        let command = command.trim();
        if command.is_empty() {
            bail!(
                "the account's Widevine helper command is not set \
                 (set it with `account widevine set --helper <COMMAND>`)"
            );
        }
        Ok(Self {
            command: command.to_owned(),
        })
    }

    /// Starts one helper session: run the configured command through the shell
    /// as a single child process (no mode argument). The returned session must
    /// open with [`WidevineSession::check`] and then carry the whole exchange on
    /// the one process, since the helper keeps the per-title provider session in
    /// its own memory between messages.
    pub(crate) async fn start(&self) -> Result<WidevineSession> {
        // Launch through `helper_shell`, which strips the crate's own secret env
        // vars (AUDIBLE_AUTH_PASSWORD*, NEW_AUTH_PASSWORD, BROKER_TOKEN) from the
        // child, so the external helper never inherits them (AUD-347 A). The
        // FairPlay bridge launches the same way.
        let command = crate::config::ctx::helper_shell(&self.command);
        let session = Session::start(command).map_err(map_bridge_error)?;
        Ok(WidevineSession {
            session,
            cache: false,
        })
    }
}

/// One live helper session for a single title's key exchange.
///
/// The exchanges run on the same process, in order: `check` first, then
/// `widevine_start`, then — unless the helper answered with cached keys —
/// `license_response`. The helper holds the provider session between them and
/// never returns its secrets to this crate.
pub(crate) struct WidevineSession {
    session: Session,
    /// Whether this session's `check_ok` advertised the `cache` capability. A
    /// `cached_keys` reply is only honoured when it did.
    cache: bool,
}

impl WidevineSession {
    /// Runs the capability + version handshake that opens every session: proves
    /// the configured command is a Widevine helper speaking a contract version
    /// this build supports, and records which optional capabilities it
    /// advertised for this session. Must be the first exchange.
    pub(crate) async fn check(&mut self) -> Result<()> {
        #[derive(Deserialize)]
        struct CheckOk {
            api: String,
            contract: u32,
            capabilities: Vec<String>,
        }
        let reply = self.send("check", json!({ "api": "widevine" })).await?;
        if reply.message != "check_ok" {
            bail!("the configured command is not a Widevine helper");
        }
        let ok: CheckOk = parse_data(reply.data)?;
        if ok.api != "widevine" {
            bail!("the configured command is not a Widevine helper");
        }
        if ok.contract != CONTRACT_VERSION {
            bail!(
                "the Widevine helper speaks an unsupported protocol version \
                 ({}, this build needs {CONTRACT_VERSION})",
                ok.contract
            );
        }
        self.cache = ok.capabilities.iter().any(|c| c == "cache");
        Ok(())
    }

    /// Asks the helper to begin acquiring the keys for a title. `pssh_box` is the
    /// complete Widevine PSSH box from the manifest, Base64-encoded onto the
    /// wire. The helper answers with either a license challenge to take online,
    /// or — only when it advertised the `cache` capability in this session's
    /// handshake — keys it already held for this title. An unadvertised cached
    /// reply, or any other reply type, is rejected as unexpected.
    pub(crate) async fn widevine_start(
        &mut self,
        asin: &str,
        pssh_box: &[u8],
    ) -> Result<StartOutcome> {
        let reply = self
            .send(
                "widevine_start",
                json!({
                    "asin": asin,
                    "pssh_b64": STANDARD.encode(pssh_box),
                }),
            )
            .await?;
        match reply.message.as_str() {
            "license_request" => {
                #[derive(Deserialize)]
                struct Requested {
                    challenge_b64: String,
                }
                let requested: Requested = parse_data(reply.data)?;
                let message = decode_b64(&requested.challenge_b64).ok_or_else(|| {
                    anyhow!("the Widevine helper returned a malformed license challenge")
                })?;
                Ok(StartOutcome::Challenge(LicenseChallenge { message }))
            }
            "cached_keys" if self.cache => Ok(StartOutcome::Cached(parse_keys(reply.data)?)),
            _ => Err(anyhow!(
                "the Widevine helper returned an unexpected response"
            )),
        }
    }

    /// Turns the license server's reply into the title's content keys, on the
    /// same session that began the exchange. `license` is the raw license payload
    /// from `drmlicense`, Base64-encoded onto the wire.
    pub(crate) async fn content_keys(&mut self, license: &[u8]) -> Result<Vec<ContentKey>> {
        let reply = self
            .send(
                "license_response",
                json!({ "license_b64": STANDARD.encode(license) }),
            )
            .await?;
        if reply.message != "keys" {
            return Err(anyhow!(
                "the Widevine helper returned an unexpected response"
            ));
        }
        parse_keys(reply.data)
    }

    /// Closes the session: signal end-of-input and verify a clean exit. A helper
    /// that writes anything more, or exits non-zero, fails here.
    pub(crate) async fn finish(self) -> Result<()> {
        self.session.finish().await.map_err(map_bridge_error)
    }

    /// Sends one request and returns the reply, mapping a transport/protocol
    /// fault to a user-facing message. stdin and stdout carry key material and
    /// are never logged; a structured error reply or a transport fault surfaces
    /// as the mapped message, never raw output.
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

/// Verifies a Widevine helper command at `account widevine set --helper`: start
/// it, run the capability + version handshake, and close the session cleanly.
/// Refuses a command that does not answer as a Widevine helper of a supported
/// contract version, so a misconfigured command is caught at set time rather
/// than at the first download. Nothing about the helper is stored beyond the
/// command itself.
pub(crate) async fn check_helper(command: &str) -> Result<()> {
    let bridge = WidevineBridge::new(command)?;
    let mut session = bridge.start().await?;
    session.check().await?;
    session.finish().await?;
    Ok(())
}

/// Parses a reply's `data` object into `T`, mapping any shape mismatch to the
/// stable, input-free message.
fn parse_data<T: for<'de> Deserialize<'de>>(data: Map<String, Value>) -> Result<T> {
    serde_json::from_value(Value::Object(data))
        .map_err(|_| anyhow!("the Widevine helper returned an unexpected response"))
}

/// Decodes a standard-alphabet Base64 string (padded, no embedded whitespace).
/// `None` on any malformed input.
fn decode_b64(value: &str) -> Option<Vec<u8>> {
    STANDARD.decode(value).ok()
}

/// Decodes a standard-alphabet Base64 string into a zeroizing buffer, so a
/// malformed tail cannot leave decoded bytes behind in an unwiped scratch
/// allocation. `None` on any malformed input. Used for secret values (the
/// content key); [`decode_b64`] stays for non-secret ones (the key id).
fn decode_b64_secret(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    // Decoding shrinks, so the input length is always a safe output size, and
    // the buffer is wiped on drop even when `decode_slice` errors partway.
    let mut buf = Zeroizing::new(vec![0u8; value.len()]);
    let n = STANDARD.decode_slice(value.as_bytes(), &mut buf[..]).ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Validates and decodes a terminal key-bearing reply (`cached_keys` or `keys`)
/// into content keys. Every entry's `kid_b64` and `key_b64` must decode to 16
/// bytes. Two different key values for one decoded key id invalidate the whole
/// reply — even when that key id is for a track this download does not select.
/// Byte-identical repeats of a key id are collapsed into one entry. The caller
/// then picks the entry whose key id matches the selected audio track.
fn parse_keys(data: Map<String, Value>) -> Result<Vec<ContentKey>> {
    #[derive(Deserialize)]
    struct KeysReply {
        keys: Vec<Value>,
    }
    #[derive(Deserialize)]
    struct KeyEntry {
        kid_b64: String,
        key_b64: String,
    }
    let reply: KeysReply = parse_data(data)?;
    let mut keys: Vec<ContentKey> = Vec::new();
    for entry in reply.keys {
        // §5: each key entry is a JSON object. Serde's derived struct would also
        // accept a positional `[kid, key]` array, which drops the field names the
        // contract requires — reject anything but an object before decoding.
        if !entry.is_object() {
            bail!("the Widevine helper returned a malformed key entry");
        }
        let entry: KeyEntry = serde_json::from_value(entry)
            .map_err(|_| anyhow!("the Widevine helper returned a malformed key entry"))?;
        // Hold the base64 content key in `Zeroizing` as soon as the entry has
        // deserialized, so no later validation step drops it as a plain
        // `String`. (A reply missing a field fails the `KeyEntry` deserialize
        // above before this point; wiping that transient serde copy — like the
        // transport's own plaintext line buffer — belongs to the transport
        // key-material hardening, not this per-entry decode.)
        let key_b64 = Zeroizing::new(entry.key_b64);
        let kid: [u8; 16] = decode_b64(&entry.kid_b64)
            .filter(|bytes| bytes.len() == KEY_LEN)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| anyhow!("the Widevine helper returned a malformed key id"))?;
        // The decoded key lands straight in a zeroizing buffer, so even a
        // malformed tail leaves no key bytes in an unwiped scratch; every path
        // (wrong length, duplicate, conflict) then wipes it on drop — not only
        // the one entry that is kept.
        let key = match decode_b64_secret(&key_b64) {
            Some(bytes) if bytes.len() == KEY_LEN => bytes,
            _ => {
                return Err(anyhow!(
                    "the Widevine helper returned a malformed content key"
                ));
            }
        };
        // A repeated key id with a different key is a contradiction the whole
        // reply cannot be trusted past; a byte-identical repeat is one entry.
        if let Some(existing) = keys.iter().find(|k| k.kid == kid) {
            if existing.key.as_slice() != key.as_slice() {
                bail!("the Widevine helper returned two different keys for one key id");
            }
            continue;
        }
        keys.push(ContentKey { kid, key });
    }
    Ok(keys)
}

/// Maps a transport/protocol failure to a user-facing message. Prefers the
/// helper's own structured error text; otherwise a stable, input-free message.
/// Raw helper output and protocol internals are never surfaced.
fn map_bridge_error(err: BridgeError) -> anyhow::Error {
    match err {
        BridgeError::Reported { code, message } => {
            anyhow!(reported_message(&code, message.as_deref()))
        }
        BridgeError::Timeout(_) => anyhow!("the Widevine helper timed out"),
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
            anyhow!("the Widevine helper returned an unexpected response")
        }
    }
}

/// The message for a helper that replied with a structured error. Prefers the
/// helper's own user-facing text; falls back to the stable machine code. The
/// code is the helper's own contract (e.g. `provider_unavailable`), not raw
/// output.
fn reported_message(code: &str, text: Option<&str>) -> String {
    match text {
        Some(text) if !text.trim().is_empty() => format!("the Widevine helper failed: {text}"),
        _ => format!("the Widevine helper failed ({code})"),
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
            "the Widevine helper command could not be started (exit {code}); \
             check that it is a runnable command (set it with \
             `account widevine set --helper <COMMAND>`)"
        ),
        Some(code) => format!("the Widevine helper failed (exit {code})"),
        None => "the Widevine helper failed (terminated by a signal)".to_owned(),
    }
}

/// The message for a command that could not be run at all (the shell could not
/// spawn it, or it vanished before the request was written).
fn not_runnable_message() -> String {
    "the Widevine helper command could not be run; check that it is a runnable \
     command (set it with `account widevine set --helper <COMMAND>`)"
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        STANDARD.encode(bytes)
    }

    /// The error message of a `parse_keys` result, panicking if it was `Ok`.
    /// `ContentKey` has no `Debug`, so `unwrap_err` cannot be used on it.
    fn parse_keys_err(data: Map<String, Value>) -> String {
        match parse_keys(data) {
            Ok(_) => panic!("expected parse_keys to reject the reply"),
            Err(err) => err.to_string(),
        }
    }

    #[test]
    fn reported_message_prefers_the_helper_text() {
        assert_eq!(
            reported_message("provider_rejected", Some("device revoked")),
            "the Widevine helper failed: device revoked"
        );
    }

    #[test]
    fn reported_message_falls_back_to_the_code() {
        assert_eq!(
            reported_message("provider_unavailable", None),
            "the Widevine helper failed (provider_unavailable)"
        );
        assert_eq!(
            reported_message("provider_unavailable", Some("   ")),
            "the Widevine helper failed (provider_unavailable)"
        );
    }

    #[test]
    fn exit_message_points_at_the_command_when_it_cannot_start() {
        for code in [126, 127, 9009] {
            let message = exit_message(Some(code));
            assert!(message.contains("could not be started"), "{message}");
            assert!(
                message.contains("account widevine set --helper <COMMAND>"),
                "{message}"
            );
        }
    }

    #[test]
    fn exit_message_reports_other_failures_without_a_config_hint() {
        let failed = exit_message(Some(2));
        assert_eq!(failed, "the Widevine helper failed (exit 2)");
        assert!(!failed.contains("account widevine set"), "{failed}");
        assert_eq!(
            exit_message(None),
            "the Widevine helper failed (terminated by a signal)"
        );
    }

    #[test]
    fn not_runnable_message_points_at_the_command() {
        let message = not_runnable_message();
        assert!(
            message.contains("account widevine set --helper <COMMAND>"),
            "{message}"
        );
        assert!(message.contains("runnable command"), "{message}");
    }

    #[test]
    fn parse_keys_validates_and_dedupes() {
        let kid = [0xA1; 16];
        let key = [0x0B; 16];
        // One well-formed entry → one ContentKey.
        let data = serde_json::json!({ "keys": [{"kid_b64": b64(&kid), "key_b64": b64(&key)}] })
            .as_object()
            .unwrap()
            .clone();
        let keys = parse_keys(data).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, kid);
        assert_eq!(keys[0].key.as_slice(), &key);

        // Byte-identical duplicate of the same KID → collapsed to one entry.
        let data = serde_json::json!({ "keys": [
            {"kid_b64": b64(&kid), "key_b64": b64(&key)},
            {"kid_b64": b64(&kid), "key_b64": b64(&key)},
        ] })
        .as_object()
        .unwrap()
        .clone();
        assert_eq!(parse_keys(data).unwrap().len(), 1);

        // Two different keys for one KID → the whole reply is rejected.
        let other = [0x0C; 16];
        let data = serde_json::json!({ "keys": [
            {"kid_b64": b64(&kid), "key_b64": b64(&key)},
            {"kid_b64": b64(&kid), "key_b64": b64(&other)},
        ] })
        .as_object()
        .unwrap()
        .clone();
        let err = parse_keys_err(data);
        assert!(err.contains("two different keys"), "{err}");

        // A conflict on an UNRELATED KID still rejects the whole reply.
        let kid2 = [0xB2; 16];
        let data = serde_json::json!({ "keys": [
            {"kid_b64": b64(&kid), "key_b64": b64(&key)},
            {"kid_b64": b64(&kid2), "key_b64": b64(&key)},
            {"kid_b64": b64(&kid2), "key_b64": b64(&other)},
        ] })
        .as_object()
        .unwrap()
        .clone();
        assert!(parse_keys(data).is_err());
    }

    #[test]
    fn parse_keys_rejects_malformed_or_wrong_length() {
        // kid is not 16 bytes.
        let data = serde_json::json!({ "keys": [{"kid_b64": b64(&[0u8; 8]), "key_b64": b64(&[0u8; 16])}] })
            .as_object().unwrap().clone();
        assert!(parse_keys_err(data).contains("key id"));
        // key is not valid base64.
        let data = serde_json::json!({ "keys": [{"kid_b64": b64(&[0u8; 16]), "key_b64": "not base64!!"}] })
            .as_object().unwrap().clone();
        assert!(parse_keys_err(data).contains("content key"));
    }

    #[test]
    fn parse_keys_requires_object_entries_not_positional_arrays() {
        // Serde would otherwise accept a positional [kid, key] array for the
        // two-field struct, dropping the field names §5 requires.
        let data = serde_json::json!({ "keys": [[b64(&[0u8; 16]), b64(&[0u8; 16])]] })
            .as_object()
            .unwrap()
            .clone();
        assert!(parse_keys_err(data).contains("malformed key entry"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_start_license_send_and_parse_the_contract_on_one_session() {
        let pssh = b"PSSH-BOX-BYTES";
        let challenge = b"license-challenge";
        let license = b"license-payload";
        let kid = [0xA1u8; 16];
        let key = [0x0Bu8; 16];
        let script = format!(
            r#"
            need() {{ case "$2" in *"$1"*) ;; *) echo "missing $1" >&2; exit 11 ;; esac; }}
            IFS= read -r check || exit 1
            need '"message":"check"' "$check"
            need '"api":"widevine"' "$check"
            echo '{{"version":1,"message":"check_ok","data":{{"api":"widevine","contract":1,"capabilities":[]}}}}'
            IFS= read -r start || exit 2
            need '"message":"widevine_start"' "$start"
            need '"asin":"ASIN1"' "$start"
            need '"pssh_b64":"{pssh_b64}"' "$start"
            echo '{{"version":1,"message":"license_request","data":{{"challenge_b64":"{challenge_b64}"}}}}'
            IFS= read -r lic || exit 3
            need '"message":"license_response"' "$lic"
            need '"license_b64":"{license_b64}"' "$lic"
            echo '{{"version":1,"message":"keys","data":{{"keys":[{{"kid_b64":"{kid_b64}","key_b64":"{key_b64}"}}]}}}}'
            if IFS= read -r extra; then exit 4; fi
        "#,
            pssh_b64 = b64(pssh),
            challenge_b64 = b64(challenge),
            license_b64 = b64(license),
            kid_b64 = b64(&kid),
            key_b64 = b64(&key),
        );
        let bridge = WidevineBridge::new(&script).unwrap();
        let mut session = bridge.start().await.unwrap();

        session.check().await.unwrap();
        let outcome = session.widevine_start("ASIN1", pssh).await.unwrap();
        let ch = match outcome {
            StartOutcome::Challenge(ch) => ch,
            StartOutcome::Cached(_) => panic!("expected a challenge, got cached keys"),
        };
        assert_eq!(ch.message, challenge);

        let keys = session.content_keys(license).await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, kid);
        assert_eq!(keys[0].key.as_slice(), &key);

        session.finish().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_advertised_cache_hit_skips_the_online_exchange() {
        let kid = [0xA1u8; 16];
        let key = [0x0Bu8; 16];
        let script = format!(
            r#"
            IFS= read -r check || exit 1
            echo '{{"version":1,"message":"check_ok","data":{{"api":"widevine","contract":1,"capabilities":["cache"]}}}}'
            IFS= read -r start || exit 2
            case "$start" in *'"message":"widevine_start"'*) ;; *) exit 3 ;; esac
            echo '{{"version":1,"message":"cached_keys","data":{{"keys":[{{"kid_b64":"{kid_b64}","key_b64":"{key_b64}"}}]}}}}'
            if IFS= read -r extra; then exit 4; fi
        "#,
            kid_b64 = b64(&kid),
            key_b64 = b64(&key),
        );
        let bridge = WidevineBridge::new(&script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        let keys = match session.widevine_start("ASIN1", b"pssh").await.unwrap() {
            StartOutcome::Cached(keys) => keys,
            StartOutcome::Challenge(_) => panic!("expected cached keys, got a challenge"),
        };
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, kid);
        session.finish().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unadvertised_cache_hit_is_rejected() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"widevine","contract":1,"capabilities":[]}}'
            IFS= read -r start || exit 2
            echo '{"version":1,"message":"cached_keys","data":{"keys":[]}}'
        "#;
        let bridge = WidevineBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        let err = session
            .widevine_start("ASIN1", b"pssh")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("unexpected response"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unsupported_contract_version_is_refused() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"widevine","contract":2,"capabilities":[]}}'
        "#;
        let bridge = WidevineBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        let err = session.check().await.unwrap_err().to_string();
        assert!(err.contains("unsupported protocol version"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_non_widevine_api_is_refused() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"fairplay","contract":1,"capabilities":[]}}'
        "#;
        let bridge = WidevineBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        let err = session.check().await.unwrap_err().to_string();
        assert!(err.contains("not a Widevine helper"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reported_error_surfaces_the_helper_text() {
        let script = r#"
            IFS= read -r check || exit 1
            echo '{"version":1,"message":"check_ok","data":{"api":"widevine","contract":1,"capabilities":[]}}'
            IFS= read -r start || exit 2
            echo '{"version":1,"message":"error","error_code":"provider_unavailable","error":"provider timed out"}'
        "#;
        let bridge = WidevineBridge::new(script).unwrap();
        let mut session = bridge.start().await.unwrap();
        session.check().await.unwrap();
        let err = session
            .widevine_start("ASIN1", b"pssh")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("provider timed out"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_that_cannot_start_is_pointed_at_the_config() {
        let bridge = WidevineBridge::new("audible-rs-no-such-helper-xyzzy").unwrap();
        let mut session = bridge.start().await.unwrap();
        let err = session.check().await.unwrap_err().to_string();
        assert!(err.contains("account widevine set --helper"), "{err}");
        assert!(err.contains("runnable command"), "{err}");
    }
}
