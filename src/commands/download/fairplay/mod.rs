//! The FairPlay download path (`audible download --fairplay`): license a title
//! through the account's configured external helper, then reuse the resumable
//! media transfer of the Widevine path. The licensing crypto is the helper's
//! and is not part of this crate.
//!
//! The content key and IV are a secret: held in `Zeroizing`, written 0600 in a
//! `.fpkey` sidecar next to the encrypted media, never logged. The licensed IV
//! is checked against the media before the download is published, so a file
//! that does not belong to the license is never kept.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use indicatif::MultiProgress;

use crate::api::client::Client;
use crate::config::ctx::Ctx;
use crate::downloader::cenc::{CencTransfer, stage, with_target_lock};
use crate::downloader::expiry::Expiry;
use crate::downloader::{DownloadOutcome, Quality, request_fairplay_ckc, request_fairplay_license};
use crate::naming::{artifact_suffix, join_relative, sidecar_path};
use crate::widevine::cenc;

use super::decrypt::Tool;
use bridge::{FairPlayBridge, StartOutcome};

pub(crate) mod bridge;
mod hls;

/// A FairPlay content key and IV are AES-128.
const KEY_LEN: usize = 16;

/// Loads the account's configured FairPlay licensing helper. Errors clearly
/// when none is configured.
pub(super) fn load_bridge(ctx: &Ctx) -> Result<FairPlayBridge> {
    let account = ctx.account()?;
    let command = account.fairplay_helper.as_deref().ok_or_else(|| {
        anyhow!(
            "no FairPlay licensing helper configured for this account — needed for \
             `audible download --fairplay`. Set one with `account fairplay set <COMMAND>`."
        )
    })?;
    FairPlayBridge::new(command)
}

/// Verifies a FairPlay helper command at `account fairplay set`: start it, run
/// the capability + version handshake, and close the session cleanly. Refuses a
/// command that does not answer as a FairPlay helper of a supported contract
/// version, so a misconfigured command is caught at set time rather than at the
/// first download. Nothing about the helper is stored beyond the command itself.
pub(crate) async fn check_helper(command: &str) -> Result<()> {
    let bridge = FairPlayBridge::new(command)?;
    let mut session = bridge.start().await?;
    session.check().await?;
    session.finish().await?;
    Ok(())
}

/// A stored FairPlay key: the content key and IV, plus the content id it was
/// licensed for. The content id is stable per codec/quality across
/// licenserequests, so it identifies the key the way a DASH key-id identifies a
/// Widevine key — a later run reuses the stored key when the content id still
/// matches, skipping the online key exchange.
pub(super) struct StoredKey {
    pub(super) key: zeroize::Zeroizing<Vec<u8>>,
    pub(super) iv: [u8; 16],
    pub(super) content_id: String,
}

/// Reads a `.fpkey` sidecar (`{ "key", "iv", "content_id" }`). Returns `None`
/// when it is absent or malformed — a key or IV that is not 16 bytes, or an
/// empty content id, counts as malformed and forces a fresh key exchange.
pub(super) fn read_fpkey(path: &Path) -> Option<StoredKey> {
    #[derive(serde::Deserialize)]
    struct Stored {
        key: String,
        iv: String,
        content_id: String,
    }
    let stored: Stored = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let key = zeroize::Zeroizing::new(hex::decode(&stored.key).ok()?);
    let iv: [u8; 16] = hex::decode(&stored.iv).ok()?.try_into().ok()?;
    if key.len() != KEY_LEN || stored.content_id.is_empty() {
        return None;
    }
    Some(StoredKey {
        key,
        iv,
        content_id: stored.content_id,
    })
}

/// Writes the content key, IV and content id to a `.fpkey` sidecar (0600),
/// atomically: a crash never leaves a torn sidecar, and replacing one never
/// exposes a half-written key.
fn write_fpkey(path: &Path, key: &[u8], iv: &[u8; 16], content_id: &str) -> Result<()> {
    let json = zeroize::Zeroizing::new(
        serde_json::json!({
            "key": hex::encode(key),
            "iv": hex::encode(iv),
            "content_id": content_id,
        })
        .to_string(),
    );
    crate::fsutil::persist_atomically(path, json.as_bytes(), Some(0o600))
        .with_context(|| format!("writing {}", path.display()))
}

/// Checks the licensed IV against the media at `file`: when the media declares
/// a constant IV it must be the licensed one, proving the file belongs to this
/// license. A media that carries per-sample IVs declares no constant IV; there
/// is nothing to compare and the decrypt reads the IVs from the file itself.
fn validate_iv(file: &Path, licensed_iv: &[u8; 16]) -> Result<()> {
    let constant_iv = cenc::file_track_constant_iv(file)
        .with_context(|| format!("reading {}", file.display()))?
        .with_context(|| format!("reading the audio track of {}", file.display()))?;
    match constant_iv {
        Some(iv) if &iv != licensed_iv => Err(anyhow!(
            "the downloaded audio declares a different IV than the license states — \
             nothing was replaced; re-run with --force"
        )),
        _ => Ok(()),
    }
}

/// A content-format label for naming when the grant states none (an edge case:
/// a granted title normally carries one).
fn fallback_format(spatial: bool, xhe: bool) -> String {
    if spatial {
        "EC3".to_owned()
    } else if xhe {
        "XHE".to_owned()
    } else {
        "AAC".to_owned()
    }
}

/// The full FairPlay audio path for one title: license → HLS walk → content
/// key (+ `.fpkey` sidecar) → encrypted CBCS download (resumable) → DB record,
/// and with `decrypt` a lossless `.m4b` in the same lock. Mirrors the Widevine
/// variant model: the encrypted media is `(audio, original)`, the playable file
/// `(audio, decrypted)`.
///
/// Returns the written `(kind, path)` pairs and the companion `pdf_url` the
/// grant carried (if any), so the caller's PDF target can fetch it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn download_audio_fairplay(
    ctx: &Ctx,
    client: &Client,
    marketplace: &str,
    asin: &str,
    quality: Quality,
    spatial: bool,
    xhe: bool,
    bridge: &FairPlayBridge,
    dir: &Path,
    base: &str,
    force: bool,
    no_db_write: bool,
    decrypt: Option<&Tool>,
    keep_source: bool,
    mp: Option<&MultiProgress>,
) -> Result<(Vec<(String, String)>, Option<String>)> {
    // 1. license -> grant (server certificate, HLS master URL, metadata).
    let grant = request_fairplay_license(client, marketplace, asin, quality, spatial, xhe).await?;
    let pdf_url = grant.pdf_url.clone();
    // The license and each signed URL have their own deadline: checked before
    // the HLS walk and before every media request.
    let expiry = Expiry::new(grant.expiration_date.as_deref());

    // 2. HLS walk -> the title's content id and the encrypted MP4 URL.
    let stream = hls::walk(&grant.master_url, &expiry).await?;

    // 3. destination (+ `.fpkey` sidecar next to the encrypted file).
    let format = grant
        .content_format
        .clone()
        .unwrap_or_else(|| fallback_format(spatial, xhe));
    let request_kind =
        super::request_kind::resolved(super::request_kind::Grant::Fairplay, xhe, quality);
    let enc_path = join_relative(
        dir,
        &format!("{base}{}", artifact_suffix("audio", &format, "fpcenc")),
    );
    let fpkey_path = sidecar_path(&enc_path).expect("a .fpcenc path always has a key-sidecar twin");

    // 4. key, download and record — all under one destination lock.
    let identity = grant.identity();
    let lock_dir = super::download_lock_dir(ctx);
    let written = with_target_lock(&lock_dir, &enc_path, || async {
        // Reuse the key a sidecar already holds for this content id — the
        // content id is stable per codec/quality, so a stored key still fits
        // and the online key exchange is skipped. Otherwise acquire it: build
        // the challenge for the content id + grant certificate, exchange it at
        // `drmlicense` for the reply, and open that into the content key + IV.
        let (key, iv, reused) = match read_fpkey(&fpkey_path) {
            Some(stored) if stored.content_id == stream.content_id => (stored.key, stored.iv, true),
            _ => {
                // The registered device identifies the request to the helper.
                let serial = client.device_serial().ok_or_else(|| {
                    anyhow!(
                        "{asin}: the account has no device serial — register it with \
                         `account login`"
                    )
                })?;
                // One helper session carries the whole exchange: the helper
                // keeps the per-title secrets in its own memory between messages.
                // The session opens with the capability + version handshake,
                // then asks the helper to begin. It answers either with an SPC to
                // take online for the CKC — fetched here and opened on the same
                // live session — or, when it advertised a cache and already holds
                // this title's key, with the key itself, which skips the online
                // exchange. Either way the session is closed cleanly, and the key
                // is written to the sidecar below so the next run needs no helper.
                let mut session = bridge.start().await?;
                session.check().await?;
                let fpkey = match session
                    .fairplay_start(serial, &stream.content_id, &grant.certificate, asin)
                    .await?
                {
                    StartOutcome::Cached(fpkey) => {
                        session.finish().await?;
                        fpkey
                    }
                    StartOutcome::Challenge(challenge) => {
                        let reply = request_fairplay_ckc(
                            client,
                            marketplace,
                            asin,
                            &challenge.message,
                            grant.license_id.as_deref(),
                        )
                        .await?;
                        let fpkey = session.content_key(&reply, &stream.content_id).await?;
                        session.finish().await?;
                        fpkey
                    }
                };
                (fpkey.key, fpkey.iv, false)
            }
        };
        if key.len() != KEY_LEN {
            return Err(anyhow!("the FairPlay content key has an unexpected length"));
        }

        // A complete file already at the destination is only kept when its
        // constant IV is the licensed one; a re-encode is replaced.
        let stale_destination = enc_path.is_file() && {
            let on_disk = cenc::file_track_constant_iv(&enc_path)
                .ok()
                .and_then(Result::ok)
                .flatten();
            matches!(on_disk, Some(existing) if existing != iv)
        };
        let staged = stage(&CencTransfer {
            url: &stream.mp4_url,
            dest: &enc_path,
            replace: force || stale_destination,
            progress: mp,
            // The media is an fMP4 regardless of codec → audio/mp4.
            expected_content_type: &["audio/mp4", "video/mp4"],
            identity: identity.as_ref(),
            expiry: &expiry,
        })
        .await?;

        // The file decides: its constant IV (when it has one) must be the
        // licensed one, or the `.part` is not published.
        validate_iv(staged.path(), &iv)?;

        let outcome = staged.outcome();
        if matches!(outcome, DownloadOutcome::AlreadyComplete) {
            eprintln!("{} already complete", enc_path.display());
        }
        let enc_dest = staged
            .publish()
            .with_context(|| format!("moving the download to {}", enc_path.display()))?;
        // The sidecar already on disk (the reuse case) is already correct.
        if !reused {
            write_fpkey(&fpkey_path, &key, &iv, &stream.content_id)?;
        }
        let size = std::fs::metadata(&enc_dest).ok().map(|meta| meta.len());
        super::item::record_download(
            ctx,
            marketplace,
            asin,
            None,
            "audio",
            &format,
            "original",
            &request_kind,
            &enc_dest,
            size,
            no_db_write,
        )
        .await?;

        let mut written = vec![("audio".to_string(), enc_dest.display().to_string())];
        // --decrypt: turn the encrypted original into a playable `.m4b` with the
        // key already in hand, in this same lock (mirrors the Widevine path).
        if let Some(tool) = decrypt {
            let (out, source_removed) = decrypt_to_m4b(
                ctx,
                marketplace,
                tool,
                asin,
                &enc_dest,
                &fpkey_path,
                &key,
                &format,
                &request_kind,
                keep_source,
                no_db_write,
            )
            .await?;
            // A removed source leaves only the playable file in the summary.
            if source_removed {
                written.clear();
            }
            written.push(("decrypted".to_string(), out.display().to_string()));
        }
        Ok::<_, anyhow::Error>(written)
    })
    .await?;

    Ok((written, pdf_url))
}

/// Decrypts a FairPlay `.fpcenc` to a lossless `.m4b` and settles it: records
/// the playable file, and (unless `keep_source`) removes the encrypted source
/// with its key sidecar and drops the now-obsolete original record. The key id
/// comes from the media (aaxclean-cli wants it); ffmpeg reads the scheme and
/// IVs from the file. Returns the output path and whether the source was
/// removed.
#[allow(clippy::too_many_arguments)]
async fn decrypt_to_m4b(
    ctx: &Ctx,
    marketplace: &str,
    tool: &Tool,
    asin: &str,
    enc: &Path,
    fpkey_path: &Path,
    key: &[u8],
    format: &str,
    request_kind: &str,
    keep_source: bool,
    no_db_write: bool,
) -> Result<(PathBuf, bool)> {
    let kid = cenc::file_track_kid(enc)
        .with_context(|| format!("reading {}", enc.display()))?
        .with_context(|| format!("reading the audio track of {}", enc.display()))?;
    let out = enc.with_extension("m4b");
    eprintln!("decrypting {} with {} …", enc.display(), tool.label());
    super::decrypt::run_cenc(
        tool,
        enc,
        &hex::encode(kid),
        &hex::encode(key),
        &out,
        format,
    )
    .await
    .with_context(|| format!("decrypting {}", enc.display()))?;
    let source_removed = super::decrypt::settle_decrypted(&super::decrypt::Decrypted {
        ctx,
        marketplace,
        asin,
        source: enc,
        sidecar: fpkey_path,
        out: &out,
        format,
        request_kind,
        keep_source,
        no_db_write,
    })
    .await?;
    Ok((out, source_removed))
}

/// `--decrypt` for a recorded FairPlay original this run did not download: the
/// `.fpcenc` and its `.fpkey` sidecar are on disk, so it is decrypted locally —
/// no grant, no license, no helper. Skips when this format is already
/// decrypted (unless forced), and leaves a file that lost its recorded size
/// alone (decrypting a shortened book would record it as the whole one).
///
/// Returns what [`super::decrypt::decrypt_item`] returns.
#[allow(clippy::too_many_arguments)]
pub(super) async fn decrypt_recorded(
    ctx: &Ctx,
    marketplace: &str,
    tool: &Tool,
    asin: &str,
    enc: &Path,
    lock_dir: &Path,
    format: &str,
    request_kind: &str,
    recorded_size: Option<u64>,
    keep_source: bool,
    force: bool,
    no_db_write: bool,
) -> Result<Option<((String, String), bool)>> {
    let Some(fpkey_path) = sidecar_path(enc) else {
        return Ok(None);
    };
    with_target_lock(lock_dir, enc, || async {
        if !force
            && !no_db_write
            && super::decrypt::decrypted_recorded(ctx, marketplace, asin, format).await?
        {
            eprintln!("{asin}: skipping decrypt — {format} already decrypted (use --force)");
            return Ok(None);
        }
        let Some(stored) = read_fpkey(&fpkey_path) else {
            let state = if fpkey_path.exists() {
                "is damaged"
            } else {
                "is missing"
            };
            eprintln!(
                "{asin}: cannot decrypt {} — the key sidecar at {} {state} \
                 (re-fetch with `audible download --fairplay --force`)",
                enc.display(),
                fpkey_path.display()
            );
            return Ok(None);
        };
        let on_disk = std::fs::metadata(enc).ok().map(|meta| meta.len());
        if let (Some(recorded), Some(on_disk)) = (recorded_size, on_disk)
            && recorded != on_disk
        {
            eprintln!(
                "{asin}: cannot decrypt {} — it has {on_disk} bytes, the download was \
                 recorded with {recorded}; download the title again with --force",
                enc.display()
            );
            return Ok(None);
        }
        let (out, source_removed) = decrypt_to_m4b(
            ctx,
            marketplace,
            tool,
            asin,
            enc,
            &fpkey_path,
            &stored.key,
            format,
            request_kind,
            keep_source,
            no_db_write,
        )
        .await?;
        Ok(Some((
            ("decrypted".to_owned(), out.display().to_string()),
            source_removed,
        )))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A spatial file's format label may vary. Use the actual EC-3 sample
    /// entry to select the MP4 muxer while retaining the `.m4b` filename.
    #[cfg(unix)]
    #[tokio::test]
    async fn ec3_m4b_with_unrecognized_format_uses_mp4_muxer() {
        use cenc::fixtures::{audio_entry_with_original_format, init_segment, trak};
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::with_dir(dir.path().to_path_buf(), Default::default()).unwrap();
        let enc = dir.path().join("Book.fpcenc");
        let fpkey_path = dir.path().join("Book.fpkey");
        let file = init_segment(&[trak(b"soun", &[audio_entry_with_original_format(b"ec-3")])]);
        std::fs::write(&enc, file).unwrap();
        let script = dir.path().join("fake-ffmpeg");
        std::fs::write(
            &script,
            r#"#!/bin/sh
previous=
muxer=default
for arg; do
    if [ "$previous" = "-f" ] && [ "$arg" = "mp4" ]; then muxer=mp4; fi
    previous="$arg"
    last="$arg"
done
case "$last" in *.decrypting.m4b) ;; *) exit 1 ;; esac
printf '%s' "$muxer" > "$last"
"#,
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (out, removed) = decrypt_to_m4b(
            &ctx,
            "us",
            &Tool::Ffmpeg(script),
            "B0EXAMPLE1",
            &enc,
            &fpkey_path,
            &[0u8; 16],
            "ATMOS_UNKNOWN",
            "fairplay-spatial",
            true,
            true,
        )
        .await
        .unwrap();
        assert_eq!(out, enc.with_extension("m4b"));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "mp4");
        assert!(!removed);
        assert!(enc.exists());
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn fpkey_sidecar_roundtrips_key_iv_and_content_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Book.fpkey");
        let key = [0x0B; 16];
        let iv = [0x5A; 16];
        let content_id = "a89847ec-cf1b-4d2c-a686-434954f7ed3c";
        write_fpkey(&path, &key, &iv, content_id).unwrap();
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
        // Private hex JSON, content id included.
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(json["key"], hex::encode(key));
        assert_eq!(json["iv"], hex::encode(iv));
        assert_eq!(json["content_id"], content_id);
        // Reads back identically.
        let stored = read_fpkey(&path).unwrap();
        assert_eq!(&*stored.key, &key);
        assert_eq!(stored.iv, iv);
        assert_eq!(stored.content_id, content_id);
    }

    #[test]
    fn read_fpkey_rejects_a_malformed_or_incomplete_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Book.fpkey");
        // No content id → cannot be matched against a walk, so it is unusable.
        std::fs::write(
            &path,
            serde_json::json!({ "key": hex::encode([1u8; 16]), "iv": hex::encode([2u8; 16]) })
                .to_string(),
        )
        .unwrap();
        assert!(read_fpkey(&path).is_none());
        // A key that is not 16 bytes.
        std::fs::write(
            &path,
            serde_json::json!({
                "key": hex::encode([1u8; 8]),
                "iv": hex::encode([2u8; 16]),
                "content_id": "x",
            })
            .to_string(),
        )
        .unwrap();
        assert!(read_fpkey(&path).is_none());
        // Absent file.
        assert!(read_fpkey(&dir.path().join("none.fpkey")).is_none());
    }

    #[test]
    fn validate_iv_matches_the_constant_iv() {
        let dir = tempfile::tempdir().unwrap();
        let kid = [0xA1; 16];
        let iv = [0x5A; 16];
        let path = dir.path().join("Book.fpcenc");
        let file = cenc::fixtures::init_segment(&[cenc::fixtures::trak(
            b"soun",
            &[cenc::fixtures::enca_cbcs(kid, iv)],
        )]);
        std::fs::write(&path, &file).unwrap();

        // The licensed IV equals the media's constant IV.
        assert!(validate_iv(&path, &iv).is_ok());
        // A different licensed IV is rejected.
        let other = [0x5B; 16];
        let error = validate_iv(&path, &other).unwrap_err();
        assert!(error.to_string().contains("different IV"), "{error}");
    }

    #[test]
    fn validate_iv_accepts_per_sample_iv_media() {
        let dir = tempfile::tempdir().unwrap();
        let kid = [0xA1; 16];
        let path = dir.path().join("Book.fpcenc");
        // `cenc_file` builds a per-sample-IV (non-constant) track → no IV to
        // compare, so any licensed IV passes.
        std::fs::write(&path, cenc::fixtures::cenc_file(kid, 32)).unwrap();
        assert!(validate_iv(&path, &[0x00; 16]).is_ok());
    }
}
