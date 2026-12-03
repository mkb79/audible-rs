//! The FairPlay download path (`audible download --fairplay`): license a title
//! through the account's configured external helper, then reuse the resumable
//! media transfer of the Widevine path. The licensing crypto is the helper's
//! and is not part of this crate.
//!
//! The content key and IV are a secret: held in `Zeroizing`, written 0600 in a
//! `.fpkey` sidecar next to the encrypted media, never logged. The licensed IV
//! is checked against the media before the download is published, so a file
//! that does not belong to the license is never kept.

use std::path::Path;

use anyhow::{Context as _, Result, anyhow};
use indicatif::MultiProgress;

use crate::api::client::Client;
use crate::config::ctx::Ctx;
use crate::downloader::cenc::{CencTransfer, stage, with_target_lock};
use crate::downloader::expiry::Expiry;
use crate::downloader::{
    DownloadOutcome, Quality, request_fairplay_ckc, request_fairplay_license,
};
use crate::naming::{artifact_suffix, join_relative, sidecar_path};
use crate::widevine::cenc;

use bridge::FairPlayBridge;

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
/// key (+ `.fpkey` sidecar) → encrypted CBCS download (resumable) → DB record.
/// Mirrors the Widevine variant model: the encrypted media is
/// `(audio, original)`. The lossless decrypt is a separate step.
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
    let fpkey_path =
        sidecar_path(&enc_path).expect("a .fpcenc path always has a key-sidecar twin");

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
            Some(stored) if stored.content_id == stream.content_id => {
                (stored.key, stored.iv, true)
            }
            _ => {
                // The registered device identifies the request to the helper.
                let serial = client.device_serial().ok_or_else(|| {
                    anyhow!(
                        "{asin}: the account has no device serial — register it with \
                         `account login`"
                    )
                })?;
                let challenge = bridge
                    .challenge(serial, &stream.content_id, &grant.certificate)
                    .await?;
                let reply = request_fairplay_ckc(
                    client,
                    marketplace,
                    asin,
                    &challenge.message,
                    grant.license_id.as_deref(),
                )
                .await?;
                let fpkey = bridge.content_key(&challenge, &reply).await?;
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
        Ok::<_, anyhow::Error>(vec![("audio".to_string(), enc_dest.display().to_string())])
    })
    .await?;

    Ok((written, pdf_url))
}

#[cfg(test)]
mod tests {
    use super::*;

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
