//! Widevine glue for `download` (AUD-56c): obtain the content key — via
//! `drmlicense` and the native Widevine client — and cache it in a `.wvkey`
//! sidecar next to the CENC file (the Widevine counterpart of the aaxc
//! `.voucher`), so resume and re-decrypt need no fresh `drmlicense`.
//!
//! The content key is a secret: held in `Zeroizing`, written 0600, never logged.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use indicatif::MultiProgress;

use super::decrypt::Tool;
use crate::api::client::Client;
use crate::config::ctx::Ctx;
use crate::downloader::{
    DownloadOutcome, Quality, WidevineGrant, download_cenc_to_file, request_drmlicense,
    request_widevine_license,
};
use crate::naming::join_relative;
use crate::widevine::{Cdm, ContentKey, Device, WidevineStream, cenc, mpd};

/// Loads the account's configured Widevine CDM. Returns the client plus the
/// device's Widevine security level (1 = L1 hardware; 3 = software/L3) — used
/// to gate Atmos, which the server only licenses to L1. Errors clearly if no
/// CDM is configured for the account.
pub(super) fn load_cdm(ctx: &Ctx) -> Result<(Cdm, u8)> {
    let account = ctx.account()?;
    let configured = account.widevine_cdm.as_ref().ok_or_else(|| {
        anyhow!(
            "no Widevine CDM configured for this account — needed for streaming-only \
             (Widevine) titles. Add one with `account widevine fetch <URL>` or \
             `account widevine set <PATH>`."
        )
    })?;
    let path = if configured.is_absolute() {
        configured.clone()
    } else {
        ctx.config_dir().join(configured)
    };
    let bytes = std::fs::read(&path).with_context(|| format!("reading CDM {}", path.display()))?;
    let device =
        Device::from_wvd(&bytes).with_context(|| format!("parsing CDM {}", path.display()))?;
    let security_level = device.security_level();
    let cdm = Cdm::from_device(&device)?;
    Ok((cdm, security_level))
}

/// A CENC content key is AES-128.
const CONTENT_KEY_LEN: usize = 16;

/// Requests the license for a title and returns **all** its CONTENT keys:
/// build the challenge from the PSSH, call `drmlicense`, parse the reply.
/// A license can hold more keys than the audio uses — [`select_key`] picks.
pub(super) async fn license_keys(
    client: &Client,
    country_code: &str,
    asin: &str,
    cdm: &Cdm,
    pssh_init_data: &[u8],
) -> Result<Vec<ContentKey>> {
    let challenge = cdm.challenge(pssh_init_data, true)?;
    let license = request_drmlicense(client, country_code, asin, &challenge.message).await?;
    Ok(cdm.parse_license(&challenge, &license)?)
}

/// Picks the license key the audio track is encrypted with. AAC-LC licenses
/// carry two CONTENT keys and the track uses the second, so the position in
/// the license says nothing — only the key id does.
fn select_key(keys: Vec<ContentKey>, track_kid: &[u8; 16]) -> Result<ContentKey> {
    let offered = keys.len();
    let mut matching = keys.into_iter().filter(|key| &key.kid == track_kid);
    let key = matching.next().ok_or_else(|| {
        anyhow!(
            "the license holds no key for the audio track's key id \
             ({offered} content key(s) offered)"
        )
    })?;
    if matching.any(|other| *other.key != *key.key) {
        return Err(anyhow!(
            "the license holds two different keys for the audio track's key id"
        ));
    }
    if key.key.len() != CONTENT_KEY_LEN {
        return Err(anyhow!(
            "the license key for the audio track has an unexpected length"
        ));
    }
    Ok(key)
}

/// Reads a `.wvkey` sidecar (`{ "kid", "key" }` hex). `None` if absent or
/// invalid — a key id or key that is not 16 bytes counts as invalid.
pub(super) fn read_wvkey(path: &Path) -> Option<ContentKey> {
    #[derive(serde::Deserialize)]
    struct KidKey {
        kid: String,
        key: String,
    }
    let parsed: KidKey = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let kid: [u8; 16] = hex::decode(&parsed.kid).ok()?.try_into().ok()?;
    let key = zeroize::Zeroizing::new(hex::decode(&parsed.key).ok()?);
    (key.len() == CONTENT_KEY_LEN).then_some(ContentKey { kid, key })
}

/// Writes the content key to a `.wvkey` sidecar (0600), atomically: a
/// crash never leaves a torn sidecar, and replacing a wrong one never
/// exposes a half-written key.
pub(super) fn write_wvkey(path: &Path, key: &ContentKey) -> Result<()> {
    let json = zeroize::Zeroizing::new(
        serde_json::json!({
            "kid": hex::encode(key.kid),
            "key": hex::encode(&*key.key),
        })
        .to_string(),
    );
    crate::fsutil::persist_atomically(path, json.as_bytes(), Some(0o600))
        .with_context(|| format!("writing {}", path.display()))
}

/// The key id of the audio track at `content_url`, read from a bounded
/// request for the head of the file (the init segment comes first). Used
/// when the MPD states no key id.
async fn remote_track_kid(content_url: &str) -> Result<[u8; 16]> {
    let limit = cenc::INIT_READ_LIMIT;
    // The signed token is a path segment of the URL — strip it from errors.
    let mut response = crate::downloader::plain_http_client()?
        .get(content_url)
        .header(
            reqwest::header::USER_AGENT,
            crate::downloader::CENC_USER_AGENT,
        )
        .header(reqwest::header::RANGE, format!("bytes=0-{}", limit - 1))
        .send()
        .await
        .map_err(reqwest::Error::without_url)?
        .error_for_status()
        .map_err(reqwest::Error::without_url)?;
    let mut head = Vec::new();
    while (head.len() as u64) < limit {
        match response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            Some(chunk) => head.extend_from_slice(&chunk),
            None => break,
        }
    }
    head.truncate(limit as usize);
    cenc::track_kid(&head).context("reading the audio track's key id from the content file")
}

/// Steps 2 and 3 of the Widevine path: settle the content key for the audio
/// track, download the CENC file, and make sure the key that is returned
/// (and stored in the `.wvkey` sidecar) is the one the **file on disk** is
/// encrypted with. Returns the download outcome, the file and its key.
///
/// The sidecar is checked before every use — also under `--force`: a valid
/// one for the track's key id is reused (no `drmlicense` call); a missing,
/// damaged or wrong one is replaced by the matching license key. A fresh
/// key stays in memory until the file on disk has been checked against it:
/// the sidecar is never written for a file it does not fit, and a failed
/// transfer never orphans a working file/key pair.
///
/// `fetch_license_keys` is called at most once, and only when the sidecar
/// cannot serve the track.
#[allow(clippy::too_many_arguments)]
async fn download_cenc_with_key<F, Fut>(
    stream: &WidevineStream,
    enc_path: &Path,
    wvkey_path: &Path,
    content_size: Option<u64>,
    version_tag: Option<&str>,
    force: bool,
    mp: Option<&MultiProgress>,
    fetch_license_keys: F,
) -> Result<(DownloadOutcome, PathBuf, ContentKey)>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<ContentKey>>>,
{
    let track_kid = match stream.default_kid {
        Some(kid) => kid,
        None => remote_track_kid(&stream.content_url).await?,
    };
    let sidecar = read_wvkey(wvkey_path);
    // The key id of a file already at the destination (None: no file, or
    // not a readable CENC file — the download decides what happens to it).
    let local_kid = cenc::file_track_kid(enc_path).ok().and_then(|kid| kid.ok());

    let (key, previous, pending_write) = match sidecar {
        Some(sidecar) if sidecar.kid == track_kid => (sidecar, None, false),
        sidecar => {
            let key = select_key(fetch_license_keys().await?, &track_kid)?;
            // A sidecar that fits the local file stays usable for it.
            let previous = sidecar.filter(|sidecar| local_kid == Some(sidecar.kid));
            (key, previous, true)
        }
    };

    // The CENC media is an fMP4 regardless of codec (AAC-LC, xHE, or a
    // future Atmos) → audio/mp4.
    let (outcome, enc_dest) = download_cenc_to_file(
        &stream.content_url,
        enc_path,
        content_size,
        force,
        mp,
        &["audio/mp4", "video/mp4"],
        // Gate a resumed CENC partial on the grant's content version (A9).
        version_tag,
    )
    .await?;

    // The file decides: its track key id must be the key's.
    let file_kid = cenc::file_track_kid(&enc_dest)
        .with_context(|| format!("reading {}", enc_dest.display()))?
        .with_context(|| format!("reading the audio track of {}", enc_dest.display()))?;
    let key = if file_kid == key.kid {
        if pending_write {
            write_wvkey(wvkey_path, &key)?;
        }
        key
    } else if let Some(previous) = previous.filter(|previous| {
        // Only for a file the download left untouched — never for bytes
        // that were transferred in this run.
        matches!(outcome, DownloadOutcome::AlreadyComplete) && previous.kid == file_kid
    }) {
        // The download kept the existing file, and its sidecar still fits.
        previous
    } else {
        return Err(anyhow!(
            "{} is encrypted with a different key id than the current license \
             states for this title — re-run with --force to replace the file",
            enc_dest.display()
        ));
    };
    Ok((outcome, enc_dest, key))
}

/// The full Widevine audio path for one title: license → MPD → content key
/// (+ `.wvkey` sidecar) → CENC download (resumeable) → optional lossless decrypt
/// (`--decrypt`) → DB records. Mirrors the aaxc variant model: the encrypted
/// CENC is `(audio, original)` and the decrypted file `(audio, decrypted)`.
///
/// Returns the written `(kind, path)` pairs and the companion `pdf_url` the
/// grant carried (if any), so the caller's PDF target can fetch it — a
/// Widevine-only title has no aaxc license to source the URL from.
#[allow(clippy::too_many_arguments)]
pub(super) async fn download_audio_widevine(
    ctx: &Ctx,
    client: &Client,
    marketplace: &str,
    asin: &str,
    quality: Quality,
    spatial: bool,
    xhe: bool,
    cdm: &Cdm,
    security_level: u8,
    dir: &Path,
    base: &str,
    force: bool,
    no_db_write: bool,
    decrypt: Option<&Tool>,
    keep_source: bool,
    mp: Option<&MultiProgress>,
) -> Result<(Vec<(String, String)>, Option<String>)> {
    // Atmos needs Widevine L1; an L3 CDM is denied ec+3/ac-4 at drmlicense.
    let spatial = if spatial && security_level != 1 {
        eprintln!(
            "{asin}: Dolby Atmos needs a Widevine L1 device (this CDM is L{security_level}); \
             downloading stereo instead"
        );
        false
    } else {
        spatial
    };

    // 1. license -> grant. A Mpeg fallback (podcast / no Widevine asset, e.g.
    // `--widevine` forced on a podcast) is a plain MP3 — download it directly.
    let license = match request_widevine_license(client, marketplace, asin, quality, spatial, xhe)
        .await?
    {
        WidevineGrant::Widevine(license) => license,
        WidevineGrant::Mpeg(mpeg) => {
            eprintln!("{asin}: no Widevine asset — downloading the plain MP3");
            let dest = join_relative(
                dir,
                &format!(
                    "{base}{}",
                    crate::naming::artifact_suffix("audio", &mpeg.content_format, "mp3")
                ),
            );
            let (_, dest) = download_cenc_to_file(
                &mpeg.offline_url,
                &dest,
                mpeg.content_size,
                force,
                mp,
                &["audio/mpeg"],
                // The Mpeg fallback grant carries no content_reference
                // version; its size guard covers a re-issue.
                None,
            )
            .await?;
            let size = std::fs::metadata(&dest).ok().map(|meta| meta.len());
            let rk = super::request_kind::resolved(super::request_kind::Grant::Mpeg, xhe, quality);
            super::item::record_download(
                ctx,
                marketplace,
                asin,
                None,
                "audio",
                &mpeg.content_format,
                "original",
                &rk,
                &dest,
                size,
                no_db_write,
            )
            .await?;
            // A Mpeg fallback (podcast / asset-less title) has no companion PDF.
            return Ok((
                vec![("audio".to_string(), dest.display().to_string())],
                None,
            ));
        }
    };
    let pdf_url = license.pdf_url.clone();
    let mpd_xml = fetch_text(&license.mpd_url).await?;
    let stream = mpd::parse(&mpd_xml, &license.mpd_url)?;
    let format = stream.content_format.clone();
    // Intent key for the format-aware skip/reuse (AUD-93). A Widevine grant
    // keys by the requested codec/quality (even if the server downgraded xHE).
    let request_kind =
        super::request_kind::resolved(super::request_kind::Grant::Widevine, xhe, quality);

    // 2. content key (+ `.wvkey` sidecar next to the encrypted file).
    let enc_path = join_relative(
        dir,
        &format!(
            "{base}{}",
            crate::naming::artifact_suffix("audio", &format, "cenc")
        ),
    );
    // The key-sidecar location comes from the shared extension map
    // (AUD-99) — the same rule reorganize/orphans/remove follow.
    let wvkey_path =
        crate::naming::sidecar_path(&enc_path).expect("a .cenc path always has a key-sidecar twin");
    // 3. download the CENC file (ranged, resumeable) and settle its key.
    let (outcome, enc_dest, key) = download_cenc_with_key(
        &stream,
        &enc_path,
        &wvkey_path,
        license.content_size,
        license.version_tag().as_deref(),
        force,
        mp,
        || license_keys(client, marketplace, asin, cdm, &stream.pssh_init_data),
    )
    .await?;
    if matches!(outcome, DownloadOutcome::AlreadyComplete) {
        eprintln!("{} already complete", enc_dest.display());
    }
    let enc_size = std::fs::metadata(&enc_dest).ok().map(|meta| meta.len());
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
        enc_size,
        no_db_write,
    )
    .await?;
    let mut written = vec![("audio".to_string(), enc_dest.display().to_string())];

    // 4. optional lossless decrypt (only with --decrypt).
    if let Some(tool) = decrypt {
        if !force
            && !no_db_write
            && super::decrypt::decrypted_recorded(ctx, marketplace, asin, &format).await?
        {
            eprintln!("{asin}: skipping decrypt — {format} already decrypted (use --force)");
            return Ok((written, pdf_url));
        }
        let out = join_relative(
            dir,
            &format!(
                "{base}{}",
                crate::naming::artifact_suffix("audio", &format, decrypted_ext(&stream.codec))
            ),
        );
        let kid = hex::encode(key.kid);
        let key_hex = hex::encode(&*key.key);
        eprintln!("decrypting {} with {} …", enc_dest.display(), tool.label());
        super::decrypt::run_cenc(tool, &enc_dest, &kid, &key_hex, &out)
            .await
            .with_context(|| format!("decrypting {}", enc_dest.display()))?;
        let out_size = std::fs::metadata(&out).ok().map(|meta| meta.len());
        super::item::record_download(
            ctx,
            marketplace,
            asin,
            None,
            "audio",
            &format,
            "decrypted",
            &request_kind,
            &out,
            out_size,
            no_db_write,
        )
        .await?;

        // `--remove-source` drops the encrypted CENC (+ key) and its record.
        if !keep_source {
            let _ = tokio::fs::remove_file(&enc_dest).await;
            let _ = tokio::fs::remove_file(&wvkey_path).await;
            super::decrypt::drop_original_record(ctx, marketplace, asin, &format, no_db_write)
                .await?;
            written.clear();
        }
        // The m4b is the decrypted artifact — same label as the aaxc
        // path, so the batch summary's `decrypted` counter moves and the
        // table does not show two `audio` rows with --keep-source. (The
        // DB row already said `variant = decrypted`.)
        written.push(("decrypted".into(), out.display().to_string()));
    }
    Ok((written, pdf_url))
}

/// The playable-file extension for a CENC codec: AAC-family → `.m4b` (the
/// audiobook convention); the Dolby codecs (unreachable without L1) → `.mp4`.
fn decrypted_ext(codec: &str) -> &'static str {
    if codec.starts_with("mp4a") {
        "m4b"
    } else {
        "mp4"
    }
}

/// Fetches a signed MPD/text URL with the player UA (no auth, no compression —
/// the signed CloudFront URL is picky, like the CENC content host). Shares the
/// timeout'd, uncompressed client with the CENC download (AUD-98).
async fn fetch_text(url: &str) -> Result<String> {
    // The signed token is a path segment of `url`, and `reqwest::Error`
    // prints its URL — strip it from every error before it can reach the
    // user-facing error chain.
    let text = crate::downloader::plain_http_client()?
        .get(url)
        .header(
            reqwest::header::USER_AGENT,
            crate::downloader::CENC_USER_AGENT,
        )
        .send()
        .await
        .map_err(reqwest::Error::without_url)?
        .error_for_status()
        .map_err(reqwest::Error::without_url)?
        .text()
        .await
        .map_err(reqwest::Error::without_url)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic signed URL path token of the observed shape: a 36-char
    /// prefix followed by a JWT, all in one path segment.
    fn path_token() -> String {
        format!(
            "{}.eyJhbGciOiJ4In0.eyJleHAiOjF9.c2lnbmF0dXJl",
            "a".repeat(36)
        )
    }

    #[tokio::test]
    async fn fetch_text_errors_never_carry_the_signed_url() {
        let token = path_token();

        // HTTP error status.
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let error = fetch_text(&format!("{}/{token}/book.mpd?ss_sec=20", server.uri()))
            .await
            .unwrap_err();
        let chain = format!("{error:#} / {error:?}");
        assert!(chain.contains("403"), "{chain}");
        assert!(!chain.contains(&token), "{chain}");
        assert!(!chain.contains("ss_sec"), "{chain}");

        // Transport error: a port nothing listens on.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let error = fetch_text(&format!("http://{addr}/{token}/book.mpd?ss_sec=20"))
            .await
            .unwrap_err();
        let chain = format!("{error:#} / {error:?}");
        assert!(chain.contains("error sending request"), "{chain}");
        assert!(!chain.contains(&token), "{chain}");
        assert!(!chain.contains("ss_sec"), "{chain}");
    }

    const KID_A: [u8; 16] = [0xA1; 16];
    const KID_B: [u8; 16] = [0xB2; 16];

    /// A synthetic content key: the key bytes repeat `fill`.
    fn key(kid: [u8; 16], fill: u8) -> ContentKey {
        ContentKey {
            kid,
            key: zeroize::Zeroizing::new(vec![fill; 16]),
        }
    }

    /// The license of an AAC-LC title: two CONTENT keys, the audio track's
    /// (`KID_B`) in **second** place.
    fn two_key_license() -> Vec<ContentKey> {
        vec![key(KID_A, 0x0A), key(KID_B, 0x0B)]
    }

    /// One download scenario: a temp dir, the planned paths and a server
    /// that answers every media request with one complete response.
    struct Scenario {
        _dir: tempfile::TempDir,
        server: wiremock::MockServer,
        enc_path: PathBuf,
        wvkey_path: PathBuf,
        media: Vec<u8>,
        license_calls: std::sync::atomic::AtomicUsize,
    }

    impl Scenario {
        /// `served_kid` is the key id of the file the server hands out.
        async fn new(served_kid: [u8; 16]) -> Self {
            let media = cenc::fixtures::cenc_file(served_kid, 64);
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .respond_with(
                    wiremock::ResponseTemplate::new(206)
                        .insert_header("Content-Type", "audio/mp4")
                        .insert_header(
                            "Content-Range",
                            format!("bytes 0-{}/{}", media.len() - 1, media.len()).as_str(),
                        )
                        .set_body_bytes(media.clone()),
                )
                .mount(&server)
                .await;
            let dir = tempfile::tempdir().unwrap();
            let enc_path = dir.path().join("Book.AAC_44_128.cenc");
            let wvkey_path = dir.path().join("Book.AAC_44_128.wvkey");
            Self {
                _dir: dir,
                server,
                enc_path,
                wvkey_path,
                media,
                license_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn stream(&self, default_kid: Option<[u8; 16]>) -> WidevineStream {
            WidevineStream {
                pssh_init_data: Vec::new(),
                content_url: format!("{}/book.mp4", self.server.uri()),
                content_format: "AAC_44_128".into(),
                codec: "mp4a.40.2".into(),
                default_kid,
            }
        }

        /// Runs the download with `license` as what `drmlicense` would return.
        async fn run(
            &self,
            default_kid: Option<[u8; 16]>,
            force: bool,
            license: Vec<ContentKey>,
        ) -> Result<(DownloadOutcome, PathBuf, ContentKey)> {
            download_cenc_with_key(
                &self.stream(default_kid),
                &self.enc_path,
                &self.wvkey_path,
                Some(self.media.len() as u64),
                Some("acr:1"),
                force,
                None,
                || async {
                    self.license_calls
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(license)
                },
            )
            .await
        }

        fn license_calls(&self) -> usize {
            self.license_calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        async fn media_requests(&self) -> usize {
            self.server.received_requests().await.unwrap().len()
        }

        /// No temp file of the atomic sidecar writer is left behind.
        fn assert_no_tmp_files(&self) {
            for entry in std::fs::read_dir(self._dir.path()).unwrap() {
                let name = entry.unwrap().file_name();
                let name = name.to_string_lossy();
                assert!(crate::fsutil::tmp_name_target(&name).is_none(), "{name}");
            }
        }
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn select_key_goes_by_key_id_not_position() {
        let chosen = select_key(two_key_license(), &KID_B).unwrap();
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        let chosen = select_key(two_key_license(), &KID_A).unwrap();
        assert_eq!((chosen.kid, chosen.key[0]), (KID_A, 0x0A));

        // No key for the track.
        let error = select_key(vec![key(KID_A, 1)], &KID_B).err().unwrap();
        assert!(error.to_string().contains("no key for the audio track"));
        assert!(select_key(Vec::new(), &KID_B).is_err());
        // The same key listed twice is fine; two different ones are not.
        assert!(select_key(vec![key(KID_B, 1), key(KID_B, 1)], &KID_B).is_ok());
        assert!(select_key(vec![key(KID_B, 1), key(KID_B, 2)], &KID_B).is_err());
        // A key that is not AES-128.
        let mut short = key(KID_B, 1);
        short.key.truncate(15);
        assert!(select_key(vec![short], &KID_B).is_err());
    }

    #[test]
    fn wvkey_roundtrip_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Book.wvkey");
        write_wvkey(&path, &key(KID_B, 0x0B)).unwrap();
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
        let read = read_wvkey(&path).unwrap();
        assert_eq!((read.kid, read.key.to_vec()), (KID_B, vec![0x0B; 16]));

        let kid = hex::encode(KID_B);
        for bad in [
            "not json".to_string(),
            format!(r#"{{"kid":"{kid}","key":"{}"}}"#, "0b".repeat(15)),
            format!(r#"{{"kid":"{kid}","key":"{}"}}"#, "0b".repeat(17)),
            format!(
                r#"{{"kid":"{}","key":"{}"}}"#,
                "b2".repeat(15),
                "0b".repeat(16)
            ),
            format!(r#"{{"kid":"{kid}","key":"zz"}}"#),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(read_wvkey(&path).is_none(), "{bad}");
        }
        assert!(read_wvkey(&dir.path().join("missing.wvkey")).is_none());
    }

    /// The core fix: the track's key sits second in the license.
    #[tokio::test]
    async fn fresh_download_stores_the_key_of_the_track() {
        let scenario = Scenario::new(KID_B).await;
        let (outcome, path, chosen) = scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        assert!(matches!(outcome, DownloadOutcome::Downloaded));
        assert_eq!(std::fs::read(&path).unwrap(), scenario.media);
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        let stored = read_wvkey(&scenario.wvkey_path).unwrap();
        assert_eq!((stored.kid, stored.key[0]), (KID_B, 0x0B));
        #[cfg(unix)]
        assert_eq!(mode(&scenario.wvkey_path), 0o600);
        assert_eq!(scenario.license_calls(), 1);
        assert_eq!(scenario.media_requests().await, 1);
        scenario.assert_no_tmp_files();
    }

    /// Without a key id in the MPD the head of the content file decides.
    #[tokio::test]
    async fn missing_mpd_kid_is_read_from_the_init_segment() {
        let scenario = Scenario::new(KID_B).await;
        let (_, _, chosen) = scenario.run(None, false, two_key_license()).await.unwrap();
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        let requests = scenario.server.received_requests().await.unwrap();
        let ranges: Vec<&str> = requests
            .iter()
            .map(|request| request.headers["range"].to_str().unwrap())
            .collect();
        assert_eq!(ranges, ["bytes=0-1048575", "bytes=0-"]);
    }

    #[tokio::test]
    async fn license_without_the_track_key_fails_before_the_transfer() {
        let scenario = Scenario::new(KID_B).await;
        let error = scenario
            .run(Some(KID_B), false, vec![key(KID_A, 0x0A)])
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("no key for the audio track"));
        assert!(!scenario.wvkey_path.exists());
        assert!(!scenario.enc_path.exists());
        assert_eq!(scenario.media_requests().await, 0);
    }

    /// The MPD names one key id, the served file uses another: no key fits.
    #[tokio::test]
    async fn track_kid_contradicting_the_mpd_is_an_error() {
        let scenario = Scenario::new(KID_A).await;
        let error = scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("different key id"), "{error}");
        // No sidecar is written for a file it does not fit.
        assert!(!scenario.wvkey_path.exists());
    }

    /// The bounded read of the content file's head must not leak the
    /// signed URL either.
    #[tokio::test]
    async fn remote_track_kid_errors_never_carry_the_signed_url() {
        let token = path_token();
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let error = remote_track_kid(&format!("{}/{token}/book.mp4?ss_sec=20", server.uri()))
            .await
            .unwrap_err();
        let chain = format!("{error:#} / {error:?}");
        assert!(chain.contains("403"), "{chain}");
        assert!(!chain.contains(&token), "{chain}");
        assert!(!chain.contains("ss_sec"), "{chain}");
    }

    /// A matching sidecar is reused: no license request.
    #[tokio::test]
    async fn valid_sidecar_needs_no_license() {
        let scenario = Scenario::new(KID_B).await;
        write_wvkey(&scenario.wvkey_path, &key(KID_B, 0x0B)).unwrap();
        let (_, _, chosen) = scenario.run(Some(KID_B), false, Vec::new()).await.unwrap();
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        assert_eq!(scenario.license_calls(), 0);
    }

    /// The pre-fix state: a complete file, and a sidecar holding the
    /// license's *first* key. The sidecar is replaced — with and without
    /// `--force` — and the complete file is kept without `--force`.
    #[tokio::test]
    async fn wrong_sidecar_is_replaced_also_under_force() {
        for force in [false, true] {
            let scenario = Scenario::new(KID_B).await;
            std::fs::write(&scenario.enc_path, &scenario.media).unwrap();
            write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();

            let (outcome, _, chosen) = scenario
                .run(Some(KID_B), force, two_key_license())
                .await
                .unwrap();
            assert_eq!(
                matches!(outcome, DownloadOutcome::AlreadyComplete),
                !force,
                "force={force}"
            );
            assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
            let stored = read_wvkey(&scenario.wvkey_path).unwrap();
            assert_eq!((stored.kid, stored.key[0]), (KID_B, 0x0B));
            #[cfg(unix)]
            assert_eq!(mode(&scenario.wvkey_path), 0o600);
            assert_eq!(scenario.license_calls(), 1);
            assert_eq!(scenario.media_requests().await, usize::from(force));
            scenario.assert_no_tmp_files();
        }
    }

    /// A damaged sidecar counts as missing.
    #[tokio::test]
    async fn damaged_sidecar_is_replaced() {
        let scenario = Scenario::new(KID_B).await;
        std::fs::write(&scenario.wvkey_path, b"{ torn").unwrap();
        scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        let stored = read_wvkey(&scenario.wvkey_path).unwrap();
        assert_eq!((stored.kid, stored.key[0]), (KID_B, 0x0B));
    }

    /// A working pair for another key id (an older encode) survives a
    /// failed transfer of the new one untouched.
    #[tokio::test]
    async fn failed_transfer_keeps_a_valid_previous_pair() {
        let scenario = Scenario::new(KID_B).await;
        let old_media = cenc::fixtures::cenc_file(KID_A, 16);
        std::fs::write(&scenario.enc_path, &old_media).unwrap();
        write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();
        let old_sidecar = std::fs::read(&scenario.wvkey_path).unwrap();

        scenario.server.reset().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(500))
            .mount(&scenario.server)
            .await;
        let error = scenario
            .run(Some(KID_B), true, two_key_license())
            .await
            .err()
            .unwrap();
        // The failure is the transfer's, not an earlier step's.
        assert!(error.to_string().contains("500"), "{error}");
        assert_eq!(scenario.license_calls(), 1);
        assert_eq!(scenario.media_requests().await, 1);
        assert_eq!(std::fs::read(&scenario.enc_path).unwrap(), old_media);
        assert_eq!(std::fs::read(&scenario.wvkey_path).unwrap(), old_sidecar);
        scenario.assert_no_tmp_files();
    }

    /// … and once the transfer replaced the file, the sidecar follows.
    #[tokio::test]
    async fn replaced_file_gets_its_new_key() {
        let scenario = Scenario::new(KID_B).await;
        std::fs::write(&scenario.enc_path, cenc::fixtures::cenc_file(KID_A, 16)).unwrap();
        write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();

        let (outcome, path, chosen) = scenario
            .run(Some(KID_B), true, two_key_license())
            .await
            .unwrap();
        assert!(matches!(outcome, DownloadOutcome::Downloaded));
        assert_eq!(std::fs::read(&path).unwrap(), scenario.media);
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        let stored = read_wvkey(&scenario.wvkey_path).unwrap();
        assert_eq!((stored.kid, stored.key[0]), (KID_B, 0x0B));
    }

    /// When the download keeps an existing file of another key id (same
    /// size, so "already complete"), that file's own sidecar keeps serving
    /// it — the fresh key is never paired with a file it does not fit.
    #[tokio::test]
    async fn kept_file_of_another_key_id_keeps_its_own_key() {
        let scenario = Scenario::new(KID_B).await;
        let old_media = cenc::fixtures::cenc_file(KID_A, 64);
        assert_eq!(old_media.len(), scenario.media.len());
        std::fs::write(&scenario.enc_path, &old_media).unwrap();
        write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();

        let (outcome, _, chosen) = scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        assert!(matches!(outcome, DownloadOutcome::AlreadyComplete));
        assert_eq!((chosen.kid, chosen.key[0]), (KID_A, 0x0A));
        let stored = read_wvkey(&scenario.wvkey_path).unwrap();
        assert_eq!((stored.kid, stored.key[0]), (KID_A, 0x0A));

        // Without a fitting sidecar there is no key for that file (the
        // license here offers only the current track's key).
        std::fs::remove_file(&scenario.wvkey_path).unwrap();
        let error = scenario
            .run(Some(KID_B), false, vec![key(KID_B, 0x0B)])
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("--force"), "{error}");
        assert!(!scenario.wvkey_path.exists());
    }

    #[test]
    fn decrypted_ext_by_codec() {
        assert_eq!(decrypted_ext("mp4a.40.2"), "m4b"); // AAC-LC
        assert_eq!(decrypted_ext("mp4a.40.42"), "m4b"); // xHE-AAC
        assert_eq!(decrypted_ext("ec+3"), "mp4"); // E-AC-3 JOC
        assert_eq!(decrypted_ext("ac-4"), "mp4"); // AC-4
    }

    #[test]
    fn wvkey_sidecar_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("book.wvkey");
        let key = ContentKey {
            kid: [0xABu8; 16],
            key: zeroize::Zeroizing::new(vec![0xCDu8; 16]),
        };
        write_wvkey(&path, &key).unwrap();
        let back = read_wvkey(&path).unwrap();
        assert_eq!(back.kid, key.kid);
        assert_eq!(*back.key, *key.key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
