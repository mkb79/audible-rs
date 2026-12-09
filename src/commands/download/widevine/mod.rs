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
use crate::downloader::cenc::{CencTransfer, ContentIdentity, stage, with_target_lock};
use crate::downloader::expiry::Expiry;
use crate::downloader::{
    DownloadOutcome, Quality, WidevineGrant, download_cenc_to_file, request_drmlicense,
    request_widevine_license,
};
use crate::naming::join_relative;
use crate::widevine::{Cdm, ContentKey, Device, WidevineStream, cenc, mpd, pssh};

pub(crate) mod bridge;

use bridge::StartOutcome;
pub(crate) use bridge::{WidevineBridge, check_helper};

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

/// The account's Widevine key source for a download: either the native CDM
/// (with its device security level, which gates Atmos) or the external
/// licensing helper. An account configures exactly one of the two.
pub(super) enum WidevineKeys<'a> {
    /// The in-tree Widevine CDM, built from the account's `.wvd` device.
    Cdm { cdm: &'a Cdm, security_level: u8 },
    /// The account's external Widevine licensing helper.
    Helper(&'a WidevineBridge),
}

/// Loads the account's configured external Widevine licensing helper. Errors
/// clearly when none is configured.
pub(super) fn load_helper_bridge(ctx: &Ctx) -> Result<WidevineBridge> {
    let account = ctx.account()?;
    let command = account.widevine_helper.as_deref().ok_or_else(|| {
        anyhow!(
            "no Widevine licensing helper configured for this account. Set one with \
             `account widevine set --helper <COMMAND>`."
        )
    })?;
    WidevineBridge::new(command)
}

/// Acquires the title's content keys from the chosen key source. The CDM builds
/// the challenge from the PSSH init data locally; the helper owns the challenge
/// and needs the complete PSSH box. Both take the challenge online to
/// `drmlicense` and open the reply into the content keys.
async fn fetch_keys(
    client: &Client,
    country_code: &str,
    asin: &str,
    keys: &WidevineKeys<'_>,
    stream: &WidevineStream,
) -> Result<(Vec<ContentKey>, KeySource)> {
    match keys {
        WidevineKeys::Cdm { cdm, .. } => Ok((
            license_keys(client, country_code, asin, cdm, &stream.pssh_init_data).await?,
            KeySource::Fresh,
        )),
        WidevineKeys::Helper(bridge) => {
            helper_license_keys(client, country_code, asin, bridge, stream).await
        }
    }
}

/// Acquires the content keys through the external helper: one session carries
/// the whole exchange (the helper keeps its provider session in memory between
/// messages). The session opens with the capability + version handshake, then
/// asks the helper to begin with the complete PSSH box. The helper answers with
/// either a license challenge to take online — fetched here and opened on the
/// same live session — or, when it advertised a cache and already holds the
/// keys, the keys themselves, which skips the online exchange. Either way the
/// session is closed cleanly.
async fn helper_license_keys(
    client: &Client,
    country_code: &str,
    asin: &str,
    bridge: &WidevineBridge,
    stream: &WidevineStream,
) -> Result<(Vec<ContentKey>, KeySource)> {
    // The helper needs the complete PSSH box; raw init data cannot stand in.
    let pssh_box = stream.pssh_box.as_deref().ok_or_else(|| {
        anyhow!(
            "{asin}: this title's manifest carries only raw Widevine init data, but the \
             configured Widevine helper requires a complete Widevine PSSH box"
        )
    })?;
    // Reject a box the helper would reject anyway (declared size ≠ length),
    // so the fault is reported here instead of surfacing late from the helper.
    if !pssh::box_len_matches(pssh_box) {
        return Err(anyhow!(
            "{asin}: the manifest's Widevine PSSH box is malformed (its declared box size \
             does not match its length); the configured Widevine helper requires a \
             well-formed PSSH box"
        ));
    }
    let mut session = bridge.start().await?;
    session.check().await?;
    let result = match session.widevine_start(asin, pssh_box).await? {
        StartOutcome::Cached(keys) => {
            session.finish().await?;
            (keys, KeySource::HelperCache)
        }
        StartOutcome::Challenge(challenge) => {
            let license =
                request_drmlicense(client, country_code, asin, &challenge.message).await?;
            let keys = session.content_keys(&license).await?;
            session.finish().await?;
            (keys, KeySource::Fresh)
        }
    };
    Ok(result)
}

/// Where a title's content keys came from — the origin the no-match diagnosis
/// needs. A helper `cached_keys` reply that misses the track's key id is a
/// cache mismatch (contract §5), reported differently from a fresh license that
/// simply held no key for the track.
#[derive(Clone, Copy)]
pub(super) enum KeySource {
    /// A fresh `drmlicense` exchange — the native CDM, or the helper's
    /// `license_request` → `keys` path.
    Fresh,
    /// The external helper's own cache (`cached_keys`).
    HelperCache,
}

/// Picks the license key the audio track is encrypted with. AAC-LC licenses
/// carry two CONTENT keys and the track uses the second, so the position in
/// the license says nothing — only the key id does. `source` shapes the
/// diagnosis when no key matches.
fn select_key(
    keys: Vec<ContentKey>,
    track_kid: &[u8; 16],
    source: KeySource,
) -> Result<ContentKey> {
    let offered = keys.len();
    let mut matching = keys.into_iter().filter(|key| &key.kid == track_kid);
    let key = matching.next().ok_or_else(|| match source {
        // Contract §5: a helper `cached_keys` reply that does not cover the
        // track's key id is a cache mismatch, not a license that held no key —
        // and triggers no automatic fresh-license attempt.
        KeySource::HelperCache => anyhow!(
            "the Widevine helper's cache holds no key for the audio track's key id \
             ({offered} content key(s) offered): a cache mismatch — no fresh license \
             was requested"
        ),
        KeySource::Fresh => anyhow!(
            "the license holds no key for the audio track's key id \
             ({offered} content key(s) offered)"
        ),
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

/// Test fixture: a valid sidecar for `kid` at `path`.
#[cfg(test)]
pub(crate) fn write_test_wvkey(path: &Path, kid: [u8; 16]) {
    let key = ContentKey {
        kid,
        key: zeroize::Zeroizing::new(vec![0x0B; 16]),
    };
    write_wvkey(path, &key).unwrap();
}

/// What is wrong with a local CENC file and its `.wvkey` sidecar, checked
/// offline: only the sidecar and the head of the file are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CencPairProblem {
    /// There is no sidecar.
    SidecarMissing,
    /// The sidecar is unreadable, or its key id or key is not 16 bytes.
    SidecarInvalid,
    /// The audio track's key id cannot be read from the file, or the file
    /// needs more than one key.
    TrackUnreadable,
    /// Proven: the sidecar holds the key of another key id than the audio
    /// track uses — what releases before the fix for issue #150 stored
    /// for AAC-LC titles. A decrypt with it yields noise.
    KeyMismatch,
}

/// Checks a local CENC file against its key sidecar. An unreadable track is
/// reported alongside a sidecar problem — they are independent findings.
pub(crate) fn check_cenc_pair(cenc_path: &Path) -> Vec<CencPairProblem> {
    cenc_pair_key(cenc_path).err().unwrap_or_default()
}

/// Why a recorded Widevine original cannot be used as it is on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CencRepair {
    /// Its file and its key sidecar do not fit.
    Pair(CencPairProblem),
    /// The file no longer has the size it was recorded with. Whether it
    /// lost its end or only the record is behind (a run that stopped right
    /// after replacing the file) is for the Widevine path's size probe to
    /// say; decrypting it unasked could record a shortened book.
    SizeChanged,
}

/// What stands against using a recorded `.cenc` as it is on disk: its
/// file/key pair, else its size against the record. `None`: nothing.
pub(super) fn cenc_repair_reason(
    cenc_path: &Path,
    recorded_size: Option<u64>,
) -> Option<CencRepair> {
    if let Some(problem) = check_cenc_pair(cenc_path).into_iter().next() {
        return Some(CencRepair::Pair(problem));
    }
    let on_disk = std::fs::metadata(cenc_path).ok().map(|meta| meta.len());
    match (recorded_size, on_disk) {
        (Some(recorded), Some(on_disk)) if recorded != on_disk => Some(CencRepair::SizeChanged),
        _ => None,
    }
}

/// The key of a local CENC file from its sidecar, once the pair is proven
/// to fit — else everything that is wrong with it.
fn cenc_pair_key(cenc_path: &Path) -> Result<ContentKey, Vec<CencPairProblem>> {
    let mut problems = Vec::new();
    let track_kid = cenc::file_track_kid(cenc_path)
        .ok()
        .and_then(|kid| kid.ok());
    if track_kid.is_none() {
        problems.push(CencPairProblem::TrackUnreadable);
    }
    let key = match crate::naming::sidecar_path(cenc_path) {
        Some(path) if path.exists() => match (read_wvkey(&path), track_kid) {
            (None, _) => {
                problems.push(CencPairProblem::SidecarInvalid);
                None
            }
            (Some(key), Some(track_kid)) if key.kid != track_kid => {
                problems.push(CencPairProblem::KeyMismatch);
                None
            }
            (key, _) => key,
        },
        _ => {
            problems.push(CencPairProblem::SidecarMissing);
            None
        }
    };
    match key {
        Some(key) if problems.is_empty() => Ok(key),
        _ => Err(problems),
    }
}

/// The key id of the audio track at `content_url`, read from a bounded
/// request for the head of the file (the init segment comes first). Used
/// when the MPD states no key id.
async fn remote_track_kid(content_url: &str, expiry: &Expiry) -> Result<[u8; 16]> {
    let limit = cenc::INIT_READ_LIMIT;
    expiry.check(content_url)?;
    // The signed token is a path segment of the URL — strip it from errors.
    let mut response = crate::downloader::content_request(content_url)?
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

/// A recorded Widevine original whose file/key pair the Widevine path has
/// to repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RecordedCenc {
    /// The recorded path of the encrypted file.
    pub(super) path: PathBuf,
    /// The format it was recorded under.
    pub(super) content_format: String,
}

/// Where the encrypted file of this run goes: `planned`, unless a recorded
/// original of the same format is repaired — that one keeps its place. The file name template or `--dir` may have changed since it was
/// downloaded, and a repair under the new name would leave the broken pair,
/// and the record of what was decrypted from it, behind.
fn cenc_destination(planned: PathBuf, recorded: Option<&RecordedCenc>, format: &str) -> PathBuf {
    match recorded {
        Some(recorded) if recorded.content_format == format => recorded.path.clone(),
        _ => planned,
    }
}

/// Everything the CENC download of one title needs besides the license keys.
struct CencJob<'a> {
    /// The stream the MPD describes.
    stream: &'a WidevineStream,
    /// Destination of the encrypted media.
    enc_path: &'a Path,
    /// Its key sidecar.
    wvkey_path: &'a Path,
    /// The grant's content identity (resume across runs).
    identity: Option<&'a ContentIdentity>,
    /// Deadlines of the license and the signed URLs.
    expiry: &'a Expiry,
    /// Where the per-destination lock files live.
    lock_dir: &'a Path,
    /// `--force`: transfer again whatever is on disk.
    force: bool,
    /// Progress output.
    mp: Option<&'a MultiProgress>,
}

/// Why the finished file/key pair on disk is about to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairChange {
    /// The encrypted file at the destination is replaced by a new transfer.
    SourceReplaced,
    /// The file stays, but its sidecar held the key of another key id.
    WrongKeyReplaced,
}

/// Steps 2 and 3 of the Widevine path: settle the content key for the audio
/// track, bring the complete CENC file onto disk, and publish file and key
/// together. Returns the download outcome, the file and its key.
///
/// The whole sequence runs under the destination's lock, so two processes
/// never work on the same file. In order:
///
/// 1. The track's key id comes from the MPD, else from the head of the
///    content file.
/// 2. The sidecar is checked before every use — also under `--force`: a
///    valid one for the track's key id is reused (no `drmlicense` call);
///    otherwise the matching license key is requested and held in memory.
/// 3. A complete local file whose track has another key id (or none that
///    can be read) is replaced, even at an unchanged size.
/// 4. The transfer ends with the complete file still under its `.part`
///    name. Its **own** track key id must be the key's — only then is it
///    renamed onto the destination, and the sidecar written after it. On
///    any failure before that the previous file/key pair stays as it was.
///
/// A crash between rename and sidecar leaves a file without (or with the
/// previous) sidecar; the next run finds the file complete and repairs the
/// key without a new transfer.
///
/// `fetch_license_keys` is called at most once, and only when the sidecar
/// cannot serve the track.
///
/// `before_change` runs right before the first change to an **existing**
/// finished pair — a replaced source file, or a sidecar proven to hold the
/// wrong key. Whatever was derived from the old pair (a decrypted file's
/// database record) is invalidated there, so a crash after the change
/// cannot leave it standing as valid.
///
/// `settled` receives the finished pair and runs **while the lock is still
/// held**: recording it, decrypting it and — with `--remove-source` —
/// deleting it belong to the pair this call settled, and no other process
/// may replace, decrypt or delete it in between.
async fn download_cenc_with_key<F, Fut, B, BFut, S, SFut, T>(
    job: &CencJob<'_>,
    fetch_license_keys: F,
    before_change: B,
    settled: S,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(Vec<ContentKey>, KeySource)>>,
    B: FnOnce(PairChange) -> BFut,
    BFut: std::future::Future<Output = Result<()>>,
    S: FnOnce(DownloadOutcome, PathBuf, ContentKey) -> SFut,
    SFut: std::future::Future<Output = Result<T>>,
{
    with_target_lock(job.lock_dir, job.enc_path, || async {
        let track_kid = match job.stream.default_kid {
            Some(kid) => kid,
            None => remote_track_kid(&job.stream.content_url, job.expiry).await?,
        };
        // A valid sidecar for another key id than the track's.
        let mut foreign_sidecar = false;
        let (key, on_disk) = match read_wvkey(job.wvkey_path) {
            Some(sidecar) if sidecar.kid == track_kid => (sidecar, true),
            sidecar => {
                foreign_sidecar = sidecar.is_some();
                let (keys, source) = fetch_license_keys().await?;
                (select_key(keys, &track_kid, source)?, false)
            }
        };

        // A file already at the destination is only kept when its track
        // uses this key id; size alone cannot tell two encodes apart.
        let had_destination = job.enc_path.is_file();
        let stale_destination = had_destination
            && cenc::file_track_kid(job.enc_path)
                .ok()
                .and_then(|kid| kid.ok())
                != Some(track_kid);
        let staged = stage(&CencTransfer {
            url: &job.stream.content_url,
            dest: job.enc_path,
            replace: job.force || stale_destination,
            progress: job.mp,
            // The CENC media is an fMP4 regardless of codec (AAC-LC, xHE,
            // or a future Atmos) → audio/mp4.
            expected_content_type: &["audio/mp4", "video/mp4"],
            identity: job.identity,
            expiry: job.expiry,
        })
        .await?;

        // The file decides: its track key id must be the key's.
        let staged_path = staged.path().to_path_buf();
        let file_kid = cenc::file_track_kid(&staged_path)
            .with_context(|| format!("reading {}", staged_path.display()))?
            .with_context(|| format!("reading the audio track of {}", staged_path.display()))?;
        if file_kid != key.kid {
            return Err(anyhow!(
                "the downloaded audio is encrypted with a different key id than the \
                 manifest states — nothing was replaced; re-run with --force"
            ));
        }
        let outcome = staged.outcome();
        let change = match outcome {
            DownloadOutcome::Downloaded if had_destination => Some(PairChange::SourceReplaced),
            // The kept file uses the track's key id, the sidecar did not.
            DownloadOutcome::AlreadyComplete if foreign_sidecar => {
                Some(PairChange::WrongKeyReplaced)
            }
            _ => None,
        };
        if let Some(change) = change {
            before_change(change).await?;
        }
        let enc_dest = staged
            .publish()
            .with_context(|| format!("moving the download to {}", job.enc_path.display()))?;
        if !on_disk {
            write_wvkey(job.wvkey_path, &key)?;
        }
        settled(outcome, enc_dest, key).await
    })
    .await
}

/// One `--decrypt` of a finished Widevine pair.
struct PairDecrypt<'a> {
    ctx: &'a Ctx,
    marketplace: &'a str,
    asin: &'a str,
    tool: &'a Tool,
    /// The encrypted file and its key sidecar.
    enc: &'a Path,
    wvkey: &'a Path,
    /// The key of the file's audio track.
    key: &'a ContentKey,
    format: &'a str,
    request_kind: &'a str,
    keep_source: bool,
    force: bool,
    no_db_write: bool,
}

/// Decrypts a finished pair next to its encrypted file and records the
/// result; with `--remove-source` the pair and its record go. Returns the
/// decrypted file and whether the source was removed — `None` when a
/// decrypted file of this format is recorded already.
///
/// The caller holds the destination's lock.
async fn decrypt_pair(job: &PairDecrypt<'_>) -> Result<Option<(PathBuf, bool)>> {
    let PairDecrypt {
        ctx,
        marketplace,
        asin,
        format,
        no_db_write,
        ..
    } = *job;
    if !job.force
        && !no_db_write
        && super::decrypt::decrypted_recorded(ctx, marketplace, asin, format).await?
    {
        eprintln!("{asin}: skipping decrypt — {format} already decrypted (use --force)");
        return Ok(None);
    }
    // Next to the encrypted file: the name the planned path gives
    // (`<base>.<format>.<ext>`). Existing decrypted records, including an
    // EC-3 `.mp4` from an earlier version, still skip unless forced.
    let out = job.enc.with_extension(decrypted_ext(format));
    let kid = hex::encode(job.key.kid);
    let key_hex = hex::encode(&*job.key.key);
    eprintln!(
        "decrypting {} with {} …",
        job.enc.display(),
        job.tool.label()
    );
    super::decrypt::run_cenc(job.tool, job.enc, &kid, &key_hex, &out, format)
        .await
        .with_context(|| format!("decrypting {}", job.enc.display()))?;
    let source_removed = super::decrypt::settle_decrypted(&super::decrypt::Decrypted {
        ctx,
        marketplace,
        asin,
        source: job.enc,
        sidecar: job.wvkey,
        out: &out,
        format,
        request_kind: job.request_kind,
        keep_source: job.keep_source,
        no_db_write,
    })
    .await?;
    Ok(Some((out, source_removed)))
}

/// `--decrypt` for a recorded Widevine original that this run did not
/// download: the file and its key sidecar are on disk, so it is decrypted
/// locally — no grant, no license, no CDM. A pair that does not fit is
/// left alone; repairing it is the download's job (the skip check sends it
/// there). So is a file that no longer has its recorded size: without a
/// server to ask, that is the one sign of a file that lost its end, and
/// decrypting it would record a shortened book as the whole one.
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
    let Some(wvkey) = crate::naming::sidecar_path(enc) else {
        return Ok(None);
    };
    with_target_lock(lock_dir, enc, || async {
        // Checked under the lock: nothing changes the pair meanwhile.
        let Ok(key) = cenc_pair_key(enc) else {
            // The download repairs such a pair before this point — unless
            // the title is delivered in another format by now.
            eprintln!(
                "{asin}: cannot decrypt {} — its key sidecar is missing or does not \
                 fit the audio (see `audible db downloads check`)",
                enc.display()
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
        let done = decrypt_pair(&PairDecrypt {
            ctx,
            marketplace,
            asin,
            tool,
            enc,
            wvkey: &wvkey,
            key: &key,
            format,
            request_kind,
            keep_source,
            force,
            no_db_write,
        })
        .await?;
        Ok(done.map(|(out, source_removed)| {
            (
                ("decrypted".to_owned(), out.display().to_string()),
                source_removed,
            )
        }))
    })
    .await
}

/// Tells the user that a recorded original could not be repaired because
/// the title is delivered differently now.
fn note_unrepairable(asin: &str, recorded: &RecordedCenc, delivered_as: &str) {
    eprintln!(
        "{asin}: the title is now delivered as {delivered_as} — the recorded {} download \
         at {} cannot be repaired. Delete that file and run \
         `audible db downloads prune` to drop its record",
        recorded.content_format,
        recorded.path.display()
    );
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
    keys: WidevineKeys<'_>,
    dir: &Path,
    base: &str,
    force: bool,
    no_db_write: bool,
    decrypt: Option<&Tool>,
    keep_source: bool,
    recorded: Option<&RecordedCenc>,
    mp: Option<&MultiProgress>,
) -> Result<(Vec<(String, String)>, Option<String>)> {
    // Atmos needs Widevine L1: a CDM below L1 asks for stereo up front, the
    // external helper's request stays as asked. Shared with the
    // `--license-only` probe, so it offers what this request offers.
    let cdm_level = match &keys {
        WidevineKeys::Cdm { security_level, .. } => Some(*security_level),
        WidevineKeys::Helper(_) => None,
    };
    let spatial = super::route::widevine_spatial(ctx, asin, spatial, cdm_level);

    // 1. license -> grant. A Mpeg fallback (podcast / no Widevine asset, e.g.
    // `--widevine` forced on a podcast) is a plain MP3 — download it directly.
    let license = match request_widevine_license(client, marketplace, asin, quality, spatial, xhe)
        .await?
    {
        WidevineGrant::Widevine(license) => license,
        WidevineGrant::Mpeg(mpeg) => {
            eprintln!("{asin}: no Widevine asset — downloading the plain MP3");
            if let Some(recorded) = recorded {
                note_unrepairable(asin, recorded, "a plain MP3");
            }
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
    // The license and each signed URL have their own deadline (issue #150):
    // checked before the MPD fetch and before every media request.
    let expiry = Expiry::new(license.expiration_date.as_deref());
    expiry.check(&license.mpd_url)?;
    let mpd_xml = fetch_text(&license.mpd_url).await?;
    let stream = mpd::parse(&mpd_xml, &license.mpd_url)?;
    let format = stream.content_format.clone();
    // Intent key for the format-aware skip/reuse (AUD-93). A Widevine grant
    // keys by the requested codec/quality (even if the server downgraded xHE).
    let request_kind =
        super::request_kind::resolved(super::request_kind::Grant::Widevine, xhe, quality);

    // 2. content key (+ `.wvkey` sidecar next to the encrypted file).
    let planned = join_relative(
        dir,
        &format!(
            "{base}{}",
            crate::naming::artifact_suffix("audio", &format, "cenc")
        ),
    );
    if let Some(recorded) = recorded.filter(|recorded| recorded.content_format != format) {
        note_unrepairable(asin, recorded, &format);
    }
    let enc_path = cenc_destination(planned, recorded, &format);
    // The key-sidecar location comes from the shared extension map
    // (AUD-99) — the same rule reorganize/orphans/remove follow.
    let wvkey_path =
        crate::naming::sidecar_path(&enc_path).expect("a .cenc path always has a key-sidecar twin");
    // 3. download the CENC file (ranged, resumeable) and settle its key;
    // 4. record it and, with --decrypt, decrypt it — all under one lock.
    let identity = license.identity();
    let lock_dir = super::download_lock_dir(ctx);
    let written = download_cenc_with_key(
        &CencJob {
            stream: &stream,
            enc_path: &enc_path,
            wvkey_path: &wvkey_path,
            identity: identity.as_ref(),
            expiry: &expiry,
            lock_dir: &lock_dir,
            force,
            mp,
        },
        || fetch_keys(client, marketplace, asin, &keys, &stream),
        // What was decrypted from the old pair is not this title's audio
        // (a replaced source) or noise (a wrong key): drop its record
        // before the pair changes, so `--decrypt` regenerates it — in this
        // run or, after a crash, in the next one.
        |change| {
            let format = format.as_str();
            async move {
                if matches!(change, PairChange::WrongKeyReplaced) {
                    eprintln!(
                        "{asin}: the stored key did not fit the audio — replacing it; \
                     a file decrypted with it has to be decrypted again (--decrypt)"
                    );
                }
                super::decrypt::drop_decrypted_record(ctx, marketplace, asin, format, no_db_write)
                    .await
            }
        },
        |outcome, enc_dest, key| {
            let (format, request_kind) = (format.as_str(), request_kind.as_str());
            let wvkey_path = wvkey_path.as_path();
            let license_size = license.content_size;
            async move {
                if matches!(outcome, DownloadOutcome::AlreadyComplete) {
                    eprintln!("{} already complete", enc_dest.display());
                }
                let enc_size = std::fs::metadata(&enc_dest).ok().map(|meta| meta.len());
                // The license states the media size without the segment
                // index; the file's size is the CDN's total. Kept for
                // diagnosis only.
                tracing::debug!(
                    license_size = ?license_size,
                    file_size = ?enc_size,
                    "CENC file complete"
                );
                super::item::record_download(
                    ctx,
                    marketplace,
                    asin,
                    None,
                    "audio",
                    format,
                    "original",
                    request_kind,
                    &enc_dest,
                    enc_size,
                    no_db_write,
                )
                .await?;
                let mut written = vec![("audio".to_string(), enc_dest.display().to_string())];

                // Optional lossless decrypt (only with --decrypt).
                let Some(tool) = decrypt else {
                    return Ok(written);
                };
                let decrypted = decrypt_pair(&PairDecrypt {
                    ctx,
                    marketplace,
                    asin,
                    tool,
                    enc: &enc_dest,
                    wvkey: wvkey_path,
                    key: &key,
                    format,
                    request_kind,
                    keep_source,
                    force,
                    no_db_write,
                })
                .await?;
                if let Some((out, source_removed)) = decrypted {
                    if source_removed {
                        written.clear();
                    }
                    // The m4b is the decrypted artifact — same label as the
                    // aaxc path, so the batch summary's `decrypted` counter
                    // moves and the table does not show two `audio` rows
                    // with --keep-source. (The DB row already said
                    // `variant = decrypted`.)
                    written.push(("decrypted".into(), out.display().to_string()));
                }
                Ok(written)
            }
        },
    )
    .await?;
    Ok((written, pdf_url))
}

/// The playable-file extension for a Widevine download, from its content
/// format: the AAC family (`AAC_…`, `XHE_…`) and Dolby EC-3 (including
/// Atmos) → `.m4b` (the audiobook convention); other formats → `.mp4`.
/// Decided from the recorded format, not the MPD's codec, so the same
/// rule applies to a later decrypt of a recorded original.
fn decrypted_ext(content_format: &str) -> &'static str {
    if content_format.starts_with("AAC_")
        || content_format.starts_with("XHE_")
        || super::decrypt::is_ec3_format(content_format)
    {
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
    let text = crate::downloader::content_request(url)?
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
    /// that serves the media by byte range.
    struct Scenario {
        _dir: tempfile::TempDir,
        server: wiremock::MockServer,
        enc_path: PathBuf,
        wvkey_path: PathBuf,
        media: Vec<u8>,
        license_calls: std::sync::atomic::AtomicUsize,
        /// Every `before_change` call: the reason plus the destination and
        /// sidecar bytes found on disk at that moment.
        #[allow(clippy::type_complexity)]
        changes: std::sync::Mutex<Vec<(PairChange, Option<Vec<u8>>, Option<Vec<u8>>)>>,
    }

    impl Scenario {
        /// `served_kid` is the key id of the file the server hands out.
        async fn new(served_kid: [u8; 16]) -> Self {
            let media = cenc::fixtures::cenc_file(served_kid, 64);
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .respond_with(crate::downloader::cenc::testing::Cdn::new(&media))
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
                changes: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn stream(&self, default_kid: Option<[u8; 16]>) -> WidevineStream {
            WidevineStream {
                pssh_init_data: Vec::new(),
                pssh_box: None,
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
            let identity = ContentIdentity {
                version_tag: "acr:1".into(),
                file_version: Some("1".into()),
            };
            download_cenc_with_key(
                &CencJob {
                    stream: &self.stream(default_kid),
                    enc_path: &self.enc_path,
                    wvkey_path: &self.wvkey_path,
                    identity: Some(&identity),
                    expiry: &Expiry::unknown(),
                    lock_dir: &self._dir.path().join("locks"),
                    force,
                    mp: None,
                },
                || async {
                    self.license_calls
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok((license, KeySource::Fresh))
                },
                |change| async move {
                    // Recorded together with what was on disk at that
                    // moment: the hook must run before the pair changes.
                    let destination = std::fs::read(&self.enc_path).ok();
                    let sidecar = std::fs::read(&self.wvkey_path).ok();
                    self.changes
                        .lock()
                        .unwrap()
                        .push((change, destination, sidecar));
                    Ok(())
                },
                |outcome, path, key| async move { Ok((outcome, path, key)) },
            )
            .await
        }

        /// The reasons `before_change` was called with.
        fn change_reasons(&self) -> Vec<PairChange> {
            self.changes
                .lock()
                .unwrap()
                .iter()
                .map(|(change, _, _)| *change)
                .collect()
        }

        fn license_calls(&self) -> usize {
            self.license_calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// The `Range` header of every media request so far.
        async fn ranges(&self) -> Vec<String> {
            self.server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|request| request.headers["range"].to_str().unwrap().to_owned())
                .collect()
        }

        /// No temp file of the atomic sidecar writer is left behind.
        fn assert_no_tmp_files(&self) {
            for entry in std::fs::read_dir(self._dir.path()).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    continue;
                }
                let name = entry.file_name();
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
        let chosen = select_key(two_key_license(), &KID_B, KeySource::Fresh).unwrap();
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        let chosen = select_key(two_key_license(), &KID_A, KeySource::Fresh).unwrap();
        assert_eq!((chosen.kid, chosen.key[0]), (KID_A, 0x0A));

        // No key for the track (a fresh license held none).
        let error = select_key(vec![key(KID_A, 1)], &KID_B, KeySource::Fresh)
            .err()
            .unwrap();
        assert!(error.to_string().contains("no key for the audio track"));
        assert!(select_key(Vec::new(), &KID_B, KeySource::Fresh).is_err());
        // The same key listed twice is fine; two different ones are not.
        assert!(select_key(vec![key(KID_B, 1), key(KID_B, 1)], &KID_B, KeySource::Fresh).is_ok());
        assert!(select_key(vec![key(KID_B, 1), key(KID_B, 2)], &KID_B, KeySource::Fresh).is_err());
        // A key that is not AES-128.
        let mut short = key(KID_B, 1);
        short.key.truncate(15);
        assert!(select_key(vec![short], &KID_B, KeySource::Fresh).is_err());
    }

    /// A helper `cached_keys` reply that does not cover the track's key id is a
    /// cache mismatch (contract §5) — diagnosed as such, distinct from a fresh
    /// license that held no key, and with no fresh-license attempt.
    #[test]
    fn helper_cache_without_the_track_key_is_a_cache_mismatch() {
        let error = select_key(vec![key(KID_A, 1)], &KID_B, KeySource::HelperCache)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("cache mismatch"), "{error}");
        assert!(error.contains("no fresh license"), "{error}");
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
        assert_eq!(path, scenario.enc_path);
        assert_eq!(std::fs::read(&path).unwrap(), scenario.media);
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        let stored = read_wvkey(&scenario.wvkey_path).unwrap();
        assert_eq!((stored.kid, stored.key[0]), (KID_B, 0x0B));
        #[cfg(unix)]
        assert_eq!(mode(&scenario.wvkey_path), 0o600);
        assert_eq!(scenario.license_calls(), 1);
        assert_eq!(scenario.ranges().await, ["bytes=0-"]);
        scenario.assert_no_tmp_files();
    }

    /// Without a key id in the MPD the head of the content file decides.
    #[tokio::test]
    async fn missing_mpd_kid_is_read_from_the_init_segment() {
        let scenario = Scenario::new(KID_B).await;
        let (_, _, chosen) = scenario.run(None, false, two_key_license()).await.unwrap();
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        assert_eq!(scenario.ranges().await, ["bytes=0-1048575", "bytes=0-"]);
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
        assert!(scenario.ranges().await.is_empty());
    }

    /// The MPD names one key id, the served file uses another: the finished
    /// `.part` is not published and no sidecar is written.
    #[tokio::test]
    async fn track_kid_contradicting_the_mpd_is_not_published() {
        let scenario = Scenario::new(KID_A).await;
        let error = scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("different key id"), "{error}");
        assert!(!scenario.enc_path.exists());
        assert!(!scenario.wvkey_path.exists());
    }

    /// … and a previous file/key pair survives that untouched.
    #[tokio::test]
    async fn kid_mismatch_keeps_the_previous_pair() {
        let scenario = Scenario::new(KID_A).await;
        // The previous pair: an older encode under a third key id.
        let kid_c = [0xC3; 16];
        let old_media = cenc::fixtures::cenc_file(kid_c, 16);
        std::fs::write(&scenario.enc_path, &old_media).unwrap();
        write_wvkey(&scenario.wvkey_path, &key(kid_c, 0x0C)).unwrap();
        let old_sidecar = std::fs::read(&scenario.wvkey_path).unwrap();

        assert!(
            scenario
                .run(Some(KID_B), false, two_key_license())
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&scenario.enc_path).unwrap(), old_media);
        assert_eq!(std::fs::read(&scenario.wvkey_path).unwrap(), old_sidecar);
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
        // The synthetic token's `exp` is 1 ms; the clock stands before it.
        let error = remote_track_kid(
            &format!("{}/{token}/book.mp4?ss_sec=20", server.uri()),
            &Expiry::with_clock(None, || 0),
        )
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
    /// `--force`. Without `--force` the file stays: the only media request
    /// is the one-byte size probe.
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
            let expected = if force { "bytes=0-" } else { "bytes=0-0" };
            assert_eq!(scenario.ranges().await, [expected]);
            scenario.assert_no_tmp_files();
        }
    }

    /// The state after a crash between the media rename and the sidecar
    /// write: a complete file without (or with a damaged) sidecar. The
    /// size probe and the key repair are all that is needed.
    #[tokio::test]
    async fn missing_or_damaged_sidecar_is_repaired_without_a_transfer() {
        for damaged in [false, true] {
            let scenario = Scenario::new(KID_B).await;
            std::fs::write(&scenario.enc_path, &scenario.media).unwrap();
            if damaged {
                std::fs::write(&scenario.wvkey_path, b"{ torn").unwrap();
            }
            let (outcome, _, _) = scenario
                .run(Some(KID_B), false, two_key_license())
                .await
                .unwrap();
            assert!(matches!(outcome, DownloadOutcome::AlreadyComplete));
            let stored = read_wvkey(&scenario.wvkey_path).unwrap();
            assert_eq!((stored.kid, stored.key[0]), (KID_B, 0x0B));
            assert_eq!(scenario.ranges().await, ["bytes=0-0"]);
        }
    }

    /// Running twice: the second run needs the size probe and nothing else
    /// — no license, no transfer (the `--no-db-write --dir` case, where no
    /// database record can short-cut the title).
    #[tokio::test]
    async fn second_run_only_probes_the_size() {
        let scenario = Scenario::new(KID_B).await;
        scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        let (outcome, _, chosen) = scenario.run(Some(KID_B), false, Vec::new()).await.unwrap();
        assert!(matches!(outcome, DownloadOutcome::AlreadyComplete));
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        assert_eq!(scenario.license_calls(), 1);
        assert_eq!(scenario.ranges().await, ["bytes=0-", "bytes=0-0"]);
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
            .run(Some(KID_B), false, two_key_license())
            .await
            .err()
            .unwrap();
        // The failure is the transfer's, not an earlier step's.
        assert!(error.to_string().contains("500"), "{error}");
        assert_eq!(scenario.license_calls(), 1);
        assert_eq!(scenario.ranges().await, ["bytes=0-"]);
        assert_eq!(std::fs::read(&scenario.enc_path).unwrap(), old_media);
        assert_eq!(std::fs::read(&scenario.wvkey_path).unwrap(), old_sidecar);
        scenario.assert_no_tmp_files();
    }

    /// A complete file of another key id is replaced even at the **same
    /// size** — without `--force`, and without a size probe that could
    /// only confirm the misleading size. Medium first, then the sidecar.
    #[tokio::test]
    async fn file_of_another_key_id_is_replaced_at_equal_size() {
        let scenario = Scenario::new(KID_B).await;
        let old_media = cenc::fixtures::cenc_file(KID_A, 64);
        assert_eq!(old_media.len(), scenario.media.len());
        std::fs::write(&scenario.enc_path, &old_media).unwrap();
        write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();

        let (outcome, path, chosen) = scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        assert!(matches!(outcome, DownloadOutcome::Downloaded));
        assert_eq!(std::fs::read(&path).unwrap(), scenario.media);
        assert_eq!((chosen.kid, chosen.key[0]), (KID_B, 0x0B));
        let stored = read_wvkey(&scenario.wvkey_path).unwrap();
        assert_eq!((stored.kid, stored.key[0]), (KID_B, 0x0B));
        assert_eq!(scenario.ranges().await, ["bytes=0-"]);
    }

    /// A destination that is no readable CENC file (e.g. cut off inside
    /// its header by the pre-fix transfer) is replaced as well.
    #[tokio::test]
    async fn unreadable_destination_is_replaced() {
        let scenario = Scenario::new(KID_B).await;
        std::fs::write(&scenario.enc_path, &scenario.media[..20]).unwrap();
        let (outcome, path, _) = scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        assert!(matches!(outcome, DownloadOutcome::Downloaded));
        assert_eq!(std::fs::read(&path).unwrap(), scenario.media);
    }

    /// A recorded original that is worked on again keeps its place — but
    /// only when the title is still delivered in its format.
    #[test]
    fn recorded_original_keeps_its_destination() {
        let planned = PathBuf::from("/new/Title.AAC_44_128.cenc");
        let recorded = RecordedCenc {
            path: PathBuf::from("/old/Titel.AAC_44_128.cenc"),
            content_format: "AAC_44_128".into(),
        };
        assert_eq!(
            cenc_destination(planned.clone(), Some(&recorded), "AAC_44_128"),
            recorded.path
        );
        assert_eq!(
            cenc_destination(planned.clone(), Some(&recorded), "AAC_44_131"),
            planned
        );
        assert_eq!(
            cenc_destination(planned.clone(), None, "AAC_44_128"),
            planned
        );
    }

    /// The offline pair check that `db downloads check` and the pre-skip
    /// repair share.
    #[test]
    fn cenc_pair_check_tells_the_findings_apart() {
        let dir = tempfile::tempdir().unwrap();
        let cenc_path = dir.path().join("Book.AAC_44_128.cenc");
        let wvkey_path = dir.path().join("Book.AAC_44_128.wvkey");
        std::fs::write(&cenc_path, cenc::fixtures::cenc_file(KID_B, 8)).unwrap();

        assert_eq!(
            check_cenc_pair(&cenc_path),
            [CencPairProblem::SidecarMissing]
        );
        write_wvkey(&wvkey_path, &key(KID_B, 0x0B)).unwrap();
        assert_eq!(check_cenc_pair(&cenc_path), []);
        write_wvkey(&wvkey_path, &key(KID_A, 0x0A)).unwrap();
        assert_eq!(check_cenc_pair(&cenc_path), [CencPairProblem::KeyMismatch]);
        std::fs::write(&wvkey_path, b"{ torn").unwrap();
        assert_eq!(
            check_cenc_pair(&cenc_path),
            [CencPairProblem::SidecarInvalid]
        );

        // An unreadable track is its own finding, next to a sidecar one.
        std::fs::write(&cenc_path, b"not an mp4").unwrap();
        assert_eq!(
            check_cenc_pair(&cenc_path),
            [
                CencPairProblem::TrackUnreadable,
                CencPairProblem::SidecarInvalid
            ]
        );
        write_wvkey(&wvkey_path, &key(KID_B, 0x0B)).unwrap();
        assert_eq!(
            check_cenc_pair(&cenc_path),
            [CencPairProblem::TrackUnreadable]
        );
        // A file that needs two keys cannot be served by one sidecar.
        let two_keys = cenc::fixtures::init_segment(&[
            cenc::fixtures::trak(b"soun", &[cenc::fixtures::enca(KID_A)]),
            cenc::fixtures::trak(b"soun", &[cenc::fixtures::enca(KID_B)]),
        ]);
        std::fs::write(&cenc_path, two_keys).unwrap();
        assert_eq!(
            check_cenc_pair(&cenc_path),
            [CencPairProblem::TrackUnreadable]
        );
    }

    /// `before_change` fires exactly when an existing finished pair is
    /// about to change — and before it does.
    #[tokio::test]
    async fn pair_changes_are_announced_before_they_happen() {
        // Nothing existed, or the pair is intact: no change to announce.
        let scenario = Scenario::new(KID_B).await;
        scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        scenario.run(Some(KID_B), false, Vec::new()).await.unwrap();
        assert_eq!(scenario.change_reasons(), []);

        // A lost sidecar proves nothing about earlier decrypts.
        std::fs::remove_file(&scenario.wvkey_path).unwrap();
        scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        assert_eq!(scenario.change_reasons(), []);

        // The pre-fix state: the right file with the wrong key.
        write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();
        let wrong_sidecar = std::fs::read(&scenario.wvkey_path).unwrap();
        scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        {
            let changes = scenario.changes.lock().unwrap();
            assert_eq!(changes.len(), 1);
            let (reason, destination, sidecar) = &changes[0];
            assert_eq!(*reason, PairChange::WrongKeyReplaced);
            // At that moment the pair was still the old one.
            assert_eq!(destination.as_deref(), Some(scenario.media.as_slice()));
            assert_eq!(sidecar.as_deref(), Some(wrong_sidecar.as_slice()));
        }
        assert_eq!(read_wvkey(&scenario.wvkey_path).unwrap().kid, KID_B);

        // `--force` replaces the source.
        scenario.changes.lock().unwrap().clear();
        scenario.run(Some(KID_B), true, Vec::new()).await.unwrap();
        assert_eq!(scenario.change_reasons(), [PairChange::SourceReplaced]);

        // A file of another key id is replaced: announced with the old
        // file still in place.
        let scenario = Scenario::new(KID_B).await;
        let old_media = cenc::fixtures::cenc_file(KID_A, 64);
        std::fs::write(&scenario.enc_path, &old_media).unwrap();
        write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();
        scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
        let changes = scenario.changes.lock().unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].0, PairChange::SourceReplaced);
        assert_eq!(changes[0].1.as_deref(), Some(old_media.as_slice()));
    }

    /// When the invalidation fails, the pair is left as it was.
    #[tokio::test]
    async fn failed_invalidation_changes_nothing() {
        let scenario = Scenario::new(KID_B).await;
        std::fs::write(&scenario.enc_path, &scenario.media).unwrap();
        write_wvkey(&scenario.wvkey_path, &key(KID_A, 0x0A)).unwrap();
        let wrong_sidecar = std::fs::read(&scenario.wvkey_path).unwrap();
        let identity = ContentIdentity {
            version_tag: "acr:1".into(),
            file_version: None,
        };
        let error = download_cenc_with_key(
            &CencJob {
                stream: &scenario.stream(Some(KID_B)),
                enc_path: &scenario.enc_path,
                wvkey_path: &scenario.wvkey_path,
                identity: Some(&identity),
                expiry: &Expiry::unknown(),
                lock_dir: &scenario._dir.path().join("locks"),
                force: false,
                mp: None,
            },
            || async { Ok((two_key_license(), KeySource::Fresh)) },
            |_| async { Err(anyhow!("database is locked")) },
            |outcome, path, key| async move { Ok((outcome, path, key)) },
        )
        .await
        .err()
        .unwrap();
        assert!(error.to_string().contains("database is locked"), "{error}");
        assert_eq!(std::fs::read(&scenario.wvkey_path).unwrap(), wrong_sidecar);
        assert_eq!(std::fs::read(&scenario.enc_path).unwrap(), scenario.media);
    }

    /// What follows the settled pair — recording, decrypting, removing the
    /// source — runs while the destination's lock is still held.
    #[tokio::test]
    async fn settled_pair_is_handled_under_the_lock() {
        let scenario = Scenario::new(KID_B).await;
        let identity = ContentIdentity {
            version_tag: "acr:1".into(),
            file_version: None,
        };
        let lock_dir = scenario._dir.path().join("locks");
        let busy_inside = download_cenc_with_key(
            &CencJob {
                stream: &scenario.stream(Some(KID_B)),
                enc_path: &scenario.enc_path,
                wvkey_path: &scenario.wvkey_path,
                identity: Some(&identity),
                expiry: &Expiry::unknown(),
                lock_dir: &lock_dir,
                force: false,
                mp: None,
            },
            || async { Ok((two_key_license(), KeySource::Fresh)) },
            |_| async { Ok(()) },
            |_, path, _| {
                let lock_dir = &lock_dir;
                async move {
                    // The pair is finished …
                    assert!(path.is_file());
                    // … and nobody else gets at it.
                    let second: Result<()> =
                        with_target_lock(lock_dir, &path, || async { Ok(()) }).await;
                    Ok(second.is_err())
                }
            },
        )
        .await
        .unwrap();
        assert!(
            busy_inside,
            "the lock must be held while the pair is handled"
        );
        // Released afterwards.
        let after: Result<()> =
            with_target_lock(&lock_dir, &scenario.enc_path, || async { Ok(()) }).await;
        after.unwrap();
    }

    /// `--decrypt` for a recorded original that was not downloaded in this
    /// run: decrypted locally with its key sidecar — no server involved. A
    /// pair that does not fit is left alone.
    #[cfg(unix)]
    #[tokio::test]
    async fn recorded_pair_is_decrypted_locally() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "version = 1\n").unwrap();
        let ctx = Ctx::with_dir(dir.path().to_path_buf(), Default::default()).unwrap();
        // A stand-in for ffmpeg: writes the key it was given to its output
        // (the last argument).
        let tool_path = dir.path().join("tool");
        std::fs::write(
            &tool_path,
            "#!/bin/sh\nfor last; do :; done\nwhile [ \"$1\" != -decryption_key ]; do shift; done\n\
             printf %s \"$2\" > \"$last\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&tool_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tool = Tool::Ffmpeg(tool_path);
        let enc = dir.path().join("Book.AAC_44_128.cenc");
        let wvkey = dir.path().join("Book.AAC_44_128.wvkey");
        let out = dir.path().join("Book.AAC_44_128.m4b");
        let locks = dir.path().join("locks");
        let recorded_size = std::cell::Cell::new(None);
        let decrypt = |keep_source: bool| {
            let (ctx, tool, enc, locks) = (&ctx, &tool, &enc, &locks);
            let recorded_size = &recorded_size;
            async move {
                decrypt_recorded(
                    ctx,
                    "de",
                    tool,
                    "B0EXAMPLE1",
                    enc,
                    locks,
                    "AAC_44_128",
                    "widevine-aac-high",
                    recorded_size.get(),
                    keep_source,
                    false,
                    // No database in this test.
                    true,
                )
                .await
                .unwrap()
            }
        };
        std::fs::write(&enc, cenc::fixtures::cenc_file(KID_B, 8)).unwrap();

        // A sidecar of another key id: nothing is decrypted.
        write_wvkey(&wvkey, &key(KID_A, 0x0A)).unwrap();
        assert_eq!(decrypt(true).await, None);
        assert!(!out.exists());

        // The fitting pair, but the file lost bytes since it was recorded:
        // not decrypted either.
        write_wvkey(&wvkey, &key(KID_B, 0x0B)).unwrap();
        let size = std::fs::metadata(&enc).unwrap().len();
        recorded_size.set(Some(size + 1));
        assert_eq!(decrypt(true).await, None);
        assert!(!out.exists());

        // The fitting pair: decrypted next to the source, with its key.
        recorded_size.set(Some(size));
        let done = decrypt(true).await;
        assert_eq!(
            done,
            Some((("decrypted".to_owned(), out.display().to_string()), false))
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "0b".repeat(16));
        assert!(enc.exists() && wvkey.exists());

        // `--remove-source` takes the pair away afterwards.
        let done = decrypt(false).await;
        assert_eq!(done.map(|(_, removed)| removed), Some(true));
        assert!(out.exists());
        assert!(!enc.exists() && !wvkey.exists());
    }

    /// A destination that is being downloaded by another process is
    /// reported at once; nothing is requested.
    #[tokio::test]
    async fn locked_destination_is_reported_as_busy() {
        let scenario = Scenario::new(KID_B).await;
        let lock_dir = scenario._dir.path().join("locks");
        let held: Result<()> = with_target_lock(&lock_dir, &scenario.enc_path, || async {
            let error = scenario
                .run(Some(KID_B), false, two_key_license())
                .await
                .err()
                .unwrap();
            assert!(error.to_string().contains("already running"), "{error}");
            Ok(())
        })
        .await;
        held.unwrap();
        assert!(scenario.ranges().await.is_empty());
        assert_eq!(scenario.license_calls(), 0);
        // Once the first holder is done the destination is free again.
        scenario
            .run(Some(KID_B), false, two_key_license())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn expired_url_stops_before_any_media_request() {
        let scenario = Scenario::new(KID_B).await;
        let token = crate::downloader::expiry::token_segment(&serde_json::json!({"exp": 1000}));
        let mut stream = scenario.stream(None);
        stream.content_url = format!("{}/{token}/book.mp4", scenario.server.uri());
        let error = download_cenc_with_key(
            &CencJob {
                stream: &stream,
                enc_path: &scenario.enc_path,
                wvkey_path: &scenario.wvkey_path,
                identity: None,
                expiry: &Expiry::with_clock(None, || 1000),
                lock_dir: &scenario._dir.path().join("locks"),
                force: false,
                mp: None,
            },
            || async { Ok((two_key_license(), KeySource::Fresh)) },
            |_| async { Ok(()) },
            |outcome, path, key| async move { Ok((outcome, path, key)) },
        )
        .await
        .err()
        .unwrap();
        assert!(error.to_string().contains("URL expired"), "{error}");
        assert!(!error.to_string().contains(&token), "{error}");
        assert!(scenario.ranges().await.is_empty());
    }

    #[test]
    fn decrypted_ext_by_content_format() {
        for (format, ext) in [
            ("AAC_44_128", "m4b"),  // AAC-LC
            ("XHE_44_137", "m4b"),  // xHE-AAC
            ("EC3_48_768", "m4b"),  // E-AC-3 JOC
            ("EC3", "m4b"),         // same codec, no format suffix
            ("EC30_48_768", "mp4"), // not EC-3
            ("AC4_48_326", "mp4"),  // AC-4
            ("AUD_44_128", "mp4"),  // a codec the MPD did not name
        ] {
            assert_eq!(decrypted_ext(format), ext, "{format}");
        }
    }

    /// The filename convention does not invalidate an existing EC-3 record.
    /// A forced decrypt updates the same record to the new `.m4b` path and
    /// leaves the old `.mp4` on disk, untracked (hence visible to orphans).
    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_ec3_mp4_record_skips_until_forced() {
        use crate::commands::{Command as _, account::AccountCommand};
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        std::fs::create_dir(&config_dir).unwrap();
        let legacy = dir.path().join("legacy.json");
        std::fs::write(
            &legacy,
            include_bytes!("../../../../tests/fixtures/legacy_plain.json"),
        )
        .unwrap();
        let import_ctx = Ctx::with_dir(config_dir.clone(), Default::default()).unwrap();
        let matches = AccountCommand
            .clap()
            .try_get_matches_from([
                "account",
                "import",
                legacy.to_str().unwrap(),
                "--name",
                "fixture",
                "--plain",
            ])
            .unwrap();
        AccountCommand.run(&import_ctx, &matches).await.unwrap();
        let mut config = crate::config::Config::load(&config_dir.join("config.toml")).unwrap();
        config.db.dir = Some(dir.path().join("db"));
        let ctx = Ctx::with_config(config_dir, config, Default::default());

        let enc = dir.path().join("Book.EC3_48_768.cenc");
        let wvkey = enc.with_extension("wvkey");
        let old = enc.with_extension("mp4");
        let out = enc.with_extension("m4b");
        let tool_path = dir.path().join("tool");
        // No DRM or media processing: this stand-in just emits a dummy file.
        std::fs::write(
            &tool_path,
            "#!/bin/sh\nfor last; do :; done\nprintf '%s' 'new audio' > \"$last\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&tool_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tool = Tool::Ffmpeg(tool_path);
        std::fs::write(&enc, b"synthetic source").unwrap();
        std::fs::write(&old, b"old audio").unwrap();

        let key = key(KID_B, 0x0B);
        let job = PairDecrypt {
            ctx: &ctx,
            marketplace: "de",
            asin: "B0EXAMPLE1",
            tool: &tool,
            enc: &enc,
            wvkey: &wvkey,
            key: &key,
            format: "EC3_48_768",
            request_kind: "widevine-aac-high",
            keep_source: true,
            force: false,
            no_db_write: false,
        };
        super::super::item::record_download(
            &ctx,
            job.marketplace,
            job.asin,
            None,
            "audio",
            job.format,
            "decrypted",
            job.request_kind,
            &old,
            Some(9),
            false,
        )
        .await
        .unwrap();
        let db = ctx.open_library_db().await.unwrap();

        assert_eq!(decrypt_pair(&job).await.unwrap(), None);
        assert!(!out.exists());
        assert_eq!(
            db.download_entries().await.unwrap()[0].file_path,
            old.to_str().unwrap()
        );

        let forced = PairDecrypt { force: true, ..job };
        assert_eq!(
            decrypt_pair(&forced).await.unwrap(),
            Some((out.clone(), false))
        );
        assert_eq!(std::fs::read(&out).unwrap(), b"new audio");
        assert_eq!(std::fs::read(&old).unwrap(), b"old audio");
        let entries = db.download_entries().await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_path, out.to_str().unwrap());
        assert_eq!(entries[0].content_format, forced.format);
        assert_eq!(entries[0].variant, "decrypted");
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
