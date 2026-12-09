//! Decrypt a downloaded aaxc to a playable m4b (AUD-27), losslessly, via an
//! external tool invoked as a **subprocess** (both tools are GPL-3.0; mere
//! aggregation keeps this MIT crate unaffected — never link/bundle them).
//!
//! Two backends: **aaxclean-cli** (Mbucari, purpose-built, ~2.8× faster than
//! ffmpeg in our benchmark) and **ffmpeg** (`-audible_key/-audible_iv` need
//! ≥ 4.4). `Auto` prefers aaxclean-cli and falls back to ffmpeg. Tool
//! discovery: `AUDIBLE_AAXCLEAN_CLI` / `AUDIBLE_FFMPEG` env override → `PATH`.
//!
//! The content key/iv are passed on the tool's argv but never logged by us.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};

use crate::config::ctx::Ctx;
use crate::config::schema::DecryptBackend;
use crate::db::DownloadRecord;

/// A resolved decrypt tool (its executable path).
pub(super) enum Tool {
    Aaxclean(PathBuf),
    Ffmpeg(PathBuf),
}

impl Tool {
    /// Human label for messages.
    pub(super) fn label(&self) -> &'static str {
        match self {
            Tool::Aaxclean(_) => "aaxclean-cli",
            Tool::Ffmpeg(_) => "ffmpeg",
        }
    }
}

/// Selects the decrypt tool for `backend`, discovering it up front so a
/// missing/too-old tool fails before any download starts.
pub(super) async fn select(backend: DecryptBackend) -> Result<Tool> {
    match backend {
        DecryptBackend::Aaxclean => aaxclean_path()
            .map(Tool::Aaxclean)
            .with_context(|| format!("{NO_AAXCLEAN}{INSTALL_HINT}")),
        DecryptBackend::Ffmpeg => usable_ffmpeg().await,
        DecryptBackend::Auto => {
            if let Some(path) = aaxclean_path() {
                Ok(Tool::Aaxclean(path))
            } else if ffmpeg_path().is_some() {
                usable_ffmpeg().await
            } else {
                bail!(
                    "no decrypt tool found — install aaxclean-cli or ffmpeg (≥ 4.4), \
                     or set AUDIBLE_AAXCLEAN_CLI / AUDIBLE_FFMPEG{INSTALL_HINT}"
                )
            }
        }
    }
}

const NO_AAXCLEAN: &str =
    "aaxclean-cli not found — install it or set AUDIBLE_AAXCLEAN_CLI to its path";

/// Where to obtain a decrypt tool. Empty off Windows, where "install ffmpeg /
/// aaxclean-cli" is already actionable; on Windows the tools are less obvious,
/// so point at winget and the projects' releases.
#[cfg(windows)]
const INSTALL_HINT: &str = " (on Windows: `winget install ffmpeg`, or a gyan.dev \
     build; aaxclean-cli from its GitHub releases)";
#[cfg(not(windows))]
const INSTALL_HINT: &str = "";

/// ffmpeg, but only if it supports the aaxc demuxer (`-audible_key`, ≥ 4.4).
async fn usable_ffmpeg() -> Result<Tool> {
    let path = ffmpeg_path().with_context(|| {
        format!("ffmpeg not found — install it or set AUDIBLE_FFMPEG to its path{INSTALL_HINT}")
    })?;
    match ffmpeg_version(&path).await {
        // Unparsable version (e.g. a git build) → assume recent enough.
        None => Ok(Tool::Ffmpeg(path)),
        Some((major, minor)) if (major, minor) >= (4, 4) => Ok(Tool::Ffmpeg(path)),
        Some((major, minor)) => bail!(
            "ffmpeg {major}.{minor} is too old for aaxc (needs ≥ 4.4 for -audible_key/-audible_iv); \
             use aaxclean-cli or a newer ffmpeg"
        ),
    }
}

fn aaxclean_path() -> Option<PathBuf> {
    tool_path("AUDIBLE_AAXCLEAN_CLI", "aaxclean-cli")
}

fn ffmpeg_path() -> Option<PathBuf> {
    tool_path("AUDIBLE_FFMPEG", "ffmpeg")
}

/// Resolves a tool path: `env_var` override (must exist) → first match on
/// `PATH` (PATHEXT-aware, via [`crate::fsutil::which`]).
fn tool_path(env_var: &str, name: &str) -> Option<PathBuf> {
    crate::fsutil::resolve_with_override(std::env::var_os(env_var), || crate::fsutil::which(name))
}

/// Parses `<ffmpeg> -version` into `(major, minor)`; `None` if unparsable.
async fn ffmpeg_version(path: &Path) -> Option<(u32, u32)> {
    let output = tokio::process::Command::new(path)
        .arg("-version")
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    // First line: "ffmpeg version 5.1.9-0+deb12u1 Copyright ...".
    let token = text.split_whitespace().nth(2)?;
    let digits = token.trim_start_matches(['n', 'N']);
    let mut parts = digits.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts
        .next()?
        .trim_end_matches(|c: char| !c.is_ascii_digit())
        .parse()
        .ok()?;
    Some((major, minor))
}

/// Decrypts `aaxc` to `out` (lossless m4b) using the aaxc content `key`/`iv`.
/// The m4b is written moov-first (faststart) like the source aaxc, so it
/// plays before it is fully transferred (HTTP streaming, e.g. Audiobookshelf).
/// An existing `out` is replaced only by a complete new file; the tool's
/// error is surfaced without the key/iv (see [`execute`]).
pub(super) async fn run(tool: &Tool, aaxc: &Path, key: &str, iv: &str, out: &Path) -> Result<()> {
    execute(tool, out, &[key, iv], |staged| match tool {
        Tool::Aaxclean(path) => {
            let mut cmd = tokio::process::Command::new(path);
            cmd.arg("-f")
                .arg(aaxc)
                .arg("--audible_key")
                .arg(key)
                .arg("--audible_iv")
                .arg(iv)
                .arg("--moov_faststart")
                .arg("-o")
                .arg(staged);
            cmd
        }
        Tool::Ffmpeg(path) => {
            let mut cmd = tokio::process::Command::new(path);
            cmd.arg("-y")
                .arg("-nostdin")
                .arg("-loglevel")
                .arg("error")
                .arg("-audible_key")
                .arg(key)
                .arg("-audible_iv")
                .arg(iv)
                .arg("-i")
                .arg(aaxc)
                .arg("-c")
                .arg("copy")
                .arg("-map_metadata")
                .arg("0")
                .arg("-movflags")
                .arg("+faststart")
                .arg(staged);
            cmd
        }
    })
    .await
}

/// Runs a decrypt tool and maps its outcome (audit 2026-07-18, D10 — the
/// aaxc and CENC paths carried an identical tail).
///
/// - `command` builds the tool's command line for the path it must write
///   to: a staged sibling of `out` ([`staged_output_path`]), which replaces
///   `out` only after the tool succeeded. An existing output — a file
///   decrypted earlier — therefore survives a failed or killed run.
/// - On a non-zero exit the staged file is removed and the error surfaces
///   the tool's stderr/stdout, with every `secrets` value (the key material
///   on the command line, which a tool or wrapper may echo) blanked out.
/// - Stdin is null so the tool never blocks on a prompt, and `FFREPORT` is
///   not passed on: ffmpeg's report file records the whole command line.
/// - A run that is cancelled takes the tool with it: left alone it would
///   keep writing the staged file of the next attempt.
async fn execute(
    tool: &Tool,
    out: &Path,
    secrets: &[&str],
    command: impl FnOnce(&Path) -> tokio::process::Command,
) -> Result<()> {
    let staged = staged_output_path(out);
    // What a killed earlier run left behind.
    let _ = tokio::fs::remove_file(&staged).await;
    let output = command(&staged)
        .stdin(std::process::Stdio::null())
        .env_remove("FFREPORT")
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| format!("could not run {}", tool.label()))?;
    if !output.status.success() {
        let _ = tokio::fs::remove_file(&staged).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = redact_secrets(&pick_error(stderr.trim(), stdout.trim()), secrets);
        bail!("{} failed ({}){detail}", tool.label(), output.status);
    }
    tokio::fs::rename(&staged, out)
        .await
        .with_context(|| format!("moving the decrypted file to {}", out.display()))
}

/// `text` with every occurrence of a secret replaced, in any letter case
/// (the secrets are hex strings; a tool may print them in the other case).
fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    // Shorter than this is no key material but the leftover of a damaged
    // sidecar; blanking a value like "a" would shred the whole message.
    const MIN_SECRET_LEN: usize = 8;
    let mut redacted = text.to_owned();
    for secret in secrets
        .iter()
        .filter(|secret| secret.len() >= MIN_SECRET_LEN)
    {
        let needle = secret.to_ascii_lowercase();
        // ASCII lowercasing keeps every byte offset, so a match in the
        // lowercased copy is the same range in the original.
        let lowered = redacted.to_ascii_lowercase();
        // One pass from left to right: what was put in is never searched
        // again, so a value that happens to occur in the replacement
        // cannot keep the loop going.
        let mut result = String::with_capacity(redacted.len());
        let mut copied = 0;
        while let Some(found) = lowered[copied..].find(&needle) {
            let at = copied + found;
            result.push_str(&redacted[copied..at]);
            result.push_str("<redacted>");
            copied = at + needle.len();
        }
        result.push_str(&redacted[copied..]);
        redacted = result;
    }
    redacted
}

/// Recognizes the recorded E-AC-3 format, including the short FairPlay label.
pub(super) fn is_ec3_format(format: &str) -> bool {
    format == "EC3" || format.starts_with("EC3_")
}

/// E-AC-3 is supported by the MP4 muxer but not the iPod muxer that ffmpeg
/// infers from `.m4b`. Prefer the actual audio codec over the format label;
/// the latter is only a fallback when the original-format metadata is absent
/// or cannot be read.
fn needs_mp4_muxer(input: &Path, content_format: &str) -> bool {
    match crate::widevine::cenc::file_audio_original_format(input) {
        Some(codec) => &codec == b"ec-3",
        None => is_ec3_format(content_format),
    }
}

/// Decrypts a CENC-encrypted MP4 (`input`) to `out` (lossless) using the
/// Widevine content `kid`/`key` (both 32-hex-char / 16 bytes). The output is
/// written moov-first (faststart), as in [`run`], and replaces an existing
/// `out` only when complete; the key never reaches the error (see
/// [`execute`]).
pub(super) async fn run_cenc(
    tool: &Tool,
    input: &Path,
    kid: &str,
    key: &str,
    out: &Path,
    content_format: &str,
) -> Result<()> {
    execute(tool, out, &[key], |staged| match tool {
        Tool::Aaxclean(path) => {
            let mut cmd = tokio::process::Command::new(path);
            cmd.arg("-f")
                .arg(input)
                .arg("--encryption_kid")
                .arg(kid)
                .arg("--encryption_key")
                .arg(key)
                .arg("--moov_faststart")
                .arg("-o")
                .arg(staged);
            cmd
        }
        Tool::Ffmpeg(path) => {
            let mut cmd = tokio::process::Command::new(path);
            // `-decryption_key` is an input (demuxer) option → before `-i`.
            cmd.arg("-y")
                .arg("-nostdin")
                .arg("-loglevel")
                .arg("error")
                .arg("-decryption_key")
                .arg(key)
                .arg("-i")
                .arg(input)
                .arg("-c")
                .arg("copy")
                .arg("-map_metadata")
                .arg("0")
                .arg("-movflags")
                .arg("+faststart");
            if needs_mp4_muxer(input, content_format) {
                cmd.args(["-f", "mp4"]);
            }
            cmd.arg(staged);
            cmd
        }
    })
    .await
}

/// Marks the staged output of a decrypt in its file name.
const STAGED_WORD: &str = "decrypting";

/// The temp path a decrypt writes to before it replaces `out`: a hidden
/// sibling `.<tag>.decrypting.<ext>`. The tag is derived from the output's
/// name, so the path stays short whatever the title's length, is the same
/// on every run (a leftover is found and replaced) and differs per output.
/// The extension stays: the tools derive the container format from it.
fn staged_output_path(out: &Path) -> PathBuf {
    use sha2::Digest as _;
    let name = out.file_name().unwrap_or_default();
    let tag = hex::encode(&sha2::Sha256::digest(name.as_encoded_bytes())[..8]);
    let staged = match out.extension() {
        Some(ext) => format!(".{tag}.{STAGED_WORD}.{}", ext.to_string_lossy()),
        None => format!(".{tag}.{STAGED_WORD}"),
    };
    out.with_file_name(staged)
}

/// Whether `name` is the staged output of a decrypt — one that is running,
/// or one a killed run left behind (the next decrypt of that file replaces
/// it).
pub(super) fn is_staged_output(name: &str) -> bool {
    let mut parts = name.split('.');
    let (Some(""), Some(tag), Some(word)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    tag.len() == 16
        && tag.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && word == STAGED_WORD
        // Nothing, or exactly the extension.
        && parts.count() <= 1
}

/// Runs the decrypt step for one item (AUD-27): turns its downloaded audio
/// into a playable file recorded under the `decrypted` kind. Returns
/// `((\"decrypted\", path), audio_superseded)` — `audio_superseded` is true
/// when the obsolete `audio` record was dropped (the caller drops it from the
/// run summary too). `None` when there is nothing to do.
///
/// Two sources of truth, per audio source (AUD-94): for audio downloaded
/// *this run*, this run's license is authoritative (`audio_format` +
/// `request_kind` describe the fresh download). For a *previously recorded*
/// aaxc, its `downloads` row is authoritative for both — this run's license
/// may belong to a newer encode, and the run's `request_kind` is empty when
/// the audio target was skipped. The file name is only a last-resort format
/// fallback.
///
/// `choice` says which recorded original the run means when several are on
/// disk ([`decrypt_source`]).
#[allow(clippy::too_many_arguments)]
pub(super) async fn decrypt_item(
    ctx: &Ctx,
    marketplace: &str,
    tool: &Tool,
    asin: &str,
    downloaded: Option<&Path>,
    audio_format: Option<String>,
    request_kind: &str,
    choice: SourceChoice<'_>,
    keep_source: bool,
    force: bool,
    no_db_write: bool,
) -> Result<Option<((String, String), bool)>> {
    // The audio file: freshly downloaded this run, else the recorded aaxc
    // (whose row supplies the authoritative content_format + request_kind).
    // `--no-db-write` never falls back to a recorded aaxc: the record points
    // into the managed download_dir and the decrypt would write the m4b next
    // to it, breaking the isolation promise. (Unreachable in practice — with
    // the record skip disabled the audio is always downloaded this run.)
    let (audio, request_kind, recorded_format, recorded_size) = match downloaded {
        Some(path) => (path.to_path_buf(), request_kind.to_owned(), None, None),
        None if no_db_write => return Ok(None),
        None => match recorded_audio(ctx, marketplace, asin, choice).await {
            Some(record) => (
                PathBuf::from(&record.file_path),
                record.request_kind,
                Some(record.content_format),
                record.file_size,
            ),
            None => return Ok(None),
        },
    };
    if !audio.exists() {
        eprintln!(
            "{asin}: cannot decrypt — {} is not on disk (re-run with --kind audio)",
            audio.display()
        );
        return Ok(None);
    }
    let format = match recorded_format {
        Some(format) => format,
        None => audio_format.unwrap_or_else(|| aaxc_format(&audio)),
    };

    match audio.extension().and_then(|e| e.to_str()) {
        Some("aaxc") => {
            decrypt_aaxc(
                ctx,
                marketplace,
                tool,
                asin,
                &audio,
                &format,
                &request_kind,
                keep_source,
                force,
                no_db_write,
            )
            .await
        }
        // Plain mp3/m4a is already the playable, DRM-free file and was recorded
        // as (audio, original) by the download — nothing to decrypt. Both are
        // already covered by `db downloads list --kind audio`. (Some podcast
        // episodes arrive as AAC-in-MP4 → .m4a, AUD-159.)
        Some(kind @ ("mp3" | "m4a")) => {
            eprintln!("{asin}: audio is already a playable {kind} — no decryption needed");
            Ok(None)
        }
        // A recorded Widevine original that this run did not download: its
        // key sidecar is on disk, so it is decrypted locally.
        Some("cenc") => {
            super::widevine::decrypt_recorded(
                ctx,
                marketplace,
                tool,
                asin,
                &audio,
                &super::download_lock_dir(ctx),
                &format,
                &request_kind,
                recorded_size,
                keep_source,
                force,
                no_db_write,
            )
            .await
        }
        // A recorded FairPlay original that this run did not download: its key
        // sidecar is on disk, so it is decrypted locally (this run's download
        // decrypts inline instead).
        Some("fpcenc") => {
            super::fairplay::decrypt_recorded(
                ctx,
                marketplace,
                tool,
                asin,
                &audio,
                &super::download_lock_dir(ctx),
                &format,
                &request_kind,
                recorded_size,
                keep_source,
                force,
                no_db_write,
            )
            .await
        }
        _ => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
async fn decrypt_aaxc(
    ctx: &Ctx,
    marketplace: &str,
    tool: &Tool,
    asin: &str,
    aaxc: &Path,
    format: &str,
    request_kind: &str,
    keep_source: bool,
    force: bool,
    no_db_write: bool,
) -> Result<Option<((String, String), bool)>> {
    let out = aaxc.with_extension("m4b");
    if !force && !no_db_write && decrypted_recorded(ctx, marketplace, asin, format).await? {
        eprintln!("skipping decrypt — {format} already decrypted (use --force)");
        return Ok(None);
    }

    // Key/iv from the `<name>.voucher` sidecar written next to the audio.
    // `download --decrypt` always fetches audio first, so it is present; a
    // future standalone `audible decrypt` would regenerate it from the stored
    // license when the sidecar is gone.
    // The sidecar location comes from the shared extension map (AUD-99);
    // this branch only ever sees .aaxc inputs, which always have one.
    let Some(voucher) = crate::naming::sidecar_path(aaxc) else {
        eprintln!(
            "{asin}: cannot decrypt {} — not an encrypted original",
            aaxc.display()
        );
        return Ok(None);
    };

    // Under the source's lock — the one its download holds as well: a
    // second decrypt of the same file would share the staged output,
    // `--remove-source` deletes the source, and the key must be the one of
    // the file that is read.
    let lock_dir = super::download_lock_dir(ctx);
    crate::downloader::cenc::with_target_lock(&lock_dir, aaxc, || async {
        let Some((key, iv)) = usable_voucher(&voucher) else {
            // The two states `db downloads check` tells apart, with its
            // advice: a recorded audio is skipped unless forced. A damaged
            // sidecar never reaches a tool — its error would only describe
            // the tool's argument parser.
            let state = if voucher.exists() {
                "is damaged"
            } else {
                "is missing"
            };
            eprintln!(
                "{asin}: cannot decrypt — the key/iv sidecar at {} {state} \
                 (re-fetch with `audible download --force`)",
                voucher.display()
            );
            return Ok(None);
        };
        eprintln!("decrypting {} with {} …", aaxc.display(), tool.label());
        run(tool, aaxc, &key, &iv, &out)
            .await
            .with_context(|| format!("decrypting {}", aaxc.display()))?;

        let source_removed = settle_decrypted(&Decrypted {
            ctx,
            marketplace,
            asin,
            source: aaxc,
            sidecar: &voucher,
            out: &out,
            format,
            request_kind,
            keep_source,
            no_db_write,
        })
        .await?;
        Ok(Some((
            ("decrypted".into(), out.display().to_string()),
            source_removed,
        )))
    })
    .await
}

/// A finished decrypt: what was decrypted into what.
pub(super) struct Decrypted<'a> {
    pub(super) ctx: &'a Ctx,
    pub(super) marketplace: &'a str,
    pub(super) asin: &'a str,
    /// The encrypted file and its key sidecar.
    pub(super) source: &'a Path,
    pub(super) sidecar: &'a Path,
    /// The playable file.
    pub(super) out: &'a Path,
    pub(super) format: &'a str,
    pub(super) request_kind: &'a str,
    pub(super) keep_source: bool,
    pub(super) no_db_write: bool,
}

/// Records a decrypted file and, with `--remove-source`, deletes the source
/// with its key sidecar and drops the source's record. Returns whether the
/// source is gone — the caller then takes it out of the run summary.
pub(super) async fn settle_decrypted(done: &Decrypted<'_>) -> Result<bool> {
    let Decrypted {
        ctx,
        marketplace,
        asin,
        format,
        no_db_write,
        ..
    } = *done;
    let size = std::fs::metadata(done.out).ok().map(|meta| meta.len());
    // The decrypted file is audio too — same kind, variant = decrypted.
    super::item::record_download(
        ctx,
        marketplace,
        asin,
        None,
        "audio",
        format,
        "decrypted",
        done.request_kind,
        done.out,
        size,
        no_db_write,
    )
    .await?;
    if done.keep_source {
        return Ok(false);
    }
    match tokio::fs::remove_file(done.source).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            // A source that is still there keeps its key and its record:
            // it stays usable, and the database keeps knowing it.
            ctx.warn(
                "delete_failed",
                format!(
                    "{asin}: could not remove {} ({error}) — keeping it with its key",
                    done.source.display()
                ),
            );
            return Ok(false);
        }
    }
    // The key of a source that is gone: a leftover is named, not hidden.
    match tokio::fs::remove_file(done.sidecar).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => ctx.warn(
            "delete_failed",
            format!(
                "{asin}: could not remove the key {} ({error})",
                done.sidecar.display()
            ),
        ),
    }
    // Drop the now-obsolete (audio, original) record so the DB keeps no
    // ghost path (reorganize never tries to move a deleted source); the
    // decrypted row marks the item as downloaded.
    drop_original_record(ctx, marketplace, asin, format, no_db_write).await?;
    Ok(true)
}

/// Removes the `(audio, original)` record after its aaxc was deleted
/// (`--remove-source`): the tool never leaves a `downloaded` row for a file
/// it removed itself. The `decrypted` row — same content_format and
/// request_kind — keeps the item recorded for the format-aware skip. A
/// no-op under `--no-db-write` (there is no record to drop, and existing
/// records must stay untouched). A failed drop propagates: the database
/// would keep a `downloaded` row for a file this run just deleted, and
/// the run must not report that state with exit 0.
pub(super) async fn drop_original_record(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    content_format: &str,
    no_db_write: bool,
) -> Result<()> {
    let failure = "the aaxc was decrypted and removed, but dropping its database record \
                   failed — the record now points at a deleted file";
    drop_audio_record(
        ctx,
        marketplace,
        asin,
        content_format,
        "original",
        no_db_write,
        failure,
    )
    .await
}

/// Drops the `(audio, decrypted)` record of one format: the file it points
/// to was produced from a source or key that is being replaced. The file
/// itself stays until a new decrypt succeeds. A no-op under
/// `--no-db-write`.
pub(super) async fn drop_decrypted_record(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    content_format: &str,
    no_db_write: bool,
) -> Result<()> {
    let failure = "could not invalidate the record of the previously decrypted file";
    drop_audio_record(
        ctx,
        marketplace,
        asin,
        content_format,
        "decrypted",
        no_db_write,
        failure,
    )
    .await
}

/// Deletes one audio record (`variant` of `content_format`), unless
/// `--no-db-write`. `failure` is what an error says after the ASIN.
async fn drop_audio_record(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    content_format: &str,
    variant: &str,
    no_db_write: bool,
    failure: &str,
) -> Result<()> {
    if no_db_write {
        return Ok(());
    }
    let context = || format!("{asin}: {failure}");
    let db = ctx.open_library_db().await.with_context(context)?;
    let key = (
        asin.to_owned(),
        marketplace.to_owned(),
        "audio".to_owned(),
        content_format.to_owned(),
        variant.to_owned(),
    );
    db.delete_downloads(vec![key]).await.with_context(context)?;
    Ok(())
}

/// Whether the `.voucher` sidecar at `path` can decrypt its aaxc: readable,
/// and key and iv are 16 bytes of hex each — what the tools insist on.
/// Offline and read-only; for `db downloads check`.
pub(crate) fn voucher_is_usable(path: &Path) -> bool {
    usable_voucher(path).is_some()
}

/// Key and iv of the `.voucher` sidecar at `path`, when a decrypt tool can
/// take them: 16 bytes of hex each. `None` if absent, unreadable or damaged.
fn usable_voucher(path: &Path) -> Option<(String, String)> {
    let is_value = |value: &str| value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit());
    read_keyfile(path).filter(|(key, iv)| is_value(key) && is_value(iv))
}

/// Reads the `{ "key", "iv" }` voucher sidecar. `None` if absent/unreadable.
/// The values are sensitive and never logged.
fn read_keyfile(path: &Path) -> Option<(String, String)> {
    #[derive(serde::Deserialize)]
    struct KeyIv {
        key: String,
        iv: String,
    }
    let text = std::fs::read_to_string(path).ok()?;
    let parsed: KeyIv = serde_json::from_str(&text).ok()?;
    Some((parsed.key, parsed.iv))
}

/// The content-format segment of an audio file name (`<base>.<format>.<ext>`
/// → `<format>`), a fallback when no license format is available. Empty when
/// there is none.
fn aaxc_format(audio: &Path) -> String {
    audio
        .file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| stem.rsplit_once('.').map(|(_, format)| format.to_owned()))
        .unwrap_or_default()
}

/// Whether a `decrypted` audio row for exactly this `content_format` is
/// recorded (AUD-95: keyed by format, so one format's playable file does not
/// block decrypting another format of the same title). A database error
/// propagates — answering "not recorded" would re-run a whole decrypt.
pub(super) async fn decrypted_recorded(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    content_format: &str,
) -> Result<bool> {
    let db = ctx
        .open_library_db()
        .await
        .context("could not consult the download records (skip check)")?;
    let records = db
        .download_records_variant(
            asin.to_owned(),
            marketplace.to_owned(),
            "audio".to_owned(),
            "decrypted".to_owned(),
        )
        .await
        .context("could not consult the download records (skip check)")?;
    Ok(records
        .iter()
        .any(|record| record.content_format == content_format))
}

/// The recorded `(audio, original)` download to decrypt whose file still
/// exists on disk, if any (see [`decrypt_source`]).
async fn recorded_audio(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    choice: SourceChoice<'_>,
) -> Option<DownloadRecord> {
    let db = ctx.open_library_db().await.ok()?;
    let records = db
        .download_records_variant(
            asin.to_owned(),
            marketplace.to_owned(),
            "audio".to_owned(),
            "original".to_owned(),
        )
        .await
        .ok()?;
    decrypt_source(records, choice)
}

/// Which recorded original a run means that did not download the audio
/// itself.
#[derive(Clone, Copy)]
pub(super) struct SourceChoice<'a> {
    /// The request kinds the run's audio request can resolve to.
    pub(super) kinds: &'a [String],
    /// `--widevine`: only a Widevine original will do — not an aaxc of the
    /// same title.
    pub(super) widevine: bool,
}

/// The decrypt source among the recorded originals. The originals this
/// run's request resolves to come first — another quality of the title may
/// be on disk as well; among them, and failing them among the rest,
/// [`first_on_disk`] decides. With `--widevine` it is the on-disk `.cenc`
/// of the request and nothing else.
///
/// A `.cenc` that cannot be decrypted as it is — its key sidecar does not
/// fit, or the file no longer has its recorded size — is the last choice
/// among the request's originals: a usable download of the request (the
/// title in the format it is delivered in by now) must not wait behind
/// it.
fn decrypt_source(
    records: Vec<DownloadRecord>,
    choice: SourceChoice<'_>,
) -> Option<DownloadRecord> {
    let (requested, other): (Vec<_>, Vec<_>) = records
        .into_iter()
        .partition(|record| choice.kinds.contains(&record.request_kind));
    let (mut requested, broken): (Vec<_>, Vec<_>) = requested.into_iter().partition(|record| {
        let path = Path::new(&record.file_path);
        !(record.file_path.ends_with(".cenc")
            && path.is_file()
            && super::widevine::cenc_repair_reason(path, record.file_size).is_some())
    });
    requested.extend(broken);
    if choice.widevine {
        return requested.into_iter().find(|record| {
            record.file_path.ends_with(".cenc") && Path::new(&record.file_path).exists()
        });
    }
    first_on_disk(requested).or_else(|| first_on_disk(other))
}

/// The decrypt source among the recorded originals: the first on-disk
/// `.aaxc` — with multi-format coexistence a `.cenc`/`.mp3` original may sit
/// next to it (AUD-96) — else the first on-disk record, so an mp3-only item
/// still reports "already playable".
fn first_on_disk(records: Vec<DownloadRecord>) -> Option<DownloadRecord> {
    let mut fallback = None;
    for record in records {
        if !Path::new(&record.file_path).exists() {
            continue;
        }
        if record.file_path.ends_with(".aaxc") {
            return Some(record);
        }
        if fallback.is_none() {
            fallback = Some(record);
        }
    }
    fallback
}

/// Picks a short error detail: the first 3 lines of stderr that show any
/// text ([`visible_text`]), else those of stdout.
fn pick_error(stderr: &str, stdout: &str) -> String {
    let brief = |source: &str| -> Vec<String> {
        source
            .lines()
            .map(visible_text)
            .filter(|line| !line.is_empty())
            .take(3)
            .collect()
    };
    let mut lines = brief(stderr);
    if lines.is_empty() {
        lines = brief(stdout);
    }
    if lines.is_empty() {
        return String::new();
    }
    format!(": {}", lines.join("; "))
}

/// The text of `line` as its last redraw wrote it: what follows the last
/// return to the start of the line (a carriage return, or the cursor sent
/// to column 1), without its control sequences. A tool that redraws a
/// progress line (aaxclean-cli) would otherwise put all its redraws into
/// the error message — and their cursor movements into the user's terminal.
///
/// Not a terminal: a redraw replaces the line even where a terminal would
/// keep the tail of a longer previous one, which is the better text for a
/// message that follows a progress line.
fn visible_text(line: &str) -> String {
    let mut shown = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => shown.clear(),
            '\t' => shown.push(' '),
            '\u{1b}' => match chars.next() {
                // A control sequence: parameters, intermediates and one
                // final character.
                Some('[') => {
                    let mut parameters = String::new();
                    while let Some(c) = chars.next_if(|c| ('0'..='?').contains(c)) {
                        parameters.push(c);
                    }
                    while chars.next_if(|c| (' '..='/').contains(c)).is_some() {}
                    let last = chars.next_if(|c| ('@'..='~').contains(c));
                    if last == Some('G') && matches!(parameters.as_str(), "" | "1") {
                        shown.clear();
                    }
                }
                // A string for the terminal (a window title, …): up to its
                // terminator.
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    while let Some(c) = chars.next() {
                        let ended =
                            c == '\u{7}' || (c == '\u{1b}' && chars.next_if_eq(&'\\').is_some());
                        if ended {
                            break;
                        }
                    }
                }
                // Every other escape is two characters long.
                _ => {}
            },
            c if c.is_control() => {}
            c => shown.push(c),
        }
    }
    shown.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ffmpeg_version_parses_release_and_git_strings() {
        // We can't run a fake binary here; test the parse via a wrapper.
        assert_eq!(
            parse_ffmpeg_version("ffmpeg version 5.1.9-0+deb12u1 x"),
            Some((5, 1))
        );
        assert_eq!(parse_ffmpeg_version("ffmpeg version 4.4 x"), Some((4, 4)));
        assert_eq!(
            parse_ffmpeg_version("ffmpeg version n4.3.2 x"),
            Some((4, 3))
        );
        assert_eq!(parse_ffmpeg_version("ffmpeg version N-109592-gd6 x"), None);
    }

    // Mirror of the parse in `ffmpeg_version` (over a captured first line).
    fn parse_ffmpeg_version(first_line: &str) -> Option<(u32, u32)> {
        let token = first_line.split_whitespace().nth(2)?;
        let digits = token.trim_start_matches(['n', 'N']);
        let mut parts = digits.split('.');
        let major: u32 = parts.next()?.parse().ok()?;
        let minor: u32 = parts
            .next()?
            .trim_end_matches(|c: char| !c.is_ascii_digit())
            .parse()
            .ok()?;
        Some((major, minor))
    }

    /// A stand-in for a decrypt tool: a shell script that finds its output
    /// path (the last argument) in `$last`.
    #[cfg(unix)]
    fn tool_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;

        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\nfor last; do :; done\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn ec3_format_labels() {
        for (format, expected) in [
            ("EC3", true),
            ("EC3_48_768", true),
            ("EC30", false),
            ("AAC_44_128", false),
            ("XHE_44_137", false),
            ("AC4_48_326", false),
            ("ATMOS", false),
        ] {
            assert_eq!(is_ec3_format(format), expected, "{format}");
        }
    }

    /// Capture only the output muxer choice (not the rest of the arguments)
    /// using a fake tool, so this test needs neither ffmpeg nor real media.
    #[cfg(unix)]
    #[tokio::test]
    async fn cenc_ffmpeg_selects_the_mp4_muxer_only_for_ec3() {
        use crate::widevine::cenc::fixtures::{
            audio_entry_with_original_format, init_segment, trak,
        };

        let dir = tempfile::tempdir().unwrap();
        let script = tool_script(
            dir.path(),
            "muxer",
            r#"muxer=default
previous=
for arg; do
    if [ "$previous" = "-f" ] && [ "$arg" = "mp4" ]; then muxer=mp4; fi
    previous="$arg"
done
case "$last" in *.decrypting.m4b) ;; *) exit 1 ;; esac
printf '%s' "$muxer" > "$last""#,
        );
        let ffmpeg = Tool::Ffmpeg(script.clone());
        let aaxclean = Tool::Aaxclean(script);
        let input = dir.path().join("Book.source");
        let out = dir.path().join("Book.m4b");
        // Throwaway placeholders: the fake tool only examines the muxer.
        let (first, second) = ("00".repeat(16), "11".repeat(16));
        for (codec, label, expected) in [
            (Some(b"ec-3"), "EC3_48_768", "mp4"),
            (Some(b"ec-3"), "ATMOS", "mp4"),
            (Some(b"ec-3"), "AAC_44_128", "mp4"),
            (Some(b"mp4a"), "AAC_44_128", "default"),
            (Some(b"mp4a"), "XHE_44_137", "default"),
            (Some(b"mp4a"), "EC3", "default"),
            (Some(b"ac-4"), "AC4_48_326", "default"),
            (None, "EC3", "mp4"),
            (None, "EC3_48_768", "mp4"),
            (None, "AAC_44_128", "default"),
            (None, "ATMOS", "default"),
        ] {
            let bytes = match codec {
                Some(codec) => {
                    init_segment(&[trak(b"soun", &[audio_entry_with_original_format(codec)])])
                }
                None => Vec::new(),
            };
            std::fs::write(&input, bytes).unwrap();
            run_cenc(&ffmpeg, &input, &first, &second, &out, label)
                .await
                .unwrap();
            assert_eq!(
                std::fs::read_to_string(&out).unwrap(),
                expected,
                "{label} {codec:?}"
            );
            run_cenc(&aaxclean, &input, &first, &second, &out, label)
                .await
                .unwrap();
            assert_eq!(std::fs::read_to_string(&out).unwrap(), "default");
        }
    }

    /// A decrypt writes next to its output and replaces it only on
    /// success: a failed run keeps the previous file, and leaves no
    /// partial behind — for the aaxc and the CENC runner alike.
    #[cfg(unix)]
    #[tokio::test]
    async fn decrypt_replaces_the_output_only_on_success() {
        let dir = tempfile::tempdir().unwrap();
        let failing = Tool::Ffmpeg(tool_script(
            dir.path(),
            "fail",
            r#"printf partial > "$last"; echo "bad key" >&2; exit 1"#,
        ));
        let working = Tool::Ffmpeg(tool_script(dir.path(), "ok", r#"printf new > "$last""#));
        let input = dir.path().join("Book.source");
        let out = dir.path().join("Book.m4b");
        std::fs::write(&input, b"encrypted").unwrap();
        let (first, second) = ("00".repeat(16), "11".repeat(16));

        for cenc in [true, false] {
            let run_with = |tool| {
                let (input, out, first, second) = (&input, &out, &first, &second);
                async move {
                    if cenc {
                        run_cenc(tool, input, first, second, out, "EC3").await
                    } else {
                        run(tool, input, first, second, out).await
                    }
                }
            };
            std::fs::write(&out, b"previous").unwrap();
            let error = run_with(&failing).await.unwrap_err();
            assert!(error.to_string().contains("bad key"), "{error}");
            assert_eq!(std::fs::read(&out).unwrap(), b"previous");
            assert!(!staged_output_path(&out).exists());

            // A leftover of a killed run does not get in the way.
            std::fs::write(staged_output_path(&out), b"stale").unwrap();
            run_with(&working).await.unwrap();
            assert_eq!(std::fs::read(&out).unwrap(), b"new");
            assert!(!staged_output_path(&out).exists());
        }
    }

    /// A tool (or a wrapper around it) that prints its command line must
    /// not get the key material into the error — whatever case it uses.
    #[cfg(unix)]
    #[tokio::test]
    async fn decrypt_errors_never_carry_the_key_material() {
        let dir = tempfile::tempdir().unwrap();
        let echoing = Tool::Ffmpeg(tool_script(
            dir.path(),
            "echo-args",
            r#"echo "invoked with: $*" >&2; echo "$*" | tr 'a-f' 'A-F' >&2; exit 1"#,
        ));
        let input = dir.path().join("Book.source");
        let out = dir.path().join("Book.m4b");
        std::fs::write(&input, b"encrypted").unwrap();
        let (key, iv) = ("0a1b2c3d".repeat(4), "4e5f6a7b".repeat(4));
        let kid = "99".repeat(16);

        let aaxc = run(&echoing, &input, &key, &iv, &out).await.unwrap_err();
        let cenc = run_cenc(&echoing, &input, &kid, &key, &out, "AAC_44_128")
            .await
            .unwrap_err();
        for error in [aaxc, cenc] {
            let shown = format!("{error:#} / {error:?}").to_ascii_lowercase();
            assert!(shown.contains("invoked with"), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
            assert!(!shown.contains(&key), "{shown}");
            assert!(!shown.contains(&iv), "{shown}");
        }

        assert_eq!(
            redact_secrets("k=AB12CD34 ab12cd34", &["ab12cd34", ""]),
            "k=<redacted> <redacted>"
        );
        assert_eq!(
            redact_secrets("nothing here", &["ab12cd34"]),
            "nothing here"
        );
        // A damaged sidecar's value that occurs in the replacement itself:
        // replaced once per occurrence, and the pass ends.
        assert_eq!(redact_secrets("xREDACTEDx", &["redacted"]), "x<redacted>x");
        // The leftover of a damaged sidecar is no key material: blanking
        // it would shred the message.
        assert_eq!(
            redact_secrets("bad audible_key", &["a", "ed"]),
            "bad audible_key"
        );
    }

    /// A voucher no tool can use is refused before a tool runs — what
    /// `db downloads check` calls a damaged sidecar, not a tool's complaint
    /// about its arguments.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_damaged_voucher_never_reaches_the_tool() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            format!(
                "version = 1\n\n[session]\nsocket_dir = \"{}\"\n",
                dir.path().join("run").display()
            ),
        )
        .unwrap();
        let ctx = Ctx::with_dir(dir.path().to_path_buf(), Default::default()).unwrap();
        // A stand-in for ffmpeg: writes its output (the last argument).
        let tool_path = dir.path().join("tool");
        std::fs::write(
            &tool_path,
            "#!/bin/sh\nfor last; do :; done\nprintf decrypted > \"$last\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&tool_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tool = Tool::Ffmpeg(tool_path);
        let aaxc = dir.path().join("Book.AAX_44_128.aaxc");
        let voucher = dir.path().join("Book.AAX_44_128.voucher");
        let out = dir.path().join("Book.AAX_44_128.m4b");
        std::fs::write(&aaxc, b"encrypted").unwrap();
        let decrypt = || async {
            decrypt_aaxc(
                &ctx,
                "de",
                &tool,
                "B0EXAMPLE1",
                &aaxc,
                "AAX_44_128",
                "adrm-high",
                true,
                false,
                // No database in this test.
                true,
            )
            .await
            .unwrap()
        };
        let (key, iv) = ("0a".repeat(16), "f1".repeat(16));

        // Absent, torn, and values a tool would reject.
        assert!(decrypt().await.is_none());
        for damaged in [
            "{ torn".to_owned(),
            r#"{"key":"a","iv":"ed"}"#.to_owned(),
            format!(r#"{{"key":"{key}","iv":"{}"}}"#, "zz".repeat(16)),
        ] {
            std::fs::write(&voucher, damaged).unwrap();
            assert!(decrypt().await.is_none());
            assert!(!out.exists(), "no tool may have run");
        }

        std::fs::write(&voucher, format!(r#"{{"key":"{key}","iv":"{iv}"}}"#)).unwrap();
        assert!(decrypt().await.is_some());
        assert_eq!(std::fs::read(&out).unwrap(), b"decrypted");
    }

    /// The voucher shape `db downloads check` accepts.
    #[test]
    fn voucher_usability_needs_two_16_byte_hex_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Book.voucher");
        let (key, iv) = ("0a".repeat(16), "F1".repeat(16));
        let write = |body: String| std::fs::write(&path, body).unwrap();

        assert!(!voucher_is_usable(&path), "absent");
        write(format!(r#"{{"key":"{key}","iv":"{iv}"}}"#));
        assert!(voucher_is_usable(&path));
        for bad in [
            "{ torn".to_owned(),
            format!(r#"{{"key":"{key}"}}"#),
            format!(r#"{{"key":"{}","iv":"{iv}"}}"#, &key[..30]),
            format!(r#"{{"key":"{key}","iv":"{}"}}"#, "zz".repeat(16)),
        ] {
            write(bad.clone());
            assert!(!voucher_is_usable(&path), "{bad}");
        }
    }

    /// The staged name is a short hidden sibling that keeps the extension
    /// the tools pick the format by — also for a title at the name limit.
    #[test]
    fn staged_output_names_are_short_stable_and_recognizable() {
        let long = format!("/dl/{}.AAC_44_128.m4b", "t".repeat(230));
        for out in [
            "/dl/Book.AAC_44_128.m4b",
            "/dl/Book.AC4_48_326.mp4",
            long.as_str(),
        ] {
            let out = Path::new(out);
            let staged = staged_output_path(out);
            assert_eq!(staged.parent(), out.parent());
            assert_eq!(staged.extension(), out.extension());
            let name = staged.file_name().unwrap().to_str().unwrap();
            assert!(name.len() <= 40, "{name}");
            assert!(is_staged_output(name), "{name}");
            assert_eq!(staged, staged_output_path(out), "stable across runs");
        }
        // An output without an extension (none exists today) is covered too.
        let bare = staged_output_path(Path::new("/dl/Book"));
        assert!(is_staged_output(
            bare.file_name().unwrap().to_str().unwrap()
        ));
        assert_ne!(
            staged_output_path(Path::new("/dl/Book.AAC_44_128.m4b")),
            staged_output_path(Path::new("/dl/Other.AAC_44_128.m4b"))
        );
        for other in [
            "Book.AAC_44_128.m4b",
            ".Book.decrypting.m4b",
            "0123456789abcdef.decrypting.m4b",
            ".0123456789abcdef.m4b",
            ".0123456789abcdef.decrypting.m4b.part",
            ".0123456789ABCDEF.decrypting.m4b",
        ] {
            assert!(!is_staged_output(other), "{other}");
        }
    }

    #[test]
    fn error_detail_prefers_stderr_and_is_brief() {
        assert_eq!(pick_error("boom", "noise"), ": boom");
        assert_eq!(pick_error("", "only stdout"), ": only stdout");
        assert_eq!(pick_error("", ""), "");
        assert_eq!(pick_error("a\nb\nc\nd", ""), ": a; b; c");
        // A redrawn progress line shows only its last state, and no
        // control sequence reaches the message.
        assert_eq!(
            pick_error(
                "",
                "\u{1b}[GOpening\u{1b}[K\u{1b}[GProgress: 0 %\u{1b}[K\u{1b}[GProgress: 100 %\u{1b}[K\nError: bad key"
            ),
            ": Progress: 100 %; Error: bad key"
        );
        assert_eq!(pick_error("10 %\r50 %\r\n\nfailed", ""), ": 50 %; failed");
        assert_eq!(pick_error("\u{1b}[31mred\u{1b}[0m", ""), ": red");
        // A stream that only cleared its progress line says nothing: the
        // other one is asked.
        assert_eq!(
            pick_error("\r\u{1b}[K", "Error: bad key"),
            ": Error: bad key"
        );
        // Only a return to column 1 starts the line anew; a string for the
        // terminal is no text.
        assert_eq!(
            visible_text("in /dl/Book\u{1b}[20G: bad"),
            "in /dl/Book: bad"
        );
        assert_eq!(visible_text("10 %\u{1b}[1G50 %"), "50 %");
        assert_eq!(
            visible_text("\u{1b}]0;title\u{7}one\u{1b}]0;title\u{1b}\\\ttwo\u{1b}"),
            "one two"
        );
    }

    fn record(path: &Path, format: &str, request_kind: &str) -> DownloadRecord {
        DownloadRecord {
            asin: "A1".into(),
            kind: "audio".into(),
            acr: None,
            content_format: format.into(),
            variant: "original".into(),
            request_kind: request_kind.into(),
            version: None,
            sku: None,
            file_path: path.display().to_string(),
            file_size: None,
        }
    }

    /// The later-run decrypt must inherit format + request_kind from exactly
    /// the record whose file it decrypts (AUD-94).
    #[test]
    fn first_on_disk_returns_the_existing_files_record() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("A1.AAC_44_131.cenc");
        let present = dir.path().join("A1.AAX_44_128.aaxc");
        std::fs::write(&present, b"x").unwrap();

        let found = first_on_disk(vec![
            record(&missing, "AAC_44_131", "widevine-aac-normal"),
            record(&present, "AAX_44_128", "adrm-high"),
        ])
        .expect("the on-disk record");
        assert_eq!(found.file_path, present.display().to_string());
        assert_eq!(found.request_kind, "adrm-high");
        assert_eq!(found.content_format, "AAX_44_128");
    }

    #[test]
    fn first_on_disk_none_when_no_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("A1.AAX_44_128.aaxc");
        assert!(first_on_disk(vec![record(&gone, "AAX_44_128", "adrm-high")]).is_none());
        assert!(first_on_disk(Vec::new()).is_none());
    }

    /// With coexisting originals (AUD-96) the aaxc wins even when another
    /// on-disk original (e.g. a Widevine `.cenc`) is listed first.
    #[test]
    fn first_on_disk_prefers_the_aaxc() {
        let dir = tempfile::tempdir().unwrap();
        let cenc = dir.path().join("A1.AAC_44_131.cenc");
        let aaxc = dir.path().join("A1.AAX_44_128.aaxc");
        std::fs::write(&cenc, b"x").unwrap();
        std::fs::write(&aaxc, b"x").unwrap();

        let found = first_on_disk(vec![
            record(&cenc, "AAC_44_131", "widevine-aac-high"),
            record(&aaxc, "AAX_44_128", "adrm-high"),
        ])
        .expect("the aaxc record");
        assert_eq!(found.file_path, aaxc.display().to_string());

        // Without any aaxc the first on-disk record still wins (an mp3-only
        // item must keep reporting "already playable").
        let mp3 = dir.path().join("A1.MPEG.mp3");
        std::fs::write(&mp3, b"x").unwrap();
        let found = first_on_disk(vec![
            record(&mp3, "MPEG", "mpeg"),
            record(&cenc, "AAC_44_131", "widevine-aac-high"),
        ])
        .expect("the mp3 record");
        assert_eq!(found.file_path, mp3.display().to_string());
    }

    /// Which recorded original a run decrypts: the one its request resolves
    /// to before another quality's; with `--widevine` the recorded `.cenc`
    /// of the request — not the aaxc next to it, not another codec's file,
    /// and nothing at all when that file is gone.
    #[test]
    fn decrypt_source_follows_the_request() {
        let dir = tempfile::tempdir().unwrap();
        let aaxc = dir.path().join("A1.AAX_44_128.aaxc");
        let low = dir.path().join("A1.AAX_22_64.aaxc");
        let aac = dir.path().join("A1.AAC_44_131.cenc");
        let xhe = dir.path().join("A1.XHE_44_137.cenc");
        for path in [&aaxc, &low, &aac, &xhe] {
            std::fs::write(path, b"x").unwrap();
        }
        let source = |records: Vec<DownloadRecord>, kinds: &[&str], widevine| {
            let kinds: Vec<String> = kinds.iter().map(|kind| (*kind).to_owned()).collect();
            let choice = SourceChoice {
                kinds: &kinds,
                widevine,
            };
            decrypt_source(records, choice).map(|record| PathBuf::from(record.file_path))
        };
        let all = || {
            vec![
                record(&low, "AAX_22_64", "adrm-normal"),
                record(&xhe, "XHE_44_137", "widevine-xhe-high"),
                record(&aac, "AAC_44_131", "widevine-aac-high"),
                record(&aaxc, "AAX_44_128", "adrm-high"),
            ]
        };
        let auto = ["adrm-high", "widevine-aac-high", "mpeg"];

        // The request's own originals first, the aaxc among them.
        assert_eq!(source(all(), &auto, false), Some(aaxc.clone()));
        // Only a `.cenc` of the request: it wins over another quality's aaxc.
        let records = vec![
            record(&low, "AAX_22_64", "adrm-normal"),
            record(&aac, "AAC_44_131", "widevine-aac-high"),
        ];
        assert_eq!(source(records, &auto, false), Some(aac.clone()));
        // Nothing of the request on disk: the old rule over the rest.
        let records = vec![record(&low, "AAX_22_64", "adrm-normal")];
        assert_eq!(source(records, &auto, false), Some(low.clone()));

        // `--widevine`: the `.cenc` of the requested kind …
        let forced = ["widevine-aac-high", "mpeg"];
        assert_eq!(source(all(), &forced, true), Some(aac.clone()));
        // … and nothing once its file is gone (`--remove-source`).
        std::fs::remove_file(&aac).unwrap();
        assert_eq!(source(all(), &forced, true), None);

        // Two `.cenc` of the request — the title was delivered in another
        // format since: the one whose key fits, wherever it is listed.
        const KID: [u8; 16] = [0xB2; 16];
        let newer = dir.path().join("A1.AAC_44_134.cenc");
        std::fs::write(&newer, crate::widevine::cenc::fixtures::cenc_file(KID, 8)).unwrap();
        super::super::widevine::write_test_wvkey(&newer.with_extension("wvkey"), KID);
        std::fs::write(&aac, b"x").unwrap();
        let records = vec![
            record(&aac, "AAC_44_131", "widevine-aac-high"),
            record(&newer, "AAC_44_134", "widevine-aac-high"),
        ];
        assert_eq!(source(records, &forced, true), Some(newer.clone()));
        // The same for a fitting pair whose file lost bytes since it was
        // recorded.
        let older = dir.path().join("A1.AAC_44_128.cenc");
        std::fs::copy(&newer, &older).unwrap();
        super::super::widevine::write_test_wvkey(&older.with_extension("wvkey"), KID);
        let size = std::fs::metadata(&older).unwrap().len();
        let sized = |path: &Path, format: &str, size| DownloadRecord {
            file_size: Some(size),
            ..record(path, format, "widevine-aac-high")
        };
        let records = vec![
            sized(&older, "AAC_44_128", size + 1),
            sized(&newer, "AAC_44_134", size),
        ];
        assert_eq!(source(records, &forced, true), Some(newer.clone()));
        // The broken one alone is still named — its decrypt says why not.
        let records = vec![record(&aac, "AAC_44_131", "widevine-aac-high")];
        assert_eq!(source(records, &forced, true), Some(aac.clone()));
    }

    /// `--remove-source` after a decrypt: the source goes with its key — but
    /// a source that cannot be removed keeps its key.
    #[tokio::test]
    async fn settle_removes_the_source_with_its_key() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), "version = 1\n").unwrap();
        let ctx = Ctx::with_dir(dir.path().to_path_buf(), Default::default()).unwrap();
        let source = dir.path().join("A1.AAX_44_128.aaxc");
        let sidecar = dir.path().join("A1.AAX_44_128.voucher");
        let out = dir.path().join("A1.AAX_44_128.m4b");
        let settle = |keep_source| {
            let (ctx, source, sidecar, out) = (&ctx, &source, &sidecar, &out);
            async move {
                settle_decrypted(&Decrypted {
                    ctx,
                    marketplace: "de",
                    asin: "A1",
                    source,
                    sidecar,
                    out,
                    format: "AAX_44_128",
                    request_kind: "adrm-high",
                    keep_source,
                    // No database in this test.
                    no_db_write: true,
                })
                .await
                .unwrap()
            }
        };
        let both_exist = || source.exists() && sidecar.exists();
        std::fs::write(&out, b"playable").unwrap();
        std::fs::write(&source, b"x").unwrap();
        std::fs::write(&sidecar, b"x").unwrap();

        // `--keep-source`: nothing is removed.
        assert!(!settle(true).await);
        assert!(both_exist());

        // A source that cannot be removed (here: a directory in its place)
        // keeps its key and is reported as still there.
        std::fs::remove_file(&source).unwrap();
        std::fs::create_dir(&source).unwrap();
        assert!(!settle(false).await);
        assert!(both_exist());

        // The ordinary case: source and key go.
        std::fs::remove_dir(&source).unwrap();
        std::fs::write(&source, b"x").unwrap();
        assert!(settle(false).await);
        assert!(!source.exists() && !sidecar.exists());
        assert!(out.exists());
    }
}
