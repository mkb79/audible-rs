//! The per-item download pipeline: the immutable [`DownloadPlan`],
//! [`download_one`] (skip logic, license choice, artifact loop, decrypt
//! tail), the batch counters and the download-record bookkeeping.

use super::widevine::{CencPairProblem, CencRepair};
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::config::ctx::Ctx;
use crate::models::content::DownloadLicense;

use super::artifacts::{download_audio, download_covers, download_pdf, write_chapters};
use super::license::{acquire_license, is_no_aaxc_asset, reuse_license};
use super::*;

/// Per-invocation download settings shared across every resolved ASIN.
pub(super) struct DownloadPlan<'a> {
    pub(super) quality: Quality,
    /// The single marketplace this download targets (host + DB scope).
    pub(super) marketplace: &'a str,
    pub(super) base_targets: &'a BTreeSet<Artifact>,
    pub(super) dir: &'a Path,
    pub(super) cover_sizes: &'a [String],
    pub(super) chapter_types: &'a [crate::config::schema::ChapterType],
    pub(super) relicense: bool,
    pub(super) force: bool,
    /// Quick-grab mode (`--no-db-write`): no database writes, no
    /// record-based skip; only the on-disk checks in `dir` apply.
    pub(super) no_db_write: bool,
    /// Decrypt tool to run after the audio download; `None` = no decrypt.
    pub(super) decrypt: Option<&'a decrypt::Tool>,
    /// Keep the source aaxc after a successful decrypt.
    pub(super) keep_source: bool,
    /// Force the Widevine/DASH path (else it is an automatic fallback for
    /// streaming-only titles that have no aaxc asset).
    pub(super) widevine: bool,
    /// Offer xHE-AAC on the Widevine path (`--codec xhe`).
    pub(super) codec_xhe: bool,
    /// Request Dolby Atmos on the Widevine path (guarded by the CDM's L1 level).
    pub(super) spatial: bool,
    /// Force the FairPlay path (`--fairplay`); never an automatic fallback.
    pub(super) fairplay: bool,
    /// Catalog documents for titles the library does not hold (AUD-197).
    pub(super) external: &'a super::ExternalDocs,
    /// The account's loaded Widevine CDM (+ security level), if configured.
    pub(super) cdm: Option<&'a (crate::widevine::Cdm, u8)>,
    /// The account's loaded external Widevine licensing helper, if configured —
    /// the alternative Widevine key source to `cdm` (never both at once).
    pub(super) wv_bridge: Option<&'a super::widevine::WidevineBridge>,
    /// The account's loaded FairPlay licensing helper, if configured.
    pub(super) fp_bridge: Option<&'a super::fairplay::bridge::FairPlayBridge>,
    /// Where heavy (audio) transfers add their byte bar; `None` when no
    /// progress is shown (quiet / non-interactive).
    pub(super) mp: Option<&'a MultiProgress>,
    /// In-flight filename claims of this run — the concurrent half of the
    /// collision guard (A4).
    pub(super) claims: &'a crate::naming::ClaimedStems,
}

/// Running tally for the batch summary line. Items are counted once each;
/// the per-kind fields count written artifacts.
#[derive(Default)]
pub(super) struct Counters {
    pub(super) items_done: usize,
    pub(super) failed: usize,
    pub(super) audio: usize,
    pub(super) cover: usize,
    pub(super) chapter: usize,
    pub(super) pdf: usize,
    pub(super) decrypted: usize,
}

impl Counters {
    pub(super) fn bump(&mut self, kind: &str) {
        match kind {
            "audio" => self.audio += 1,
            "cover" => self.cover += 1,
            "chapter" => self.chapter += 1,
            "pdf" => self.pdf += 1,
            "decrypted" => self.decrypted += 1,
            _ => {}
        }
    }
}

/// The one-line batch summary (item count + per-kind artifact counters).
pub(super) fn summary_line(c: &Counters, total: usize) -> String {
    format!(
        "[{}/{total}] · audio {} · cover {} · chapter {} · pdf {} · decrypted {} · failed {}",
        c.items_done, c.audio, c.cover, c.chapter, c.pdf, c.decrypted, c.failed
    )
}

/// Downloads the planned artifacts for one ASIN, returning the
/// `(kind, path)` pairs actually written.
pub(super) async fn download_one(
    ctx: &Ctx,
    client: &crate::api::client::Client,
    asin: &str,
    plan: &DownloadPlan<'_>,
) -> Result<Vec<(String, String)>> {
    let mut targets = plan.base_targets.clone();
    // A title the library holds names itself from its stored document. One it
    // does not hold has none to read, so it is named from the catalog document
    // this run fetched, and filed apart — see `external_base_filename` for why
    // apart (AUD-197).
    let base = match plan.external.get(asin) {
        Some(doc) => {
            crate::naming::external_base_filename(ctx, plan.marketplace, asin, doc).await?
        }
        None => base_filename(ctx, plan.marketplace, asin).await?,
    };
    // Distinct titles can render to the same name (non-ASIN modes); when
    // the stem already belongs to another ASIN's records, append the ASIN
    // instead of silently overwriting the other title's files (A7).
    let base = crate::naming::disambiguated_base(ctx, plan.dir, base, asin, plan.claims).await?;
    // The custom filename mode may nest the title in subfolders; create them
    // before any artifact is written (a no-op for the flat modes).
    let stem = crate::naming::join_relative(plan.dir, &base);
    if let Some(parent) = stem.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("could not create directory {}", parent.display()))?;
    }

    // Skip (the default) drops, before any license request, every artifact
    // already recorded in the database — the record is authoritative
    // regardless of whether the file is still on disk (users routinely
    // decrypt and delete the .aaxc). Force re-downloads; --no-db-write
    // ignores the records entirely (the grab targets a different dir).
    // The narrow, path-specific candidates feed the license-reuse lookup
    // below and the Widevine-repair check — what this run would request and
    // decrypt. The record-based skip (and `--missing`) instead use the broad
    // cross-path `skip_equivalents`, so a title already downloaded via one DRM
    // path (aaxc, Widevine or FairPlay) is not re-fetched via another at the
    // same codec+quality.
    let audio_candidates =
        request_kind::candidates(plan.fairplay, plan.widevine, plan.codec_xhe, plan.quality);
    let skip_kinds = request_kind::skip_equivalents(plan.codec_xhe, plan.quality);
    // Set when a recorded Widevine original needs its key or file repaired
    // (issue #150): the audio target then stays and takes the Widevine path.
    let mut repair_widevine: Option<widevine::RecordedCenc> = None;
    if !plan.force && !plan.no_db_write {
        repair_widevine = skip_already_downloaded(
            ctx,
            plan.marketplace,
            asin,
            &mut targets,
            &skip_kinds,
            &audio_candidates,
        )
        .await?;
        // With --decrypt, fall through even when every download target is
        // already recorded — the decrypt step may still have work (AUD-97)
        // and brings its own format-aware skip. Without it, bulk re-runs
        // keep returning fast, before any license work.
        if targets.is_empty() && plan.decrypt.is_none() {
            eprintln!("{asin}: all requested artifacts already recorded");
            return Ok(Vec::new());
        }
    }

    // `--widevine` forces the DASH path for audio; otherwise a title with no
    // downloadable aaxc asset (aaxc licenserequest → 000307/acr:null — e.g. an
    // AYCL/Plus title Audible now serves via Widevine only) falls back to it,
    // which is what makes the aaxc attempt below the detection for it.
    // `--fairplay` forces the FairPlay path for audio; it is mutually
    // exclusive with `--widevine` and is never an automatic fallback.
    let fairplay_audio = plan.fairplay;
    let mut widevine_audio = !fairplay_audio && (plan.widevine || repair_widevine.is_some());

    // A license only ever serves the aaxc audio download: PDFs load from the
    // companion-file URL without one (AUD-103), chapters and covers come from
    // metadata, and the Widevine path brings its own. No aaxc audio in this run
    // means no license — not a stored one either.
    //
    // The reuse used to run for *any* target, which is how a cover-only run came
    // to announce `stored license URL expired — re-licensing` and then re-license
    // nothing: the message is printed where the lookup happens, while whether a
    // request follows is decided here (AUD-214). One condition now answers both,
    // so the two cannot drift apart again.
    //
    // Read before the fallback above can fire, and deliberately so: `false` here
    // must mean "the user forced the DASH path", never "the title turned out to
    // have no aaxc" — that is only known *because* this request is attempted.
    // Both uses sit above it; a third one below would silently read the other
    // answer.
    let wants_aaxc_audio = !widevine_audio
        && !fairplay_audio
        && targets
            .iter()
            .any(|target| matches!(target, Artifact::Audio));

    // Re-use a stored, still-valid license for this title (the content URL is
    // stable), which skips a fresh licenserequest entirely — unless
    // `--relicense` forces a fresh grant.
    let mut license = if plan.relicense || !wants_aaxc_audio {
        None
    } else {
        reuse_license(ctx, plan.marketplace, asin, audio_candidates.clone()).await
    };
    if license.is_some() {
        eprintln!("reusing stored license for {asin}");
    }

    let needs_license = license.is_none() && wants_aaxc_audio;
    if needs_license {
        match acquire_license(
            ctx,
            client,
            plan.marketplace,
            asin,
            plan.quality,
            plan.no_db_write,
        )
        .await
        {
            Ok(granted) => license = Some(granted),
            // No downloadable aaxc asset (an AYCL/Plus title Audible serves via
            // Widevine only): route audio through Widevine. This failure *is*
            // the detection — nothing else tells us a title is streaming-only.
            Err(error) if is_no_aaxc_asset(&error) => {
                // Only claim the Widevine path when there is a CDM to walk it
                // with. Without one the audio branch stops right below, naming
                // the reason and the way out, so a line promising a path we are
                // about to fail on would contradict the next one (AUD-215).
                if plan.cdm.is_some() || plan.wv_bridge.is_some() {
                    eprintln!("{asin}: no aaxc asset (Widevine only) — using the Widevine path");
                }
                widevine_audio = true;
            }
            Err(error) => return Err(error),
        }
    }

    let mut written: Vec<(String, String)> = Vec::new();
    // The aaxc just written this run (if any), so the decrypt step below can
    // use it without re-deriving the path.
    let mut aaxc_path: Option<PathBuf> = None;
    // The aaxc audio's request_kind (AUD-93), reused by the decrypt step so the
    // decrypted variant carries the same intent key. Stays empty when the audio
    // target is skipped — the decrypt step then reads it from the recorded
    // original row instead (AUD-94).
    let mut audio_request_kind = String::new();
    for target in &targets {
        match target {
            Artifact::Audio if fairplay_audio => {
                let bridge = plan.fp_bridge.context(
                    "`--fairplay` needs a configured FairPlay licensing helper — set one \
                     with `account fairplay set <COMMAND>`",
                )?;
                // The grant's pdf_url is intentionally unused: PDFs load via
                // the companion-file URL (as on the Widevine path).
                let (paths, _pdf_url) = fairplay::download_audio_fairplay(
                    ctx,
                    client,
                    plan.marketplace,
                    asin,
                    plan.quality,
                    plan.spatial,
                    plan.codec_xhe,
                    bridge,
                    plan.dir,
                    &base,
                    plan.force,
                    plan.no_db_write,
                    plan.decrypt,
                    plan.keep_source,
                    plan.mp,
                )
                .await?;
                written.extend(paths);
            }
            Artifact::Audio if widevine_audio => {
                // The Widevine key source is a CDM or an external helper (never
                // both — enforced where they are loaded). Build whichever the
                // account configured; error with both ways out when neither is.
                let keys = if let Some((cdm, security_level)) = plan.cdm {
                    widevine::WidevineKeys::Cdm {
                        cdm,
                        security_level: *security_level,
                    }
                } else if let Some(bridge) = plan.wv_bridge {
                    widevine::WidevineKeys::Helper(bridge)
                } else {
                    anyhow::bail!(
                        "this title is streaming-only and needs a Widevine key source — \
                         configure a CDM with `account widevine fetch <URL>` or \
                         `account widevine set <PATH>`, or a licensing helper with \
                         `account widevine set --helper <COMMAND>`"
                    );
                };
                // The grant's pdf_url (AUD-103 phase 1) is intentionally unused:
                // PDFs load via the companion-file URL now (verified equivalent).
                let (paths, _pdf_url) = widevine::download_audio_widevine(
                    ctx,
                    client,
                    plan.marketplace,
                    asin,
                    plan.quality,
                    plan.spatial,
                    plan.codec_xhe,
                    keys,
                    plan.dir,
                    &base,
                    plan.force,
                    plan.no_db_write,
                    plan.decrypt,
                    plan.keep_source,
                    repair_widevine.as_ref(),
                    plan.mp,
                )
                .await?;
                written.extend(paths);
            }
            Artifact::Audio => {
                let license = license.as_ref().context("audio download needs a license")?;
                // A Mpeg grant (podcasts / asset-less titles) keys as `mpeg`;
                // an Adrm grant keys by the requested quality.
                let grant = if license.drm_type.as_deref() == Some("Mpeg") {
                    request_kind::Grant::Mpeg
                } else {
                    request_kind::Grant::Adrm
                };
                audio_request_kind = request_kind::resolved(grant, false, plan.quality);
                let path = download_audio(
                    ctx,
                    client,
                    plan.marketplace,
                    license,
                    plan.dir,
                    &base,
                    plan.force,
                    plan.no_db_write,
                    &audio_request_kind,
                    plan.mp,
                )
                .await?;
                aaxc_path = Some(PathBuf::from(&path));
                written.push(("audio".into(), path));
            }
            Artifact::Chapter => {
                for chapter_type in plan.chapter_types {
                    if let Some(path) = write_chapters(
                        ctx,
                        client,
                        plan.marketplace,
                        asin,
                        *chapter_type,
                        plan.quality,
                        plan.dir,
                        &base,
                        plan.force,
                        plan.no_db_write,
                    )
                    .await?
                    {
                        written.push(("chapter".into(), path));
                    }
                }
            }
            Artifact::Pdf => {
                // PDFs load from the companion-file URL — no licenserequest
                // needed (AUD-103). The license, when this run acquired one for
                // audio, only backfills the record's acr/version/sku.
                match download_pdf(
                    ctx,
                    client,
                    plan.marketplace,
                    asin,
                    license.as_ref(),
                    plan.dir,
                    &base,
                    plan.force,
                    plan.no_db_write,
                )
                .await?
                {
                    Some(path) => written.push(("pdf".into(), path)),
                    None => eprintln!("no PDF available for this title"),
                }
            }
            Artifact::Cover => {
                let paths = download_covers(
                    ctx,
                    client,
                    plan.marketplace,
                    asin,
                    plan.cover_sizes,
                    plan.dir,
                    &base,
                    plan.force,
                    plan.no_db_write,
                )
                .await?;
                written.extend(paths.into_iter().map(|p| ("cover".into(), p)));
            }
        }
    }

    // Decrypt runs last, in this same item job (AUD-27), so `--jobs` finishes
    // each item incl. the m4b and it can later use the item's cover/chapters.
    // The audio's content_format (authoritative — it keys the `audio` record
    // and the file name) comes from the license used this run.
    // The Widevine path decrypts inline (with the content key), so this step
    // is skipped when it ran. When it did not — the audio is recorded and
    // was skipped — the step decrypts the recorded original: an aaxc, or a
    // Widevine `.cenc` with its key sidecar. That is also what regenerates a
    // file after a key repair dropped its record.
    // Both the Widevine and FairPlay paths decrypt inline (with the content
    // key), so this step is skipped when one of them downloaded audio this run.
    let widevine_ran = widevine_audio && targets.contains(&Artifact::Audio);
    let fairplay_ran = fairplay_audio && targets.contains(&Artifact::Audio);
    if let Some(tool) = plan.decrypt.filter(|_| !widevine_ran && !fairplay_ran) {
        let audio_format = license
            .as_ref()
            .map(|l| l.content_format.clone().unwrap_or_default());
        if let Some((entry, audio_superseded)) = decrypt::decrypt_item(
            ctx,
            plan.marketplace,
            tool,
            asin,
            aaxc_path.as_deref(),
            audio_format,
            &audio_request_kind,
            decrypt::SourceChoice {
                kinds: &audio_candidates,
                widevine: plan.widevine,
            },
            plan.keep_source,
            plan.force,
            plan.no_db_write,
        )
        .await?
        {
            // The playable file replaced the aaxc (remove-source) or the aaxc
            // was already an mp3 → drop the now-obsolete audio row from the
            // run summary too.
            if audio_superseded {
                written.retain(|(kind, _)| kind != "audio");
            }
            written.push(entry);
        }
    }
    Ok(written)
}

/// Drops, from `targets`, every artifact already recorded in the
/// `downloads` table (the record is authoritative — the file may have
/// been decrypted and deleted). A database error is an error, never
/// "not recorded" — reading it that way silently re-downloaded whole
/// libraries after one transient SQLite failure.
///
/// Returns the recorded Widevine original whose file/key pair has to be
/// repaired — the audio target then stays.
///
/// `skip_kinds` is the broad cross-path set the audio skip matches against (a
/// title present via any DRM path at the requested codec+quality is skipped);
/// `repair_kinds` is the narrow, path-specific set for the Widevine-repair
/// check (only a recorded original this run would itself produce is repaired).
async fn skip_already_downloaded(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    targets: &mut BTreeSet<Artifact>,
    skip_kinds: &[String],
    repair_kinds: &[String],
) -> Result<Option<widevine::RecordedCenc>> {
    let db = ctx
        .open_library_db()
        .await
        .context("could not consult the download records (skip check)")?;
    let mut keep = BTreeSet::new();
    let mut repair_widevine = None;
    for target in targets.iter().copied() {
        // Covers (per size) and chapters (per flat/tree) have variants; their
        // skip is decided per variant in-branch.
        if matches!(target, Artifact::Cover | Artifact::Chapter) {
            keep.insert(target);
            continue;
        }
        let recorded = if matches!(target, Artifact::Audio) {
            // Format-aware (AUD-93) and cross-path: skip only when the title
            // is already downloaded at the requested codec+quality via some
            // DRM path, so a different codec/quality is not blocked while the
            // same book under another path is not re-fetched.
            db.downloaded_request_kinds(asin.to_owned(), marketplace.to_owned())
                .await
                .context("could not consult the download records (skip check)")?
                .iter()
                .any(|k| skip_kinds.contains(k))
        } else {
            // PDF has no format variants — the coarse (asin, kind) check fits.
            !db.download_files(
                asin.to_owned(),
                marketplace.to_owned(),
                target.kind().to_owned(),
            )
            .await
            .context("could not consult the download records (skip check)")?
            .is_empty()
        };
        if recorded && matches!(target, Artifact::Audio) {
            // A recorded Widevine original that is still on disk is checked
            // against its key sidecar and its recorded size before it is
            // skipped — locally, with no license request. One that does not
            // fit goes through the Widevine path, which repairs the key or
            // replaces the file. (A re-encoded file is derived from one of
            // these two variants and says nothing about the source.)
            let mut audio_records = Vec::new();
            for variant in ["original", "decrypted"] {
                audio_records.extend(
                    db.download_records_variant(
                        asin.to_owned(),
                        marketplace.to_owned(),
                        "audio".to_owned(),
                        variant.to_owned(),
                    )
                    .await
                    .context("could not consult the download records (skip check)")?,
                );
            }
            if let Some((reason, record)) = recorded_cenc_repair(&audio_records, repair_kinds) {
                eprintln!(
                    "{asin}: the recorded Widevine download needs repair ({}) — \
                     taking the Widevine path",
                    match reason {
                        CencRepair::Pair(CencPairProblem::SidecarMissing) =>
                            "its key sidecar is missing",
                        CencRepair::Pair(CencPairProblem::SidecarInvalid) =>
                            "its key sidecar is damaged",
                        CencRepair::Pair(CencPairProblem::TrackUnreadable) =>
                            "its audio key id cannot be read",
                        CencRepair::Pair(CencPairProblem::KeyMismatch) =>
                            "its key sidecar does not belong to the audio",
                        CencRepair::SizeChanged => "its file no longer has the recorded size",
                    }
                );
                repair_widevine = Some(widevine::RecordedCenc {
                    path: PathBuf::from(&record.file_path),
                    content_format: record.content_format.clone(),
                });
                keep.insert(target);
                continue;
            }
        }
        if recorded {
            eprintln!(
                "skipping {} — already recorded (use --force)",
                target.kind()
            );
        } else {
            keep.insert(target);
        }
    }
    *targets = keep;
    Ok(repair_widevine)
}

/// What has to be repaired on a recorded Widevine original (`.cenc`) that
/// this request would resolve to and whose file is still on disk, with the
/// record it concerns. `None` when every such download is intact — or when
/// the source was removed on purpose (`--remove-source`): then the record
/// alone decides, as before.
///
/// `None` as well when the request is satisfied by a recorded download in
/// another format: the title is delivered differently by now, or was
/// fetched in two forms. A grant would not fit the broken pair then, and
/// asking for one on every run repairs nothing — `db downloads check`
/// keeps listing it.
///
/// `audio_records`: the title's audio records, originals and decrypted.
fn recorded_cenc_repair<'a>(
    audio_records: &'a [crate::db::DownloadRecord],
    audio_request_kinds: &[String],
) -> Option<(CencRepair, &'a crate::db::DownloadRecord)> {
    let cenc_on_disk = |record: &crate::db::DownloadRecord| {
        let path = Path::new(&record.file_path);
        record.variant == "original"
            && path.extension().is_some_and(|ext| ext == "cenc")
            && path.is_file()
    };
    let repair = |record: &crate::db::DownloadRecord| {
        super::widevine::cenc_repair_reason(Path::new(&record.file_path), record.file_size)
    };
    let requested = || {
        audio_records
            .iter()
            .filter(|record| audio_request_kinds.contains(&record.request_kind))
    };
    let (reason, broken) = requested()
        .filter(|record| cenc_on_disk(record))
        .find_map(|record| repair(record).map(|reason| (reason, record)))?;
    let satisfied_otherwise = requested()
        .filter(|record| record.content_format != broken.content_format)
        .any(|record| !cenc_on_disk(record) || repair(record).is_none());
    (!satisfied_otherwise).then_some((reason, broken))
}

/// Whether a specific artifact variant (`kind` + `content_format`) is
/// already recorded for the item — for per-variant skip (cover sizes,
/// chapter layouts). A database error propagates: answering "not
/// recorded" would re-download the variant.
pub(super) async fn variant_recorded(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    kind: &str,
    content_format: &str,
) -> Result<bool> {
    let db = ctx
        .open_library_db()
        .await
        .context("could not consult the download records (skip check)")?;
    // Covers/chapters are always `original` downloads.
    let record = db
        .download_record(
            asin.to_owned(),
            marketplace.to_owned(),
            kind.to_owned(),
            content_format.to_owned(),
            "original".to_owned(),
        )
        .await
        .context("could not consult the download records (skip check)")?;
    Ok(record.is_some())
}

/// Records a downloaded artifact in the `downloads` table. `license`
/// supplies the audio metadata (acr/version/sku) when present; chapter
/// and PDF artifacts carry an empty `content_format`. A no-op under
/// `--no-db-write` — the quick-grab run leaves no trace in the database.
///
/// A failed record is an error, not a warning: the file is on disk but
/// nothing tracks it, so the next `--missing` would re-download it and
/// `download orphans` would offer it for deletion. The item must count
/// as failed and the run must not exit 0.
#[allow(clippy::too_many_arguments)]
pub(super) async fn record_download(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    license: Option<&DownloadLicense>,
    kind: &str,
    content_format: &str,
    variant: &str,
    request_kind: &str,
    dest: &Path,
    size: Option<u64>,
    no_db_write: bool,
) -> Result<()> {
    if no_db_write {
        return Ok(());
    }
    let context = || {
        format!(
            "{} downloaded to {}, but recording it in the database failed — \
             the file is fine, yet untracked: a later --missing run would \
             fetch it again and `download orphans` would list it",
            kind,
            dest.display()
        )
    };
    let db = ctx.open_library_db().await.with_context(context)?;
    let record = crate::db::DownloadRecord {
        asin: asin.to_owned(),
        kind: kind.to_owned(),
        acr: license.and_then(|l| l.acr.clone()),
        content_format: content_format.to_owned(),
        variant: variant.to_owned(),
        request_kind: request_kind.to_owned(),
        version: license.and_then(|l| l.version.clone()),
        sku: license.and_then(|l| l.sku.clone()),
        file_path: dest.display().to_string(),
        file_size: size,
    };
    db.record_download(marketplace.to_owned(), record)
        .await
        .with_context(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The local pre-skip check for recorded Widevine originals.
    #[test]
    fn recorded_cenc_repair_checks_only_matching_files_on_disk() {
        use crate::widevine::cenc::fixtures::cenc_file;

        const KID_A: [u8; 16] = [0xA1; 16];
        const KID_B: [u8; 16] = [0xB2; 16];
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name).display().to_string();
        let record_as = |name: &str, request_kind: &str, format: &str, variant: &str| {
            crate::db::DownloadRecord {
                asin: "B0EXAMPLE1".into(),
                kind: "audio".into(),
                acr: None,
                content_format: format.into(),
                variant: variant.into(),
                request_kind: request_kind.into(),
                version: None,
                sku: None,
                file_path: at(name),
                file_size: None,
            }
        };
        let record = |name: &str, request_kind: &str| {
            record_as(name, request_kind, "AAC_44_128", "original")
        };
        let write_pair = |stem: &str, sidecar_kid: Option<[u8; 16]>| {
            std::fs::write(tmp.path().join(format!("{stem}.cenc")), cenc_file(KID_B, 8)).unwrap();
            if let Some(kid) = sidecar_kid {
                super::super::widevine::write_test_wvkey(
                    &tmp.path().join(format!("{stem}.wvkey")),
                    kid,
                );
            }
        };
        write_pair("intact", Some(KID_B));
        write_pair("mismatch", Some(KID_A));
        write_pair("keyless", None);
        std::fs::write(tmp.path().join("book.aaxc"), b"1234").unwrap();
        let kinds = vec!["widevine-aac-high".to_owned(), "mpeg".to_owned()];
        let problem = |records: &[crate::db::DownloadRecord]| {
            recorded_cenc_repair(records, &kinds)
                .map(|(reason, record)| (reason, record.file_path.clone()))
        };

        // An intact pair, a removed source and other formats: plain skip.
        let fine = [
            record("intact.cenc", "widevine-aac-high"),
            record("removed.cenc", "widevine-aac-high"),
            record("book.aaxc", "widevine-aac-high"),
        ];
        assert_eq!(problem(&fine), None);

        // Each kind of broken pair is found, with the record it is about …
        assert_eq!(
            problem(&[
                record("intact.cenc", "widevine-aac-high"),
                record("mismatch.cenc", "widevine-aac-high"),
            ]),
            Some((
                CencRepair::Pair(CencPairProblem::KeyMismatch),
                at("mismatch.cenc")
            ))
        );
        assert_eq!(
            problem(&[record("keyless.cenc", "widevine-aac-high")]),
            Some((
                CencRepair::Pair(CencPairProblem::SidecarMissing),
                at("keyless.cenc")
            ))
        );
        // A fitting pair whose file no longer has its recorded size: the
        // Widevine path has to say whether it is whole.
        let sized = |size| crate::db::DownloadRecord {
            file_size: Some(size),
            ..record("intact.cenc", "widevine-aac-high")
        };
        let size = std::fs::metadata(tmp.path().join("intact.cenc"))
            .unwrap()
            .len();
        assert_eq!(problem(&[sized(size)]), None);
        assert_eq!(
            problem(&[sized(size + 1)]),
            Some((CencRepair::SizeChanged, at("intact.cenc")))
        );
        // … but only for a record this request resolves to.
        assert_eq!(
            problem(&[record("mismatch.cenc", "widevine-xhe-high")]),
            None
        );

        // A download in another format satisfies the request: a grant
        // would not fit the broken pair any more, so it is left alone —
        // whether the other one is an intact original, a decrypted file
        // whose source was removed, or a plain MP3.
        let broken = || record("mismatch.cenc", "widevine-aac-high");
        let found = Some((
            CencRepair::Pair(CencPairProblem::KeyMismatch),
            at("mismatch.cenc"),
        ));
        for (name, kind, format, variant) in [
            ("intact.cenc", "widevine-aac-high", "AAC_44_134", "original"),
            ("gone.m4b", "widevine-aac-high", "AAC_44_134", "decrypted"),
            ("book.mp3", "mpeg", "MPEG", "original"),
        ] {
            let other = record_as(name, kind, format, variant);
            assert_eq!(problem(&[broken(), other]), None, "{name}");
        }
        // Not by its own decrypted file (the wrong key produced it), not
        // by another broken pair, and not by a download the request does
        // not resolve to.
        for (name, kind, format, variant) in [
            (
                "mismatch.m4b",
                "widevine-aac-high",
                "AAC_44_128",
                "decrypted",
            ),
            (
                "keyless.cenc",
                "widevine-aac-high",
                "AAC_44_134",
                "original",
            ),
            ("book.aaxc", "adrm-normal", "AAX_22_64", "original"),
        ] {
            let other = record_as(name, kind, format, variant);
            assert_eq!(problem(&[broken(), other]), found, "{name}");
        }
    }

    #[test]
    fn summary_line_counts_items_and_artifact_kinds() {
        let mut c = Counters::default();
        for kind in [
            "audio",
            "cover",
            "cover",
            "chapter",
            "pdf",
            "decrypted",
            "bogus",
        ] {
            c.bump(kind); // "bogus" is ignored
        }
        c.items_done = 2;
        c.failed = 1;
        assert_eq!(
            summary_line(&c, 5),
            "[2/5] · audio 1 · cover 2 · chapter 1 · pdf 1 · decrypted 1 · failed 1"
        );
    }

    /// Cross-path dedup: the audio skip is `downloaded_request_kinds` matched
    /// against `request_kind::skip_equivalents` — the exact composition in
    /// `skip_already_downloaded`. Here it runs against a real recorded row, so
    /// a regression in the query (its `status`/`kind` filter) or in the skip
    /// set surfaces: a Widevine download is recognised by a forced-FairPlay
    /// request at the same codec+quality, and never at a different one.
    #[tokio::test]
    async fn a_recorded_download_dedups_across_paths_only_at_matching_codec_quality() {
        use crate::downloader::Quality;

        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Db::open(dir.path().join("downloads_test.sqlite"), 5000)
            .await
            .unwrap();
        db.record_download(
            "de".to_owned(),
            crate::db::DownloadRecord {
                asin: "B0CROSS001".into(),
                kind: "audio".into(),
                acr: None,
                content_format: "AAC_44_128".into(),
                variant: "original".into(),
                request_kind: "widevine-aac-high".into(),
                version: None,
                sku: None,
                file_path: "/dl/book.AAC_44_128.m4a".into(),
                file_size: None,
            },
        )
        .await
        .unwrap();

        let recorded = db
            .downloaded_request_kinds("B0CROSS001".to_owned(), "de".to_owned())
            .await
            .unwrap();
        assert_eq!(recorded, ["widevine-aac-high"]);

        // The decision `skip_already_downloaded` makes for an Audio target.
        let skips = |xhe, quality| {
            recorded
                .iter()
                .any(|k| request_kind::skip_equivalents(xhe, quality).contains(k))
        };

        // A forced-FairPlay request at the same codec+quality dedups the
        // Widevine download — the cross-path invariant, end to end.
        assert!(skips(false, Quality::High), "widevine→fairplay at aac/high");
        // A different quality or codec is a different artifact — never skipped.
        assert!(
            !skips(false, Quality::Normal),
            "aac/normal must not skip aac/high"
        );
        assert!(
            !skips(true, Quality::High),
            "xhe/high must not skip aac/high"
        );
    }
}
