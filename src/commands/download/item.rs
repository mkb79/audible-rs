//! The per-item download pipeline: the immutable [`DownloadPlan`],
//! [`download_one`] (skip logic, license choice, artifact loop, decrypt
//! tail), the batch counters and the download-record bookkeeping.

use super::widevine::CencPairProblem;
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
    /// Catalog documents for titles the library does not hold (AUD-197).
    pub(super) external: &'a super::ExternalDocs,
    /// The account's loaded Widevine CDM (+ security level), if configured.
    pub(super) cdm: Option<&'a (crate::widevine::Cdm, u8)>,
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
    // The audio request-kind candidates feed both the record-based skip
    // and the license-reuse lookup below.
    let audio_candidates = request_kind::candidates(plan.widevine, plan.codec_xhe, plan.quality);
    // Set when a recorded Widevine original still has work for the Widevine
    // path (issue #150): its key or file needs repair, or `--decrypt` has
    // not produced its decrypted file yet. The audio target then stays.
    let mut rework_widevine: Option<widevine::RecordedCenc> = None;
    if !plan.force && !plan.no_db_write {
        rework_widevine = skip_already_downloaded(
            ctx,
            plan.marketplace,
            asin,
            &mut targets,
            &audio_candidates,
            plan.decrypt.is_some(),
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
    let mut widevine_audio = plan.widevine || rework_widevine.is_some();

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
        && targets
            .iter()
            .any(|target| matches!(target, Artifact::Audio));

    // Re-use a stored, still-valid license for this title (the content URL is
    // stable), which skips a fresh licenserequest entirely — unless
    // `--relicense` forces a fresh grant.
    let mut license = if plan.relicense || !wants_aaxc_audio {
        None
    } else {
        reuse_license(ctx, plan.marketplace, asin, audio_candidates).await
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
                if plan.cdm.is_some() {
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
            Artifact::Audio if widevine_audio => {
                let (cdm, security_level) = plan.cdm.context(
                    "this title is streaming-only and needs a Widevine CDM — configure one \
                     with `account widevine fetch <URL>` or `account widevine set <PATH>`",
                )?;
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
                    cdm,
                    *security_level,
                    plan.dir,
                    &base,
                    plan.force,
                    plan.no_db_write,
                    plan.decrypt,
                    plan.keep_source,
                    rework_widevine.as_ref(),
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
    // The Widevine path already decrypted inline (with the content key), so the
    // aaxc decrypt step only runs for the aaxc path.
    if let Some(tool) = plan.decrypt.filter(|_| !widevine_audio) {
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
/// Returns the recorded Widevine original that has work left for the
/// Widevine path ([`WidevineRework`]) — the audio target then stays.
async fn skip_already_downloaded(
    ctx: &Ctx,
    marketplace: &str,
    asin: &str,
    targets: &mut BTreeSet<Artifact>,
    audio_request_kinds: &[String],
    decrypt: bool,
) -> Result<Option<widevine::RecordedCenc>> {
    let db = ctx
        .open_library_db()
        .await
        .context("could not consult the download records (skip check)")?;
    let mut keep = BTreeSet::new();
    let mut rework_widevine = None;
    let audio_records = |variant: &'static str| {
        db.download_records_variant(
            asin.to_owned(),
            marketplace.to_owned(),
            "audio".to_owned(),
            variant.to_owned(),
        )
    };
    for target in targets.iter().copied() {
        // Covers (per size) and chapters (per flat/tree) have variants; their
        // skip is decided per variant in-branch.
        if matches!(target, Artifact::Cover | Artifact::Chapter) {
            keep.insert(target);
            continue;
        }
        let recorded = if matches!(target, Artifact::Audio) {
            // Format-aware (AUD-93): skip only when a format the request could
            // resolve to is already downloaded, so a different format/codec of
            // the same title is not blocked (covers both variants).
            db.downloaded_request_kinds(asin.to_owned(), marketplace.to_owned())
                .await
                .context("could not consult the download records (skip check)")?
                .iter()
                .any(|k| audio_request_kinds.contains(k))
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
            // against its key sidecar before it is skipped — locally, with
            // no license request. A pair that does not fit goes through the
            // Widevine path, which repairs the key or replaces the file. So
            // does an intact pair that `--decrypt` has no decrypted file
            // for: the aaxc decrypt step below does not read `.cenc`, and
            // the record of a file decrypted with a wrong key was dropped.
            let context = "could not consult the download records (skip check)";
            let originals = audio_records("original").await.context(context)?;
            let decrypted = if decrypt {
                audio_records("decrypted").await.context(context)?
            } else {
                Vec::new()
            };
            let rework = recorded_cenc_rework(&originals, &decrypted, audio_request_kinds, decrypt);
            if let Some((rework, record)) = rework {
                let reason = match rework {
                    WidevineRework::Repair(CencPairProblem::SidecarMissing) => {
                        "needs repair (its key sidecar is missing)"
                    }
                    WidevineRework::Repair(CencPairProblem::SidecarInvalid) => {
                        "needs repair (its key sidecar is damaged)"
                    }
                    WidevineRework::Repair(CencPairProblem::TrackUnreadable) => {
                        "needs repair (its audio key id cannot be read)"
                    }
                    WidevineRework::Repair(CencPairProblem::KeyMismatch) => {
                        "needs repair (its key sidecar does not belong to the audio)"
                    }
                    WidevineRework::Decrypt => "is not decrypted yet",
                };
                eprintln!(
                    "{asin}: the recorded Widevine download {reason} — taking the Widevine path"
                );
                rework_widevine = Some(widevine::RecordedCenc {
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
    Ok(rework_widevine)
}

/// Why a recorded Widevine original is not skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WidevineRework {
    /// The file and its key sidecar do not fit.
    Repair(CencPairProblem),
    /// `--decrypt` was asked for, and no decrypted file is recorded for
    /// the original's format.
    Decrypt,
}

/// What is left to do for the recorded Widevine originals (`.cenc`) that
/// this request would resolve to and whose file is still on disk, and the
/// record it concerns. `None` when every such pair is intact and — with
/// `decrypt` — decrypted, or when the source was removed on purpose
/// (`--remove-source`): then the record alone decides, as before.
fn recorded_cenc_rework<'a>(
    originals: &'a [crate::db::DownloadRecord],
    decrypted: &[crate::db::DownloadRecord],
    audio_request_kinds: &[String],
    decrypt: bool,
) -> Option<(WidevineRework, &'a crate::db::DownloadRecord)> {
    let on_disk = || {
        originals
            .iter()
            .filter(|record| audio_request_kinds.contains(&record.request_kind))
            .filter(|record| {
                let path = Path::new(&record.file_path);
                path.extension().is_some_and(|ext| ext == "cenc") && path.is_file()
            })
    };
    let broken = on_disk().find_map(|record| {
        super::widevine::check_cenc_pair(Path::new(&record.file_path))
            .into_iter()
            .next()
            .map(|problem| (WidevineRework::Repair(problem), record))
    });
    if broken.is_some() || !decrypt {
        return broken;
    }
    let undecrypted = |record: &&crate::db::DownloadRecord| {
        !decrypted
            .iter()
            .any(|done| done.content_format == record.content_format)
    };
    on_disk()
        .find(undecrypted)
        .map(|record| (WidevineRework::Decrypt, record))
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
    fn recorded_cenc_rework_checks_only_matching_files_on_disk() {
        use crate::widevine::cenc::fixtures::cenc_file;

        const KID_A: [u8; 16] = [0xA1; 16];
        const KID_B: [u8; 16] = [0xB2; 16];
        let tmp = tempfile::tempdir().unwrap();
        let record = |name: &str, request_kind: &str, variant: &str| crate::db::DownloadRecord {
            asin: "B0EXAMPLE1".into(),
            kind: "audio".into(),
            acr: None,
            content_format: "AAC_44_128".into(),
            variant: variant.into(),
            request_kind: request_kind.into(),
            version: None,
            sku: None,
            file_path: tmp.path().join(name).display().to_string(),
            file_size: None,
        };
        let original = |name: &str, request_kind: &str| record(name, request_kind, "original");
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
        let rework = |originals: &[crate::db::DownloadRecord]| {
            recorded_cenc_rework(originals, &[], &kinds, false)
                .map(|(rework, record)| (rework, record.file_path.clone()))
        };
        let at = |name: &str| tmp.path().join(name).display().to_string();

        // An intact pair, a removed source and other formats: plain skip.
        let fine = [
            original("intact.cenc", "widevine-aac-high"),
            original("removed.cenc", "widevine-aac-high"),
            original("book.aaxc", "widevine-aac-high"),
        ];
        assert_eq!(rework(&fine), None);

        // Each kind of broken pair is found, with the record it is about …
        assert_eq!(
            rework(&[
                original("intact.cenc", "widevine-aac-high"),
                original("mismatch.cenc", "widevine-aac-high"),
            ]),
            Some((
                WidevineRework::Repair(CencPairProblem::KeyMismatch),
                at("mismatch.cenc")
            ))
        );
        assert_eq!(
            rework(&[original("keyless.cenc", "widevine-aac-high")]),
            Some((
                WidevineRework::Repair(CencPairProblem::SidecarMissing),
                at("keyless.cenc")
            ))
        );
        // … but only for a record this request resolves to.
        assert_eq!(
            rework(&[original("mismatch.cenc", "widevine-xhe-high")]),
            None
        );
    }

    /// With `--decrypt`, an intact recorded pair without a decrypted file
    /// goes through the Widevine path — the state a key repair leaves
    /// behind, in the same run or after a crash, once the record of the
    /// file decrypted with the wrong key was dropped.
    #[test]
    fn recorded_cenc_without_decrypted_file_is_reworked_under_decrypt() {
        use crate::widevine::cenc::fixtures::cenc_file;

        const KID_B: [u8; 16] = [0xB2; 16];
        let tmp = tempfile::tempdir().unwrap();
        let record = |name: &str, format: &str, variant: &str| crate::db::DownloadRecord {
            asin: "B0EXAMPLE1".into(),
            kind: "audio".into(),
            acr: None,
            content_format: format.into(),
            variant: variant.into(),
            request_kind: "widevine-aac-high".into(),
            version: None,
            sku: None,
            file_path: tmp.path().join(name).display().to_string(),
            file_size: None,
        };
        std::fs::write(tmp.path().join("book.cenc"), cenc_file(KID_B, 8)).unwrap();
        super::super::widevine::write_test_wvkey(&tmp.path().join("book.wvkey"), KID_B);
        std::fs::write(tmp.path().join("book.aaxc"), b"1234").unwrap();
        let kinds = vec!["widevine-aac-high".to_owned()];
        let on_disk = [record("book.cenc", "AAC_44_128", "original")];
        let same_format = [record("book.m4b", "AAC_44_128", "decrypted")];
        let other_format = [record("other.m4b", "XHE_44_137", "decrypted")];

        let rework = |originals: &[crate::db::DownloadRecord],
                      decrypted: &[crate::db::DownloadRecord],
                      decrypt: bool| {
            recorded_cenc_rework(originals, decrypted, &kinds, decrypt)
                .map(|(rework, record)| (rework, record.file_path.clone()))
        };
        let book = Some((
            WidevineRework::Decrypt,
            tmp.path().join("book.cenc").display().to_string(),
        ));

        // Without `--decrypt` the intact pair is simply skipped.
        assert_eq!(rework(&on_disk, &[], false), None);
        // With it, a missing decrypted file of this format is work to do …
        assert_eq!(rework(&on_disk, &[], true), book);
        assert_eq!(rework(&on_disk, &other_format, true), book);
        // … a recorded one is not.
        assert_eq!(rework(&on_disk, &same_format, true), None);
        // A source removed on purpose and an aaxc stay with the old rules.
        let untouched = [
            record("removed.cenc", "AAC_44_128", "original"),
            record("book.aaxc", "AAX_44_128", "original"),
        ];
        assert_eq!(rework(&untouched, &[], true), None);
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
}
