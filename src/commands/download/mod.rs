//! `audible download` — download owned titles (M3). Targets the Adrm
//! aaxc path with resume support; aax is phasing out and not handled.
//! `--kind` selects artifacts (audio, chapter, pdf so far) so covers and
//! metadata can be fetched without the audiobook. Each fetched artifact
//! is recorded in the `downloads` table; granted licenses are stored in
//! the `licenses` table and re-used (the content URL is stable) until
//! they expire, so a repeat run needs no fresh licenserequest. The audio
//! key/iv lands in a small `<name>.voucher` sidecar next to the file.
//!
//! `--decrypt` (AUD-27) runs a lossless decrypt of the aaxc to a playable
//! m4b (aaxclean-cli or ffmpeg, subprocess) as the last step of each item's
//! job. Both are `kind = audio`, told apart by the `variant` column
//! (`original` aaxc vs `decrypted` m4b), so `db downloads list --kind audio`
//! shows both. `--keep-source` (default) keeps the aaxc; `--remove-source`
//! deletes it and drops the now-obsolete `(audio, original)` record.
//!
//! By default already-recorded artifacts are skipped (the database
//! record is authoritative — the file may have been decrypted and
//! deleted); `--force`/`defaults.overwrite = force` re-download, and
//! `--relicense` requests a fresh grant. Items are downloaded with a
//! bounded worker pool (`--jobs`, default 3); on an interactive stderr a
//! MultiProgress shows a summary line (item count + per-kind counters)
//! plus a byte bar per heavy (audio) transfer in flight.
//!
//! `--no-db-write` (AUD-101) is a quick-grab mode: the run writes nothing
//! to the database (no download records, no license persistence, no record
//! deletions) and applies no record-based skip — only the on-disk checks in
//! the target dir remain (resume, already-complete). It requires `--dir`,
//! which must lie outside the configured download_dir, so a throwaway run
//! can never touch the managed file tree. Database reads (`--title`,
//! `--missing`, naming, license reuse) stay available.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Arg, ArgAction};
use futures::StreamExt as _;
use indicatif::MultiProgress;

use crate::config::ctx::Ctx;
use crate::downloader::{
    DownloadError, DownloadOutcome, Quality, download_to_file, request_chapters,
    request_cover_images, request_license,
};
use crate::output::Output;

mod decrypt;
pub(crate) mod fairplay;
mod info;
mod orphans;
mod reorganize;
pub(crate) mod request_kind;
pub(crate) mod widevine;

pub(crate) use decrypt::voucher_is_usable;

/// Where the cross-process locks of download destinations live (see
/// [`crate::downloader::cenc::with_target_lock`]).
fn download_lock_dir(ctx: &Ctx) -> std::path::PathBuf {
    crate::session::runtime_dir(ctx)
        .join("audible")
        .join("download-locks")
}

use crate::naming::{base_filename, download_dir};
pub(crate) use reorganize::{hint_reorganize, key_affects_filenames};

/// `audible download`.
pub struct DownloadCommand;

/// Catalog documents for the run's titles that the library does not hold, by
/// ASIN — how they get named, since there is no stored document to read
/// (AUD-197). Empty unless `--allow-external` let some through.
pub(crate) type ExternalDocs = std::collections::BTreeMap<String, serde_json::Value>;

// Help-section headings for `download --help` (AUD-18): the many options
// group into what to select, which artifacts, general behavior, and the two
// specialized paths (decrypt, Widevine).
const H_SELECTION: &str = "Selection";
const H_ARTIFACTS: &str = "Artifacts";
const H_BEHAVIOR: &str = "Download behavior";
const H_DECRYPT: &str = "Decryption";
const H_WIDEVINE: &str = "Widevine (streaming / DASH)";
const H_FAIRPLAY: &str = "FairPlay (streaming / HLS)";

#[async_trait::async_trait]
impl super::Command for DownloadCommand {
    fn name(&self) -> &'static str {
        "download"
    }

    fn clap(&self) -> clap::Command {
        let base = clap::Command::new(self.name())
            .about("Download owned titles (aaxc, with resume)")
            .long_about(format!(
                "Download owned titles (aaxc, chapters, cover, pdf), with resume. \
                 Streaming-only titles (no aaxc asset) automatically use the Widevine/DASH \
                 path when a Widevine key source — a CDM or a licensing helper — is \
                 configured (see `account widevine`); force it with --widevine.\n\n{}",
                crate::config::filename_template::help_text()
            ));
        // Selection group heads the help: the shared --asin/--title source
        // args plus --missing/--include-archived (all added by add_source_args).
        let cmd = add_source_args(base)
            .mut_arg("asin", |a| a.help_heading(H_SELECTION))
            .mut_arg("title", |a| a.help_heading(H_SELECTION))
            .mut_arg("missing", |a| a.help_heading(H_SELECTION))
            .mut_arg("include_archived", |a| a.help_heading(H_SELECTION))
            .mut_arg("include_podcasts", |a| a.help_heading(H_SELECTION))
            .mut_arg("exclude_podcasts", |a| a.help_heading(H_SELECTION))
            .mut_arg("always_show_selector", |a| a.help_heading(H_SELECTION));
        cmd.arg(
                Arg::new("allow_external")
                    .help_heading(H_SELECTION)
                    .long("allow-external")
                    .action(ArgAction::SetTrue)
                    .help(
                        "Allow --asin values that are not in your library \
                         (needs a subscription that covers the title)",
                    ),
            )
            .arg(
                Arg::new("kind")
                    .help_heading(H_ARTIFACTS)
                    .long("kind")
                    .value_name("KIND,...")
                    .default_value("audio")
                    .help(
                        "Artifacts: audio,chapter,pdf,cover or all (comma-separated)",
                    ),
            )
            .arg(
                Arg::new("quality")
                    .help_heading(H_ARTIFACTS)
                    .long("quality")
                    .value_name("QUALITY")
                    .value_parser(["high", "normal"])
                    .default_value("high")
                    .help("Audio quality"),
            )
            .arg(
                Arg::new("cover_size")
                    .help_heading(H_ARTIFACTS)
                    .long("cover-size")
                    .value_name("PX,...")
                    .help(
                        "Cover size(s), comma-separated (overrides config): px, or \
                         `native` for each title's largest available cover",
                    ),
            )
            .arg(
                Arg::new("chapter_type")
                    .help_heading(H_ARTIFACTS)
                    .long("chapter-type")
                    .value_name("TYPE,...")
                    .help("Chapter title layout(s): flat, tree or both, comma-separated (overrides config)"),
            )
            .arg(
                Arg::new("dir")
                    .help_heading(H_BEHAVIOR)
                    .long("dir")
                    .value_name("DIR")
                    .help("Download directory (overrides the configured download_dir)"),
            )
            .arg(
                Arg::new("license_only")
                    .help_heading(H_BEHAVIOR)
                    .long("license-only")
                    .action(ArgAction::SetTrue)
                    .help(
                        "Only request the audio license a fresh download would get and print \
                         the grant (honors --widevine, --fairplay, --codec, --spatial; a forced \
                         path needs no key source); no key exchange, no downloaded files, no \
                         license or download records",
                    ),
            )
            .arg(
                Arg::new("force")
                    .help_heading(H_BEHAVIOR)
                    .long("force")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("skip_existing")
                    .help("Re-download artifacts even if already recorded (overrides config)"),
            )
            .arg(
                Arg::new("skip_existing")
                    .help_heading(H_BEHAVIOR)
                    .long("skip-existing")
                    .action(ArgAction::SetTrue)
                    .help("Skip artifacts already recorded in the database (overrides config)"),
            )
            .arg(
                Arg::new("relicense")
                    .help_heading(H_BEHAVIOR)
                    .long("relicense")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("skip_existing")
                    .help("Request a fresh license instead of reusing the stored one (implies --force)"),
            )
            .arg(
                Arg::new("no_db_write")
                    .help_heading(H_BEHAVIOR)
                    .long("no-db-write")
                    .action(ArgAction::SetTrue)
                    .requires("dir")
                    .conflicts_with("skip_existing")
                    .help(
                        "Quick-grab mode: record nothing in the database and apply no \
                         record-based skip (files already in --dir still resume/skip); \
                         requires --dir outside the configured download_dir",
                    ),
            )
            .arg(
                Arg::new("jobs")
                    .help_heading(H_BEHAVIOR)
                    .long("jobs")
                    .short('j')
                    .value_name("N")
                    .value_parser(clap::value_parser!(u32).range(1..))
                    .default_value("3")
                    .help("Number of items to download concurrently"),
            )
            .arg(
                Arg::new("decrypt")
                    .help_heading(H_DECRYPT)
                    .long("decrypt")
                    .action(ArgAction::SetTrue)
                    .help("Decrypt the downloaded aaxc to a playable m4b (overrides config)"),
            )
            .arg(
                Arg::new("decrypt_backend")
                    .help_heading(H_DECRYPT)
                    .long("decrypt-backend")
                    .value_name("TOOL")
                    .value_parser(["auto", "aaxclean", "ffmpeg"])
                    .help("Decrypt tool (auto = aaxclean-cli preferred, ffmpeg fallback)"),
            )
            .arg(
                Arg::new("remove_source")
                    .help_heading(H_DECRYPT)
                    .long("remove-source")
                    .action(ArgAction::SetTrue)
                    .help("Delete the source aaxc after a successful decrypt (overrides config)"),
            )
            .arg(
                Arg::new("keep_source")
                    .help_heading(H_DECRYPT)
                    .long("keep-source")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("remove_source")
                    .help("Keep the source aaxc after decrypt (overrides config)"),
            )
            .arg(
                Arg::new("widevine")
                    .help_heading(H_WIDEVINE)
                    .long("widevine")
                    .action(ArgAction::SetTrue)
                    .help(
                        "Force the Widevine/DASH path (needs an Android account and a \
                         configured Widevine key source: a CDM or a licensing helper, see \
                         `account widevine`). Streaming-only titles use it automatically.",
                    ),
            )
            .arg(
                Arg::new("fairplay")
                    .help_heading(H_FAIRPLAY)
                    .long("fairplay")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("widevine")
                    .help(
                        "Force the FairPlay/HLS path (needs a configured licensing helper; \
                         see `account fairplay set`). Reuses --codec and --spatial.",
                    ),
            )
            .arg(
                Arg::new("codec")
                    .help_heading(H_WIDEVINE)
                    .long("codec")
                    .value_name("CODEC")
                    .value_parser(["aac", "xhe"])
                    .default_value("aac")
                    .help("Widevine audio codec: aac (AAC-LC, universal) or xhe (xHE-AAC)"),
            )
            .arg(
                Arg::new("spatial")
                    .help_heading(H_WIDEVINE)
                    .long("spatial")
                    .action(ArgAction::SetTrue)
                    .help("Request Dolby Atmos (Widevine; needs a Widevine L1 device)"),
            )
            .arg(
                Arg::new("no_spatial")
                    .help_heading(H_WIDEVINE)
                    .long("no-spatial")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("spatial")
                    .help("Never request Atmos, even for spatial titles"),
            )
            .subcommand(reorganize::reorganize_command())
            .subcommand(orphans::orphans_command())
            .subcommand(info::info_command())
    }

    async fn run(&self, ctx: &Ctx, matches: &clap::ArgMatches) -> Result<()> {
        if let Some(("reorganize", sub)) = matches.subcommand() {
            return reorganize::reorganize(ctx, sub).await;
        }
        if let Some(("orphans", sub)) = matches.subcommand() {
            return orphans::orphans(ctx, sub).await;
        }
        if let Some(("info", sub)) = matches.subcommand() {
            return info::info(ctx, sub).await;
        }
        // A source is required for the download action (the group is not
        // clap-`required` so the subcommands need none).
        if !matches.contains_id("asin")
            && !matches.contains_id("title")
            && !matches.get_flag("missing")
        {
            bail!("specify what to download: --asin <ASIN>, --title <QUERY>, or --missing");
        }
        // Not expressible via clap `requires`: SetTrue flags count as
        // present through their default, so the relation never fires.
        if matches.get_flag("include_archived") && !matches.get_flag("missing") {
            bail!("--include-archived only applies to the --missing selection");
        }
        let quality = match matches.get_one::<String>("quality").map(String::as_str) {
            Some("normal") => Quality::Normal,
            _ => Quality::High,
        };
        // Parsed early: the Widevine/DASH flags feed both the download plan
        // and the format-aware `--missing` selection (AUD-96), which uses the
        // same request_kind candidates as the per-item skip.
        let force_widevine = matches.get_flag("widevine");
        let force_fairplay = matches.get_flag("fairplay");
        let codec_xhe = matches.get_one::<String>("codec").map(String::as_str) == Some("xhe");

        // Parsed up front: `--missing` resolves the item source from the
        // requested artifact kinds (items lacking any of them).
        let base_targets = parse_kinds(matches.get_one::<String>("kind").expect("default"))?;
        check_license_only(
            matches.get_flag("license_only"),
            base_targets.contains(&Artifact::Audio),
        )?;

        // Decrypt (AUD-27): the flag overrides the settings bundle. It applies
        // to the audio this run downloads and never widens `--kind` (AUD-212).
        let decrypt_on = resolve_decrypt(
            base_targets.contains(&Artifact::Audio),
            matches.get_flag("decrypt"),
            ctx.settings_view().map(|v| v.decrypt()).unwrap_or(false),
        )?;
        let keep_source = if matches.get_flag("keep_source") {
            true
        } else if matches.get_flag("remove_source") {
            false
        } else {
            ctx.settings_view()
                .map(|v| v.decrypt_keep_source())
                .unwrap_or(true)
        };
        let decrypt_backend = match matches
            .get_one::<String>("decrypt_backend")
            .map(String::as_str)
        {
            Some("aaxclean") => crate::config::schema::DecryptBackend::Aaxclean,
            Some("ffmpeg") => crate::config::schema::DecryptBackend::Ffmpeg,
            Some("auto") => crate::config::schema::DecryptBackend::Auto,
            _ => ctx
                .settings_view()
                .map(|v| v.decrypt_backend())
                .unwrap_or_default(),
        };

        // The run's own arguments are validated before anything is sent, so
        // a fresh download and its `--license-only` probe refuse the same
        // invalid ones. What only later download steps need (creating the
        // target dir, the decrypt tool, a key source) is checked there.
        //
        // `--no-db-write` (AUD-101): the quick-grab dir must not touch the
        // managed file tree — checked before create_dir_all so a rejected
        // run does not even leave an empty directory behind (clap's
        // `requires` guarantees an explicit --dir).
        let no_db_write = matches.get_flag("no_db_write");
        if no_db_write && let Some(dir) = matches.get_one::<String>("dir") {
            ensure_outside_download_dir(Path::new(dir), &download_dir(ctx)?)?;
        }
        let cover_sizes = if base_targets.contains(&Artifact::Cover) {
            parse_cover_sizes(&resolve_cover_sizes(ctx, matches))?
        } else {
            Vec::new()
        };
        let chapter_types = if base_targets.contains(&Artifact::Chapter) {
            parse_chapter_types(&resolve_chapter_types(ctx, matches))?
        } else {
            Vec::new()
        };

        let client = ctx.client().await?;
        // `download` operates on a single marketplace (one host per
        // request); `-m` must resolve to exactly one.
        let marketplace = ctx.marketplace_single()?;
        // Podcast inclusion (AUD-196): the flag overrides the settings default.
        let include_podcasts = if matches.get_flag("include_podcasts") {
            true
        } else if matches.get_flag("exclude_podcasts") {
            false
        } else {
            ctx.settings_view()
                .map(|v| v.include_podcasts())
                .unwrap_or(true)
        };
        let (asins, external) = resolve_source(
            ctx,
            &marketplace,
            matches,
            &base_targets,
            // `--missing` treats a title as present when any DRM path already
            // has it at the requested codec+quality (cross-path dedup), so a
            // forced path does not re-fetch what another path downloaded.
            request_kind::skip_equivalents(codec_xhe, quality),
            include_podcasts,
        )
        .await?;
        if asins.is_empty() {
            // D7: an explicitly named selection that resolves to nothing
            // is an error; an empty --missing sweep is a legitimate no-op.
            if matches.get_many::<String>("asin").is_some()
                || matches.get_many::<String>("title").is_some()
            {
                crate::commands::items::require_nonempty(&asins, "items")?;
            }
            eprintln!("no items to download");
            return Ok(());
        }

        let spatial = matches.get_flag("spatial");

        // `--license-only` is a probe: it sends the licenserequest a fresh
        // download would send (no stored license, no recorded download) and
        // stops at the grant. The Widevine key source is loaded as below,
        // since it decides the streaming-only step and the spatial offer; it
        // is never used for a key. A forced path needs none, but a configured
        // one that does not load is a fault the probe names, as the download
        // does (AUD-353).
        if matches.get_flag("license_only") {
            let WidevineSource {
                cdm,
                bridge: wv_bridge,
                fault,
            } = load_widevine_source(ctx)?;
            if force_widevine
                && cdm.is_none()
                && wv_bridge.is_none()
                && let Some(fault) = fault
            {
                return Err(fault);
            }
            if force_fairplay && ctx.account()?.fairplay_helper.is_some() {
                fairplay::load_bridge(ctx)?;
            }
            let options = probe::ProbeOptions {
                marketplace: &marketplace,
                quality,
                widevine: force_widevine,
                fairplay: force_fairplay,
                xhe: codec_xhe,
                spatial,
                widevine_source: cdm.is_some() || wv_bridge.is_some(),
                cdm_level: cdm.as_ref().map(|(_, level)| *level),
            };
            return probe::probe_licenses(ctx, client, &asins, &options).await;
        }

        let dir = match matches.get_one::<String>("dir") {
            Some(dir) => PathBuf::from(dir),
            None => download_dir(ctx)?,
        };

        std::fs::create_dir_all(&dir)
            .with_context(|| format!("could not create {}", dir.display()))?;

        // Progress is shown only on an interactive stderr and not under
        // --quiet. The MultiProgress hosts the summary line plus a byte bar
        // per heavy (audio) transfer in flight.
        let show_progress = !matches.get_flag("quiet") && console::Term::stderr().is_term();
        let multi = show_progress.then(MultiProgress::new);

        // Resolve the decrypt tool up front so a missing/too-old tool fails
        // before anything is downloaded.
        let decryptor = if decrypt_on {
            Some(decrypt::select(decrypt_backend).await?)
        } else {
            None
        };

        // Widevine/DASH path (AUD-56e): `--widevine` forces it; otherwise it is
        // an automatic fallback for streaming-only titles with no aaxc asset.
        // The key source is loaded once and shared; absent = only aaxc titles
        // work.
        let WidevineSource {
            cdm,
            bridge: wv_bridge,
            fault,
        } = load_widevine_source(ctx)?;
        if force_widevine && cdm.is_none() && wv_bridge.is_none() {
            // Surface the specific reason up front rather than per item: a
            // configured-but-unloadable source reports its own fault; otherwise
            // name both ways to configure one.
            if let Some(fault) = fault {
                return Err(fault);
            }
            bail!(
                "`--widevine` needs a Widevine key source — configure a CDM with \
                 `account widevine fetch <URL>` or `account widevine set <PATH>`, or a \
                 licensing helper with `account widevine set --helper <COMMAND>`"
            );
        }
        // FairPlay/HLS path: `--fairplay` only (never automatic), so the helper
        // is loaded just when forced — surfacing a missing one up front.
        let fp_bridge = if force_fairplay {
            Some(fairplay::load_bridge(ctx)?)
        } else {
            None
        };

        // In-flight collision claims of this run (A4): shared across the
        // concurrent batch so identically-named distinct titles cannot
        // stream to one path.
        let claims = crate::naming::ClaimedStems::default();
        let plan = DownloadPlan {
            quality,
            marketplace: &marketplace,
            base_targets: &base_targets,
            dir: &dir,
            cover_sizes: &cover_sizes,
            chapter_types: &chapter_types,
            relicense: matches.get_flag("relicense"),
            force: overwrite_policy(ctx, matches) == crate::config::schema::OverwritePolicy::Force,
            no_db_write,
            decrypt: decryptor.as_ref(),
            keep_source,
            widevine: force_widevine,
            codec_xhe,
            spatial,
            fairplay: force_fairplay,
            cdm: cdm.as_ref(),
            wv_bridge: wv_bridge.as_ref(),
            fp_bridge: fp_bridge.as_ref(),
            external: &external,
            mp: multi.as_ref(),
            claims: &claims,
        };

        let jobs = *matches.get_one::<u32>("jobs").expect("default") as usize;
        let total = asins.len();
        let single = total == 1;

        let counters = Counters::default();
        // A persistent summary line (item count + per-kind counters) above
        // the per-transfer bars.
        let summary = multi.as_ref().map(|m| {
            let bar = m.add(indicatif::ProgressBar::new_spinner());
            bar.set_style(
                indicatif::ProgressStyle::with_template("{msg}").expect("valid template"),
            );
            bar.set_message(summary_line(&counters, total));
            bar
        });

        // Bounded worker pool over the items: up to `jobs` downloads in
        // flight (no explicit queue — the work set is known up front). Each
        // future yields its result so the consumer can aggregate and refresh
        // the summary as items complete.
        let plan_ref = &plan;
        let summary_ref = summary.as_ref();
        let multi_ref = multi.as_ref();
        // Consume the worker stream under an interrupt guard. The stream owns
        // every in-flight `download_one`, and each of those may hold a helper
        // `Session`; building it inside this future means a Ctrl-C or SIGTERM
        // cancels the future, drops the stream, and ends each helper's process
        // group — rather than orphaning a hung one when the default signal
        // action kills the CLI without running destructors (AUD-347 B).
        let (counters, rows) = crate::commands::interrupt::until_signal(async move {
            let mut counters = counters;
            let mut rows: Vec<Vec<String>> = Vec::new();
            let mut stream = futures::stream::iter(asins)
                .map(|asin| async move {
                    let result = download_one(ctx, client, &asin, plan_ref).await;
                    (asin, result)
                })
                .buffer_unordered(jobs);
            while let Some((asin, result)) = stream.next().await {
                match result {
                    Ok(written) => {
                        for (kind, path) in written {
                            counters.bump(&kind);
                            rows.push(vec![asin.clone(), kind, path]);
                        }
                    }
                    // A single explicit target keeps the old behavior: propagate.
                    Err(error) if single => return Err(error),
                    // In a batch one bad item must not abort the rest; warn
                    // (without clobbering the bars) and fail at the end.
                    Err(error) => {
                        let line = format!("error for {asin}: {error:#}");
                        match multi_ref {
                            Some(m) => {
                                let _ = m.println(line);
                            }
                            None => eprintln!("{line}"),
                        }
                        counters.failed += 1;
                    }
                }
                counters.items_done += 1;
                if let Some(bar) = summary_ref {
                    bar.set_message(summary_line(&counters, total));
                }
            }
            Ok((counters, rows))
        })
        .await?;
        if let Some(bar) = &summary {
            bar.finish_and_clear();
        }

        let (output, failure) = batch_outcome(rows, counters.failed, total);
        if output.is_none() && failure.is_none() {
            eprintln!("nothing downloaded");
        }
        ctx.print_outcome(output.as_ref(), failure)
    }
}

/// What a finished `download` batch reports: the written artifacts as one
/// table, in a fixed order whatever the completion order, and the failure
/// when any item failed. Decided together, so `-o json` prints one envelope
/// that carries the error and the artifacts that were written (AUD-355).
fn batch_outcome(
    mut rows: Vec<Vec<String>>,
    failed: usize,
    total: usize,
) -> (Option<Output>, Option<anyhow::Error>) {
    rows.sort();
    let output = (!rows.is_empty()).then(|| Output::table(vec!["asin", "artifact", "path"], rows));
    let failure = (failed > 0).then(|| anyhow!("{failed} of {total} item(s) failed"));
    (output, failure)
}

mod artifacts;
mod item;
mod license;
mod probe;
mod route;

use item::{Counters, DownloadPlan, download_one, summary_line};

/// The account's Widevine key source: the local CDM (with its security level)
/// or the external licensing helper, at most one of them set, plus the load
/// error of a configured one that did not load.
struct WidevineSource {
    cdm: Option<(crate::widevine::Cdm, u8)>,
    bridge: Option<widevine::WidevineBridge>,
    /// Why a configured source did not load (the CDM's error first). A run
    /// that needs a source reports it instead of "none configured".
    fault: Option<anyhow::Error>,
}

/// The account's Widevine key source, loaded once per run: a local CDM (`.wvd`,
/// with its security level) or an external licensing helper. One that does not
/// load counts as absent, its load error kept for a run that needs a source. An account
/// configures at most one, and a hand-edited config with both is refused rather
/// than silently picking one.
fn load_widevine_source(ctx: &Ctx) -> Result<WidevineSource> {
    let account = ctx.account().ok();
    let configured_cdm = account.as_ref().is_some_and(|a| a.widevine_cdm.is_some());
    let configured_helper = account
        .as_ref()
        .is_some_and(|a| a.widevine_helper.is_some());
    let mut fault = None;
    let cdm = match widevine::load_cdm(ctx) {
        Ok(cdm) => Some(cdm),
        Err(error) => {
            if configured_cdm {
                fault = Some(error);
            }
            None
        }
    };
    let bridge = match widevine::load_helper_bridge(ctx) {
        Ok(bridge) => Some(bridge),
        Err(error) => {
            if configured_helper && fault.is_none() {
                fault = Some(error);
            }
            None
        }
    };
    if cdm.is_some() && bridge.is_some() {
        bail!(
            "this account has both a Widevine CDM (.wvd) and a Widevine helper configured \
             — remove one with `account widevine remove`"
        );
    }
    Ok(WidevineSource { cdm, bridge, fault })
}

/// `--license-only` probes the audio license, so it needs the audio artifact.
/// With an audio-less `--kind` it would probe something the selection excludes;
/// the user decides instead (as for `--decrypt`, AUD-212).
fn check_license_only(license_only: bool, audio_selected: bool) -> Result<()> {
    if license_only && !audio_selected {
        bail!(
            "--license-only probes the audio license, which --kind does not select; \
             add `audio` to --kind, or drop --license-only"
        );
    }
    Ok(())
}

/// Adds the item-source flags: the shared `--asin`/`--title` pair plus
/// `--missing` (at least one required; `--missing` is exclusive).
fn add_source_args(cmd: clap::Command) -> clap::Command {
    crate::commands::items::item_source_args(cmd)
        .arg(
            Arg::new("missing")
                .long("missing")
                .action(ArgAction::SetTrue)
                .conflicts_with_all(["asin", "title"])
                .help(
                    "Download every owned item in the marketplace that is missing the \
                     requested --kind artifact(s); audio counts as missing unless a \
                     format the current flags resolve to is already downloaded",
                ),
        )
        .arg(
            Arg::new("include_archived")
                .long("include-archived")
                .action(ArgAction::SetTrue)
                .help(
                    "Also fetch archived titles — --missing skips them by default \
                     (archive state is as of the last library sync)",
                ),
        )
        .arg(
            Arg::new("include_podcasts")
                .long("include-podcasts")
                .action(ArgAction::SetTrue)
                .conflicts_with("exclude_podcasts")
                .help(
                    "Include podcast shows and their episodes (default; overrides \
                     config). A show given by --asin downloads all its episodes",
                ),
        )
        .arg(
            Arg::new("exclude_podcasts")
                .long("exclude-podcasts")
                .action(ArgAction::SetTrue)
                .help("Skip all podcast shows and episodes (overrides config)"),
        )
        .arg(
            Arg::new("always_show_selector")
                .long("always-show-selector")
                .action(ArgAction::SetTrue)
                .help(
                    "Always show the manual selector when filtering items \
                     using --title, even if the filter only returned a single \
                     item (overrides config)",
                ),
        )
        .group(
            // Not `required`: the `reorganize`/`orphans` subcommands need no
            // source. The download path enforces a source manually (see `run`).
            clap::ArgGroup::new("source")
                .args(["asin", "title", "missing"])
                .multiple(true),
        )
}

/// Resolves the item source to a list of ASINs: `--asin`/`--title` go
/// through the shared resolver (title search + interactive pick), and
/// `--missing` queries the library for items lacking any of the requested
/// `kinds` — audio counts as present only in one of the run's
/// `audio_request_kinds` (format-aware, AUD-96).
async fn resolve_source(
    ctx: &Ctx,
    marketplace: &str,
    matches: &clap::ArgMatches,
    kinds: &BTreeSet<Artifact>,
    audio_request_kinds: Vec<String>,
    include_podcasts: bool,
) -> Result<(Vec<String>, ExternalDocs)> {
    let asins: Vec<String> = crate::commands::strings(matches, "asin");

    // Scope the database handle so it is dropped before the download
    // helpers open their own connections.
    let db = ctx.open_library_db().await?;
    if matches.get_flag("missing") {
        // The selection is DB-based, so honor the auto-sync policy like
        // `library list --missing` does — this is also what keeps the
        // archive filter (below) from working on a stale view (AUD-110).
        crate::library_sync::maybe_auto_sync(ctx, &db).await?;
        let kind_values: Vec<String> = kinds.iter().map(|kind| kind.kind().to_owned()).collect();
        let include_archived = matches.get_flag("include_archived");
        let asins = db
            .missing_download_asins(
                vec![marketplace.to_owned()],
                kind_values.clone(),
                audio_request_kinds.clone(),
                include_archived,
                false,
                include_podcasts,
            )
            .await?;
        // Count what the always-on lapsed-right filter dropped (AUD-104):
        // no opt-out flag — a lapsed title cannot license — but a silent
        // shrink of the sweep would read as "everything is fetched".
        let with_lapsed = db
            .missing_download_asins(
                vec![marketplace.to_owned()],
                kind_values.clone(),
                audio_request_kinds.clone(),
                include_archived,
                true,
                include_podcasts,
            )
            .await?;
        let lapsed = with_lapsed.len().saturating_sub(asins.len());
        if lapsed > 0 {
            ctx.warn(
                "lapsed_skipped",
                format!(
                    "skipped {lapsed} title(s) no longer covered by your subscription \
                     (as of the last library sync); buying one makes it downloadable again"
                ),
            );
        }
        if !include_archived {
            let unfiltered = db
                .missing_download_asins(
                    vec![marketplace.to_owned()],
                    kind_values,
                    audio_request_kinds,
                    true,
                    true,
                    include_podcasts,
                )
                .await?;
            let skipped = unfiltered.len().saturating_sub(with_lapsed.len());
            if skipped > 0 {
                ctx.warn(
                    "archived_skipped",
                    format!(
                        "skipped {skipped} archived title(s) (as of the last library \
                         sync); use --include-archived to fetch them"
                    ),
                );
            }
        }
        // `--missing` reads the database, so every ASIN it names is held —
        // nothing here can be external.
        return Ok((asins, Default::default()));
    }
    // `--asin` is the only unchecked source: `--title` and `--missing` resolve
    // against the database and can only ever name rows that exist. A mistyped
    // ASIN, by contrast, does not fail — with a subscription that covers it, it
    // downloads, and the user silently receives a title they never asked for.
    // Checked on the raw request, before podcast expansion and before the first
    // licenserequest, so nothing is fetched (AUD-197).
    let external = if asins.is_empty() {
        Default::default()
    } else {
        reconcile_external(
            ctx,
            &db,
            marketplace,
            &asins,
            matches.get_flag("allow_external"),
        )
        .await?
    };
    // Where external titles are filed only matters to a run that writes
    // files; `--license-only` writes none.
    if !external.is_empty() && !matches.get_flag("license_only") {
        eprintln!(
            "{} title(s) are not in your library — filing them under {}/. \
             They are named once, now: with no library entry to re-read, a later \
             `filename_template` change cannot reach them, and `download reorganize` \
             only carries them along when the download directory moves.",
            external.len(),
            crate::naming::EXTERNAL_DIR
        );
    }

    let always_show_selector = if matches.get_flag("always_show_selector") {
        true
    } else {
        ctx.settings_view()
            .map(|v| v.always_show_selector())
            .unwrap_or(false)
    };

    let titles: Vec<String> = crate::commands::strings(matches, "title");
    let resolved = crate::commands::items::resolve_asins(
        &db,
        marketplace,
        asins,
        titles,
        crate::commands::items::PodcastMode::Download {
            include: include_podcasts,
        },
        always_show_selector,
    )
    .await?;

    // Lapsed-right pre-check (AUD-104), full identity with the external
    // check above: anything the stored doc does not prove consumable is
    // refused before the first licenserequest — the request would only
    // return the same verdict as a raw server denial. External ASINs have
    // no library row and pass through here untouched (their right was
    // already checked against the catalog); an episode is judged by its
    // parent show's doc and reported as that show, once.
    let lapsed = db
        .lapsed_titles(marketplace.to_owned(), resolved.clone())
        .await?;
    if !lapsed.is_empty() {
        for (asin, title) in &lapsed {
            eprintln!(
                "{asin} ({title}): in your library, but your subscription no longer \
                 covers it — buying it makes it downloadable again"
            );
        }
        bail!("{} selected title(s) cannot be downloaded", lapsed.len());
    }
    Ok((resolved, external))
}

/// A `--kind` artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Artifact {
    Audio,
    Chapter,
    Pdf,
    Cover,
}

impl Artifact {
    /// Every currently implemented artifact (the `all` keyword).
    const ALL: [Artifact; 4] = [
        Artifact::Audio,
        Artifact::Chapter,
        Artifact::Pdf,
        Artifact::Cover,
    ];

    /// The `downloads.kind` value this artifact is tracked under.
    fn kind(self) -> &'static str {
        match self {
            Artifact::Audio => "audio",
            Artifact::Chapter => "chapter",
            Artifact::Pdf => "pdf",
            Artifact::Cover => "cover",
        }
    }
}

/// Parses a comma-separated cover-size list, de-duplicating. Each entry is a
/// pixel value or `native`, validated by the same rule the config uses
/// (`schema::validate_cover_size`), so a flag and a settings bundle cannot
/// disagree about what a size is.
fn parse_cover_sizes(sizes: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for size in sizes.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        crate::config::schema::validate_cover_size(size)
            .map_err(|reason| anyhow::anyhow!(reason))?;
        let size = size.to_ascii_lowercase();
        if !out.contains(&size) {
            out.push(size);
        }
    }
    if out.is_empty() {
        bail!("--cover-size selected nothing");
    }
    Ok(out)
}

/// Reconciles the requested `--asin` values against the library, and returns the
/// catalog documents of the ones it lets through that the library does not hold
/// — non-empty only under `--allow-external` (AUD-197).
///
/// Four things can be wrong with an ASIN the library does not hold, and
/// `--allow-external` relaxes exactly **one** of them — the membership check.
/// It says "this title is not mine yet", not "take whatever I typed":
///
/// | | refused with `--allow-external`? |
/// | --- | --- |
/// | the catalog could not be asked | **yes** — we could not name it either |
/// | no such product | **yes** — an override is not a licence to guess |
/// | the subscription does not cover it | **yes** — the license would fail anyway |
/// | simply not added yet | no — this is the case it exists for |
async fn reconcile_external(
    ctx: &Ctx,
    db: &crate::db::Db,
    marketplace: &str,
    asins: &[String],
    allow_external: bool,
) -> Result<ExternalDocs> {
    use std::collections::BTreeMap;

    let unknown = crate::commands::items::unknown_asins(db, marketplace, asins).await?;
    if unknown.is_empty() {
        return Ok(BTreeMap::new());
    }

    // The membership check already decided these are not ours; the catalog only
    // says *why*, and supplies the name for the ones that get through. It never
    // decides — unreachable means refuse, not proceed.
    let docs = match ctx.client().await {
        Ok(client) => crate::catalog::documents(client, marketplace, &unknown)
            .await
            .map_err(anyhow::Error::from),
        Err(error) => Err(error),
    };
    let docs = match docs {
        Ok(docs) => docs,
        Err(error) => {
            eprintln!("could not reach the catalog: {error}");
            bail!(
                "{} requested ASIN(s) are not in your library, and the catalog \
                 could not be asked about them",
                unknown.len()
            );
        }
    };

    let mut external = BTreeMap::new();
    let mut refused = 0usize;
    for asin in &unknown {
        let Some(doc) = docs.get(asin) else {
            eprintln!("{asin}: not a product on {marketplace} — check the ASIN");
            refused += 1;
            continue;
        };
        let named = crate::models::library::build_full_title(doc)
            .map(|title| format!("{asin} ({title})"))
            .unwrap_or_else(|| asin.clone());
        if crate::models::library::is_consumable(doc) != Some(true) {
            eprintln!(
                "{named}: not in your library, and your subscription does not cover it — \
                 buying it puts it in your library"
            );
            refused += 1;
        } else if allow_external {
            external.insert(asin.clone(), doc.clone());
        } else {
            eprintln!(
                "{named}: not in your library — run `library sync` if you added it, \
                 or pass --allow-external to download it anyway"
            );
            refused += 1;
        }
    }
    if refused > 0 {
        bail!("{refused} requested ASIN(s) cannot be downloaded");
    }
    Ok(external)
}

/// Whether this run decrypts: `--decrypt` overrides the settings bundle, and
/// the answer is scoped to the audio the run actually downloads.
///
/// Decryption never *widens* the selection (AUD-212). A configured `decrypt`
/// is a standing preference about audio the user downloads, not an instruction
/// to download audio — letting it reach into `--kind` meant `--kind cover`
/// silently fetched and decrypted whole audiobooks.
///
/// `--decrypt` with an audio-less `--kind` is the one case with no sensible
/// answer: it asks to decrypt something the run will not fetch. Both silent
/// readings are a guess — download unasked-for audio, or drop the flag without
/// a word — so it is rejected and the user decides.
fn resolve_decrypt(audio_selected: bool, decrypt: bool, configured: bool) -> Result<bool> {
    if decrypt && !audio_selected {
        bail!(
            "--decrypt needs the audio artifact, which --kind does not select; \
             add `audio` to --kind, or drop --decrypt"
        );
    }
    Ok(audio_selected && (decrypt || configured))
}

/// Resolves the cover size(s): `--cover-size` (CSV) else the settings bundle.
fn resolve_cover_sizes(ctx: &Ctx, matches: &clap::ArgMatches) -> Vec<String> {
    if let Some(value) = matches.get_one::<String>("cover_size") {
        return crate::commands::split_csv(value);
    }
    ctx.settings_view()
        .map(|view| view.cover_size(None, None))
        .unwrap_or_else(|_| vec!["500".to_owned()])
}

/// Resolves the chapter layout(s): `--chapter-type` (CSV) else the
/// settings bundle.
fn resolve_chapter_types(ctx: &Ctx, matches: &clap::ArgMatches) -> Vec<String> {
    if let Some(value) = matches.get_one::<String>("chapter_type") {
        return crate::commands::split_csv(value);
    }
    ctx.settings_view()
        .map(|view| view.chapter_type(None, None))
        .unwrap_or_else(|_| vec!["tree".to_owned()])
}

/// Parses a chapter-layout list, de-duplicating.
fn parse_chapter_types(spec: &[String]) -> Result<Vec<crate::config::schema::ChapterType>> {
    use crate::config::schema::ChapterType;
    let mut types: Vec<ChapterType> = Vec::new();
    for item in spec.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let chapter_type = match item.to_ascii_lowercase().as_str() {
            "flat" => ChapterType::Flat,
            "tree" => ChapterType::Tree,
            other => bail!("unknown chapter type {other:?} (flat, tree)"),
        };
        if !types.contains(&chapter_type) {
            types.push(chapter_type);
        }
    }
    if types.is_empty() {
        bail!("--chapter-type selected nothing");
    }
    Ok(types)
}

/// Resolves the effective overwrite policy: explicit flags win, then the
/// profile/defaults config, then the built-in `Skip`. `--relicense`
/// re-downloads, so it implies `Force`.
fn overwrite_policy(
    ctx: &Ctx,
    matches: &clap::ArgMatches,
) -> crate::config::schema::OverwritePolicy {
    use crate::config::schema::OverwritePolicy;
    if matches.get_flag("force") || matches.get_flag("relicense") {
        return OverwritePolicy::Force;
    }
    if matches.get_flag("skip_existing") {
        return OverwritePolicy::Skip;
    }
    ctx.settings_view()
        .map(|view| view.overwrite(None, None))
        .unwrap_or(OverwritePolicy::Skip)
}

/// Enforces the `--no-db-write` isolation promise for `--dir`: the target
/// must not be the configured `download_dir` nor live inside it, so a
/// quick-grab run can never touch the managed file tree. Runs before
/// anything is created, so both sides resolve through their longest existing
/// ancestor: a `download_dir` that does not exist yet still counts, since
/// the run (or the library it opens) may create it.
fn ensure_outside_download_dir(dir: &Path, download_dir: &Path) -> Result<()> {
    let managed = resolve_for_containment(download_dir)?;
    // `starts_with` compares whole components and matches the path itself,
    // so equality and any nesting depth are both caught.
    if resolve_for_containment(dir)?.starts_with(&managed) {
        bail!(
            "--no-db-write requires a --dir outside the configured download_dir ({})",
            managed.display()
        );
    }
    Ok(())
}

/// Canonicalizes `path` without requiring it to exist yet: the longest
/// existing ancestor resolves symlinks, the not-yet-created remainder is
/// appended verbatim. A `..` inside the nonexistent remainder stays
/// unresolved — the containment check then fails closed.
fn resolve_for_containment(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)
        .with_context(|| format!("could not resolve {}", path.display()))?;
    let mut existing = absolute.as_path();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(base) = existing.canonicalize() {
            return Ok(rest.iter().rev().fold(base, |p, c| p.join(c)));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                existing = parent;
            }
            // No existing ancestor at all (e.g. a dangling root on
            // Windows) — use the lexical absolute path as-is.
            _ => return Ok(absolute),
        }
    }
}

fn parse_kinds(list: &str) -> Result<BTreeSet<Artifact>> {
    let mut targets = BTreeSet::new();
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match item {
            "all" => targets.extend(Artifact::ALL),
            "audio" => {
                targets.insert(Artifact::Audio);
            }
            "chapter" => {
                targets.insert(Artifact::Chapter);
            }
            "pdf" => {
                targets.insert(Artifact::Pdf);
            }
            "cover" => {
                targets.insert(Artifact::Cover);
            }
            other => {
                bail!("unknown --kind value {other:?} (audio, chapter, pdf, cover, all)")
            }
        }
    }
    if targets.is_empty() {
        bail!("--kind selected nothing");
    }
    Ok(targets)
}

/// Re-license when a stored license's signed URL is within this many seconds of
/// (or past) its expiry — headroom so a large audiobook download does not race
/// the URL's expiry mid-transfer.
const LICENSE_URL_EXPIRY_MARGIN_SECS: i64 = 300;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_all_expands_to_every_artifact() {
        assert_eq!(
            parse_kinds("all").unwrap(),
            Artifact::ALL.into_iter().collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn missing_is_exclusive_with_asin_and_title() {
        use crate::commands::Command as _;
        let parse = |args: &[&str]| DownloadCommand.clap().try_get_matches_from(args);
        // `--missing` is a valid source on its own.
        assert!(parse(&["download", "--missing"]).is_ok());
        // But not combined with `--asin` or `--title`.
        assert!(parse(&["download", "--missing", "--asin", "B0ASIN"]).is_err());
        assert!(parse(&["download", "--missing", "--title", "foo"]).is_err());
        // A source is no longer clap-`required` (the `reorganize`/`orphans`
        // subcommands need none); the download path enforces it in `run`.
        assert!(parse(&["download"]).is_ok());
        assert!(parse(&["download", "reorganize", "--dry-run"]).is_ok());
        assert!(parse(&["download", "orphans", "--remove", "--yes"]).is_ok());
        assert!(parse(&["download", "info", "--asin", "B0A"]).is_ok());
        // --include-archived only makes sense for the --missing selection;
        // clap `requires` cannot express that against SetTrue flags
        // (defaults count as present), so `run` enforces it like the
        // source requirement above.
        assert!(parse(&["download", "--missing", "--include-archived"]).is_ok());
        // `--asin` and `--title` together remain allowed.
        assert!(parse(&["download", "--asin", "B0ASIN", "--title", "foo"]).is_ok());
    }

    #[test]
    fn include_and_exclude_podcasts_are_mutually_exclusive() {
        use crate::commands::Command as _;
        let parse = |args: &[&str]| DownloadCommand.clap().try_get_matches_from(args);
        assert!(parse(&["download", "--asin", "B0", "--include-podcasts"]).is_ok());
        assert!(parse(&["download", "--asin", "B0", "--exclude-podcasts"]).is_ok());
        assert!(
            parse(&[
                "download",
                "--asin",
                "B0",
                "--include-podcasts",
                "--exclude-podcasts"
            ])
            .is_err()
        );
    }

    #[test]
    fn no_db_write_requires_dir_and_conflicts_with_skip_existing() {
        use crate::commands::Command as _;
        let parse = |args: &[&str]| DownloadCommand.clap().try_get_matches_from(args);
        // --dir is mandatory with --no-db-write.
        assert!(parse(&["download", "--asin", "B0", "--no-db-write"]).is_err());
        assert!(
            parse(&[
                "download",
                "--asin",
                "B0",
                "--no-db-write",
                "--dir",
                "/tmp/x"
            ])
            .is_ok()
        );
        // Forcing the record-based skip contradicts the flag.
        assert!(
            parse(&[
                "download",
                "--asin",
                "B0",
                "--no-db-write",
                "--dir",
                "/tmp/x",
                "--skip-existing",
            ])
            .is_err()
        );
        // --force / --relicense / --missing / --decrypt stay combinable.
        for extra in ["--force", "--relicense", "--decrypt"] {
            assert!(
                parse(&[
                    "download",
                    "--asin",
                    "B0",
                    "--no-db-write",
                    "--dir",
                    "/tmp/x",
                    extra,
                ])
                .is_ok()
            );
        }
        assert!(parse(&["download", "--missing", "--no-db-write", "--dir", "/tmp/x"]).is_ok());
    }

    #[test]
    fn no_db_write_dir_must_lie_outside_the_download_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let managed = tmp.path().join("downloads");
        let inside = managed.join("grab");
        let sibling = tmp.path().join("grab");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        // The download_dir itself and anything nested inside are rejected —
        // including a target that does not exist yet (the check runs before
        // create_dir_all).
        assert!(ensure_outside_download_dir(&managed, &managed).is_err());
        assert!(ensure_outside_download_dir(&inside, &managed).is_err());
        assert!(ensure_outside_download_dir(&managed.join("not-yet-created"), &managed).is_err());
        // A sibling passes (existing or not).
        assert!(ensure_outside_download_dir(&sibling, &managed).is_ok());
        assert!(ensure_outside_download_dir(&tmp.path().join("nope"), &managed).is_ok());
        // A download_dir that does not exist yet still counts: the run may
        // create it, so a target inside it is rejected, a sibling is not.
        let missing = tmp.path().join("missing");
        assert!(ensure_outside_download_dir(&missing.join("grab"), &missing).is_err());
        assert!(ensure_outside_download_dir(&sibling, &missing).is_ok());
    }

    #[test]
    fn jobs_defaults_to_three_and_rejects_zero() {
        use crate::commands::Command as _;
        let parse = |args: &[&str]| DownloadCommand.clap().try_get_matches_from(args);
        assert_eq!(
            *parse(&["download", "--asin", "B0"])
                .unwrap()
                .get_one::<u32>("jobs")
                .unwrap(),
            3
        );
        assert_eq!(
            *parse(&["download", "--asin", "B0", "-j", "8"])
                .unwrap()
                .get_one::<u32>("jobs")
                .unwrap(),
            8
        );
        assert!(parse(&["download", "--asin", "B0", "--jobs", "0"]).is_err());
    }

    #[test]
    fn get_parses_and_dedups() {
        assert_eq!(
            parse_kinds("audio,pdf,audio").unwrap(),
            BTreeSet::from([Artifact::Audio, Artifact::Pdf])
        );
        assert_eq!(
            parse_kinds("cover").unwrap(),
            BTreeSet::from([Artifact::Cover])
        );
        assert!(parse_kinds("nonsense").is_err());
    }

    #[test]
    fn chapter_types_parse_and_dedup() {
        use crate::config::schema::ChapterType;
        let v = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_chapter_types(&v(&["flat", "tree", "flat"])).unwrap(),
            vec![ChapterType::Flat, ChapterType::Tree]
        );
        assert_eq!(
            parse_chapter_types(&v(&["TREE"])).unwrap(),
            vec![ChapterType::Tree]
        );
        assert!(parse_chapter_types(&v(&["both"])).is_err());
        assert!(parse_chapter_types(&[]).is_err());
    }

    #[test]
    fn cover_sizes_validate_and_dedup() {
        let v = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_cover_sizes(&v(&["500", "1215", "500"])).unwrap(),
            vec!["500".to_owned(), "1215".to_owned()]
        );
        // Any positive integer is accepted (the CDN resizes), e.g. 1242.
        assert_eq!(
            parse_cover_sizes(&v(&["1242"])).unwrap(),
            vec!["1242".to_owned()]
        );
        assert!(parse_cover_sizes(&v(&["0"])).is_err());
        assert!(parse_cover_sizes(&v(&["abc"])).is_err());
        assert!(parse_cover_sizes(&[]).is_err());
    }

    /// A configured `decrypt` must not reach into `--kind`: it says what to do
    /// with audio the run downloads, not that audio should be downloaded
    /// (AUD-212).
    #[test]
    fn a_configured_decrypt_never_widens_the_selection() {
        let decrypts = |audio, configured| resolve_decrypt(audio, false, configured).unwrap();

        // Audio is selected — the settings bundle decides, as before.
        assert!(decrypts(true, true));
        assert!(!decrypts(true, false));

        // Audio is NOT selected (`--kind cover`): the config is inert. This is
        // the bug — it used to pull the whole audiobook in and decrypt it.
        assert!(!decrypts(false, true));

        // The flag still overrides a bundle that says no.
        assert!(resolve_decrypt(true, true, false).unwrap());
    }

    /// A batch reports its written artifacts in a fixed order, and its
    /// failure next to them when an item failed, so `-o json` can carry both
    /// in one envelope (AUD-355).
    #[test]
    fn a_batch_reports_its_artifacts_and_its_failure_together() {
        let row =
            |asin: &str, kind: &str| vec![asin.to_owned(), kind.to_owned(), format!("/d/{asin}")];
        let (output, failure) = batch_outcome(vec![row("B2", "audio"), row("B1", "cover")], 1, 3);
        let Some(Output::Table { rows, .. }) = output else {
            panic!("expected the artifact table");
        };
        assert_eq!(rows, vec![row("B1", "cover"), row("B2", "audio")]);
        assert_eq!(failure.unwrap().to_string(), "1 of 3 item(s) failed");

        let (output, failure) = batch_outcome(vec![row("B1", "audio")], 0, 1);
        assert!(output.is_some() && failure.is_none());
        let (output, failure) = batch_outcome(Vec::new(), 2, 2);
        assert!(output.is_none());
        assert_eq!(failure.unwrap().to_string(), "2 of 2 item(s) failed");
        let (output, failure) = batch_outcome(Vec::new(), 0, 0);
        assert!(output.is_none() && failure.is_none());
    }

    /// `--license-only` probes the audio license: with an audio-less `--kind`
    /// there is nothing to probe, so the run is refused, naming the way out.
    #[test]
    fn license_only_needs_the_audio_artifact() {
        assert!(check_license_only(true, true).is_ok());
        assert!(check_license_only(false, false).is_ok());
        let message = check_license_only(true, false).unwrap_err().to_string();
        assert!(message.contains("--kind"), "{message}");
        assert!(message.contains("audio"), "{message}");
    }

    /// `--decrypt` with an audio-less `--kind` asks to decrypt what the run
    /// will not fetch. Both silent readings guess; the user is asked instead.
    #[test]
    fn decrypt_without_audio_selected_is_rejected() {
        let error = resolve_decrypt(false, true, false).unwrap_err();
        let message = error.to_string();
        // The message must name the way out, not just the refusal.
        assert!(message.contains("--kind"), "{message}");
        assert!(message.contains("audio"), "{message}");
    }
}
