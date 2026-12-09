//! Which licenserequest a title's audio goes through, and what that request
//! offers. One home for `download` and its `--license-only` probe, so the probe
//! asks Audible exactly what a download with the same arguments would.

use anyhow::{Result, bail};

use crate::config::ctx::Ctx;

/// The licenserequest a title's audio goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AudioPath {
    /// The aaxc request (`[Mpeg, Adrm]`), the default.
    Adrm,
    /// The DASH/CENC request (`[Widevine, Mpeg]`).
    Widevine,
    /// The HLS/CBCS request (`[FairPlay]`).
    FairPlay,
}

impl AudioPath {
    /// The path a title's audio starts on: the one `--fairplay` or `--widevine`
    /// forces (clap keeps the two apart), else the aaxc request. Only that
    /// request can tell that a title is streaming-only; see
    /// [`continue_after_no_aaxc_asset`].
    pub(super) fn first(widevine: bool, fairplay: bool) -> Self {
        if fairplay {
            Self::FairPlay
        } else if widevine {
            Self::Widevine
        } else {
            Self::Adrm
        }
    }

    /// The path's name as `request_kind` spells it.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Adrm => "adrm",
            Self::Widevine => "widevine",
            Self::FairPlay => "fairplay",
        }
    }
}

/// The refusal when a title needs the Widevine path and the account has no
/// Widevine key source.
pub(super) const STREAMING_ONLY_NEEDS_KEY_SOURCE: &str = "this title is streaming-only and needs a \
     Widevine key source — configure a CDM with `account widevine fetch <URL>` or \
     `account widevine set <PATH>`, or a licensing helper with \
     `account widevine set --helper <COMMAND>`";

/// The step after the aaxc request found no aaxc asset (`000307`, a title
/// Audible serves via Widevine only): the audio moves on to the Widevine path.
/// That path is taken only with a Widevine key source configured; without one
/// the title fails here, naming the way out. On success it says so on stderr.
pub(super) fn continue_after_no_aaxc_asset(asin: &str, widevine_source: bool) -> Result<()> {
    if !widevine_source {
        bail!(STREAMING_ONLY_NEEDS_KEY_SOURCE);
    }
    eprintln!("{asin}: no aaxc asset (Widevine only) — using the Widevine path");
    Ok(())
}

/// Whether the Widevine request offers Dolby Atmos. Atmos needs Widevine L1:
/// a local CDM below L1 is denied ec+3/ac-4 at `drmlicense`, so its request
/// drops spatial up front, with a `spatial_downgraded` warning (a narrowed
/// request, so it reaches the `-o json` envelope too). The external helper
/// makes no L1 claim (the contract leaves spatial selection separate), so its
/// request, like one without any key source, stays as asked. `cdm_level` is
/// the local CDM's security level, `None` when no CDM is the key source.
pub(super) fn widevine_spatial(
    ctx: &Ctx,
    asin: &str,
    spatial: bool,
    cdm_level: Option<u8>,
) -> bool {
    match cdm_level {
        Some(level) if spatial && level != 1 => {
            ctx.warn(
                "spatial_downgraded",
                format!(
                    "{asin}: Dolby Atmos needs a Widevine L1 device (this CDM is L{level}); \
                     requesting stereo instead"
                ),
            );
            false
        }
        _ => spatial,
    }
}

/// A Ctx over a throwaway config dir, for tests that only print or warn.
#[cfg(test)]
pub(super) fn test_ctx() -> Ctx {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "version = 1\n").unwrap();
    Ctx::with_dir(dir.path().to_path_buf(), Default::default()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forced_path_comes_first_else_the_aaxc_request() {
        assert_eq!(AudioPath::first(false, false), AudioPath::Adrm);
        assert_eq!(AudioPath::first(true, false), AudioPath::Widevine);
        assert_eq!(AudioPath::first(false, true), AudioPath::FairPlay);
        // clap rejects both together; FairPlay would win, as in the dispatch.
        assert_eq!(AudioPath::first(true, true), AudioPath::FairPlay);
    }

    #[test]
    fn labels_match_the_request_kind_prefixes() {
        assert_eq!(AudioPath::Adrm.label(), "adrm");
        assert_eq!(AudioPath::Widevine.label(), "widevine");
        assert_eq!(AudioPath::FairPlay.label(), "fairplay");
    }

    /// Without a Widevine key source, a streaming-only title stops at the aaxc
    /// rejection; it never reaches a Widevine request.
    #[test]
    fn no_aaxc_asset_needs_a_widevine_key_source() {
        let error = continue_after_no_aaxc_asset("B0", false).unwrap_err();
        assert!(error.to_string().contains("Widevine key source"), "{error}");
        assert!(continue_after_no_aaxc_asset("B0", true).is_ok());
    }

    #[test]
    fn only_a_cdm_below_l1_drops_the_spatial_offer() {
        let ctx = test_ctx();
        // L3 CDM: Atmos would be denied at drmlicense, so do not ask for it.
        assert!(!widevine_spatial(&ctx, "B0", true, Some(3)));
        // L1 CDM, the helper (None) and no source at all keep the request.
        assert!(widevine_spatial(&ctx, "B0", true, Some(1)));
        assert!(widevine_spatial(&ctx, "B0", true, None));
        // Nothing to drop when spatial was not asked for.
        assert!(!widevine_spatial(&ctx, "B0", false, Some(3)));
    }
}
