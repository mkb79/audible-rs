//! Parse a Widevine DASH MPD (AUD-56b).
//!
//! Audible's Widevine `license_response` is a DASH manifest with a single
//! audio `Representation`: one CENC-encrypted `.mp4` at a `BaseURL`, plus the
//! Widevine PSSH. We pull out the init data (for the license challenge), the
//! resolved content URL, and a **bitrate-inclusive `content_format`** derived
//! from the structured `Representation` attributes (codec + sample rate +
//! bandwidth) — so different qualities never collide in the download model.

use base64::{Engine as _, engine::general_purpose::STANDARD};

use super::pssh;

const WIDEVINE_SCHEME_UUID: &str = "urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed";
/// XML namespace of the `cenc:` attributes (`cenc:default_KID`).
const CENC_NAMESPACE: &str = "urn:mpeg:cenc:2013";

/// The single audio stream described by a Widevine MPD.
#[derive(Clone)]
pub struct WidevineStream {
    /// Widevine PSSH init data (input to the native CDM's license challenge).
    pub pssh_init_data: Vec<u8>,
    /// The complete Widevine PSSH box, when the MPD carried one (not already
    /// raw init data). The external licensing helper needs the whole box;
    /// `None` means the MPD supplied only raw init data.
    pub pssh_box: Option<Vec<u8>>,
    /// Absolute URL of the CENC-encrypted `.mp4` (BaseURL resolved).
    pub content_url: String,
    /// Bitrate-inclusive content format, e.g. `XHE_44_137`, `AC4_48_326`.
    pub content_format: String,
    /// Raw `@codecs` (e.g. `mp4a.40.42`, `ac-4.02.02.00`).
    pub codec: String,
    /// The key id the audio is encrypted with (`cenc:default_KID` of the
    /// Representation, else of its AdaptationSet). `None` when the MPD does
    /// not state one — the track's own `tenc` box then decides.
    pub default_kid: Option<[u8; 16]>,
}

// The content URL is signed (its token is a path segment) — `Debug` must
// not print it.
impl std::fmt::Debug for WidevineStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WidevineStream")
            .field(
                "pssh_init_data",
                &format_args!("<{} bytes>", self.pssh_init_data.len()),
            )
            .field("has_pssh_box", &self.pssh_box.is_some())
            .field("content_url", &"<signed URL>")
            .field("content_format", &self.content_format)
            .field("codec", &self.codec)
            .finish()
    }
}

/// Errors from MPD parsing.
#[derive(Debug, thiserror::Error)]
pub enum MpdError {
    /// The MPD is not valid XML.
    #[error("malformed MPD")]
    Xml,
    /// No Widevine ContentProtection / PSSH present.
    #[error("no Widevine PSSH in the MPD")]
    NoPssh,
    /// No audio Representation present.
    #[error("no Representation in the MPD")]
    NoRepresentation,
    /// No BaseURL to resolve the content file.
    #[error("no BaseURL in the MPD")]
    NoBaseUrl,
    /// A `cenc:default_KID` is not a 16-byte id, or two of them disagree.
    #[error("the MPD states no single valid key id for the audio")]
    AmbiguousKeyId,
}

/// Parses a Widevine MPD (fetched from `mpd_url`, used to resolve the BaseURL).
pub fn parse(mpd_xml: &str, mpd_url: &str) -> Result<WidevineStream, MpdError> {
    let doc = roxmltree::Document::parse(mpd_xml).map_err(|_| MpdError::Xml)?;
    let local = |name: &'static str| move |n: &roxmltree::Node| n.tag_name().name() == name;

    // Widevine ContentProtection -> cenc:pssh (base64) -> init data.
    let pssh_b64 = doc
        .descendants()
        .find(|n| {
            n.tag_name().name() == "ContentProtection"
                && n.attribute("schemeIdUri")
                    .is_some_and(|s| s.eq_ignore_ascii_case(WIDEVINE_SCHEME_UUID))
        })
        .and_then(|cp| cp.descendants().find(local("pssh")))
        .and_then(|n| n.text())
        .ok_or(MpdError::NoPssh)?;
    let pssh_bytes = STANDARD
        .decode(pssh_b64.trim())
        .map_err(|_| MpdError::NoPssh)?;
    // The box is chosen by the MPD's Widevine scheme label, but that label is
    // not trusted to classify the box itself: a `pssh` box must carry the
    // Widevine SystemID, or a correctly sized box for another DRM system could
    // be handed to the CDM or the helper as Widevine.
    if pssh::is_box(&pssh_bytes) && !pssh::is_widevine_box(&pssh_bytes) {
        return Err(MpdError::NoPssh);
    }
    let pssh_init_data = pssh::init_data(&pssh_bytes).map_err(|_| MpdError::NoPssh)?;
    // The external Widevine helper needs the complete PSSH box; keep it when the
    // MPD carried a real box rather than already-raw init data.
    let pssh_box = pssh::is_box(&pssh_bytes).then_some(pssh_bytes);

    // The single audio Representation carries the quality attributes + BaseURL.
    let rep = doc
        .descendants()
        .find(local("Representation"))
        .ok_or(MpdError::NoRepresentation)?;
    let codec = rep.attribute("codecs").unwrap_or_default().to_string();
    let sample_rate: u32 = rep
        .attribute("audioSamplingRate")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let bandwidth: u32 = rep
        .attribute("bandwidth")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let base = rep
        .descendants()
        .find(local("BaseURL"))
        .or_else(|| doc.descendants().find(local("BaseURL")))
        .and_then(|n| n.text())
        .ok_or(MpdError::NoBaseUrl)?;
    let content_url = url::Url::parse(mpd_url)
        .and_then(|u| u.join(base.trim()))
        .map(|u| u.to_string())
        .map_err(|_| MpdError::NoBaseUrl)?;

    // The key id: stated on the Representation, else inherited from its
    // AdaptationSet (DASH inheritance). The PSSH can list more key ids than
    // the audio uses, so it is not a source for this.
    let default_kid = match protection_kid(rep)? {
        Some(kid) => Some(kid),
        None => match rep.parent_element() {
            Some(parent) => protection_kid(parent)?,
            None => None,
        },
    };

    Ok(WidevineStream {
        pssh_init_data,
        pssh_box,
        content_url,
        content_format: content_format(&codec, sample_rate, bandwidth),
        codec,
        default_kid,
    })
}

/// The `cenc:default_KID` stated by the `ContentProtection` children of
/// `node`. `None` when none carries one, or when a value lists several key
/// ids (allowed for multi-track sets — the track's `tenc` then decides);
/// an error when a value is no key id or two descriptors disagree.
fn protection_kid(node: roxmltree::Node) -> Result<Option<[u8; 16]>, MpdError> {
    let mut found = None;
    let values = node
        .children()
        .filter(|child| child.tag_name().name() == "ContentProtection")
        .flat_map(|child| child.attributes())
        .filter(|attribute| {
            attribute.name() == "default_KID" && attribute.namespace() == Some(CENC_NAMESPACE)
        });
    for attribute in values {
        let mut kids = Vec::new();
        for value in attribute.value().split_whitespace() {
            let kid = parse_kid(value).ok_or(MpdError::AmbiguousKeyId)?;
            if !kids.contains(&kid) {
                kids.push(kid);
            }
        }
        let kid = match kids.as_slice() {
            [] => return Err(MpdError::AmbiguousKeyId),
            [kid] => *kid,
            _ => return Ok(None),
        };
        match found {
            Some(previous) if previous != kid => return Err(MpdError::AmbiguousKeyId),
            _ => found = Some(kid),
        }
    }
    Ok(found)
}

/// Parses a key id in UUID notation (`8-4-4-4-12` hex, dashes optional).
fn parse_kid(value: &str) -> Option<[u8; 16]> {
    let hex_digits: String = value.chars().filter(|c| *c != '-').collect();
    hex::decode(hex_digits).ok()?.try_into().ok()
}

/// Builds a stable, quality-distinct content format from the codec, sample
/// rate and bandwidth: `<CODEC>_<kHz>_<kbps>` (e.g. `XHE_44_137`, `AC4_48_326`,
/// `AAC_44_131`). Mirrors the aaxc `AAX_44_128` style so each quality is its
/// own row/file.
fn content_format(codec: &str, sample_rate: u32, bandwidth: u32) -> String {
    // Order matters: mp4a.40.42 (xHE) is not a prefix of mp4a.40.2 (AAC-LC).
    let short = if codec.starts_with("mp4a.40.42") {
        "XHE"
    } else if codec.starts_with("mp4a.40.2") {
        "AAC"
    } else if codec.starts_with("ac-4") {
        "AC4"
    } else if codec.starts_with("ec") {
        "EC3"
    } else {
        "AUD"
    };
    let khz = (sample_rate + 500) / 1000;
    let kbps = (bandwidth + 500) / 1000;
    format!("{short}_{khz}_{kbps}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal v0 Widevine PSSH box carrying `data` as init data.
    fn pssh_box(data: &[u8]) -> String {
        let mut b = Vec::new();
        b.extend_from_slice(&(32 + data.len() as u32).to_be_bytes());
        b.extend_from_slice(b"pssh");
        b.extend_from_slice(&[0, 0, 0, 0]); // version + flags
        b.extend_from_slice(&[
            0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce, 0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d,
            0x21, 0xed,
        ]);
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(data);
        STANDARD.encode(&b)
    }

    /// The same box in the 64-bit `largesize` form (32-bit size == 1).
    fn pssh_box_ext(data: &[u8]) -> String {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_be_bytes()); // size == 1 → largesize follows
        b.extend_from_slice(b"pssh");
        b.extend_from_slice(&[0u8; 8]); // largesize placeholder
        b.extend_from_slice(&[0, 0, 0, 0]); // version + flags
        b.extend_from_slice(&[
            0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce, 0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d,
            0x21, 0xed,
        ]);
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(data);
        let total = b.len() as u64;
        b[8..16].copy_from_slice(&total.to_be_bytes());
        STANDARD.encode(&b)
    }

    /// An extended-size PSSH box is parsed, not misread as truncated: both the
    /// init data and the retained complete box come through.
    #[test]
    fn parses_extended_size_pssh_box() {
        // Build the fixture once; the manifest and the expected box both come
        // from this same string, so the expectation is derived from the input,
        // not from the parser under test.
        let pssh_b64 = pssh_box_ext(&[0x08, 0x01]);
        let expected_box = STANDARD.decode(&pssh_b64).unwrap();
        let mpd = format!(
            r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="static">
  <Period><AdaptationSet contentType="audio">
    <ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed">
      <cenc:pssh>{pssh_b64}</cenc:pssh>
    </ContentProtection>
    <Representation id="0" codecs="mp4a.40.2" audioSamplingRate="44100" bandwidth="131072">
      <BaseURL>book.mp4</BaseURL>
    </Representation>
  </AdaptationSet></Period>
</MPD>"#,
        );
        let s = parse(&mpd, "https://cdn.example/manifest.mpd").unwrap();
        assert_eq!(s.pssh_init_data, vec![0x08, 0x01]);
        // The retained box must be the complete input box, 64-bit largesize
        // field and all — byte-for-byte, exactly what H2OKing's helper gets.
        assert_eq!(s.pssh_box.as_deref(), Some(expected_box.as_slice()));
    }

    /// A v0 PSSH box of the right shape but carrying a **non-Widevine**
    /// SystemID (PlayReady's), base64-encoded.
    fn pssh_box_foreign(data: &[u8]) -> String {
        let mut b = Vec::new();
        b.extend_from_slice(&(32 + data.len() as u32).to_be_bytes());
        b.extend_from_slice(b"pssh");
        b.extend_from_slice(&[0, 0, 0, 0]); // version + flags
        // PlayReady SystemID (9a04f079-9840-4286-ab92-e65be0885f95).
        b.extend_from_slice(&[
            0x9a, 0x04, 0xf0, 0x79, 0x98, 0x40, 0x42, 0x86, 0xab, 0x92, 0xe6, 0x5b, 0xe0, 0x88,
            0x5f, 0x95,
        ]);
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(data);
        STANDARD.encode(&b)
    }

    /// A box of the right size but for another DRM system, even sitting under
    /// the Widevine scheme label, is not accepted as Widevine.
    #[test]
    fn foreign_drm_pssh_under_widevine_scheme_is_rejected() {
        let mpd = format!(
            r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="static">
  <Period><AdaptationSet contentType="audio">
    <ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed">
      <cenc:pssh>{}</cenc:pssh>
    </ContentProtection>
    <Representation id="0" codecs="mp4a.40.2" audioSamplingRate="44100" bandwidth="131072">
      <BaseURL>book.mp4</BaseURL>
    </Representation>
  </AdaptationSet></Period>
</MPD>"#,
            pssh_box_foreign(&[0x08, 0x01])
        );
        assert!(matches!(
            parse(&mpd, "https://cdn.example/manifest.mpd"),
            Err(MpdError::NoPssh)
        ));
    }

    #[test]
    fn parses_stream_and_derives_format() {
        let mpd = format!(
            r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="static">
  <Period><AdaptationSet contentType="audio">
    <ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011"/>
    <ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed">
      <cenc:pssh>{}</cenc:pssh>
    </ContentProtection>
    <Representation id="0" codecs="mp4a.40.42" audioSamplingRate="44100" bandwidth="136707">
      <BaseURL>../../base/bk_1_44_128-xhe.mp4?t=x</BaseURL>
    </Representation>
  </AdaptationSet></Period>
</MPD>"#,
            pssh_box(&[0x08, 0x01])
        );
        let s = parse(&mpd, "https://cdn.example/a/b/c/manifest.mpd").unwrap();
        assert_eq!(s.codec, "mp4a.40.42");
        assert_eq!(s.content_format, "XHE_44_137");
        assert_eq!(s.pssh_init_data, vec![0x08, 0x01]);
        assert!(s.content_url.ends_with("bk_1_44_128-xhe.mp4?t=x"));
        assert!(s.content_url.starts_with("https://cdn.example/a/"));
        // Debug shows neither the signed URL nor the PSSH bytes.
        let printed = format!("{s:?}");
        assert!(!printed.contains("cdn.example"), "{printed}");
        assert!(printed.contains("XHE_44_137"), "{printed}");
        assert_eq!(s.default_kid, None);
    }

    /// An MPD whose AdaptationSet and Representation carry the given
    /// `ContentProtection` snippets.
    fn mpd_with_protection(set_level: &str, rep_level: &str) -> String {
        format!(
            r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="static">
  <Period><AdaptationSet contentType="audio">
    {set_level}
    <ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed">
      <cenc:pssh>{}</cenc:pssh>
    </ContentProtection>
    <Representation id="0" codecs="mp4a.40.2" audioSamplingRate="44100" bandwidth="131072">
      {rep_level}
      <BaseURL>book.mp4</BaseURL>
    </Representation>
  </AdaptationSet></Period>
</MPD>"#,
            pssh_box(&[0x08, 0x01])
        )
    }

    fn protection(kid: &str) -> String {
        format!(
            r#"<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc" cenc:default_KID="{kid}"/>"#
        )
    }

    const KID_A: &str = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
    const KID_B: &str = "B2B2B2B2-B2B2-B2B2-B2B2-B2B2B2B2B2B2";

    #[test]
    fn default_kid_from_adaptation_set_or_representation() {
        let url = "https://cdn.example/manifest.mpd";
        let s = parse(&mpd_with_protection(&protection(KID_A), ""), url).unwrap();
        assert_eq!(s.default_kid, Some([0xA1; 16]));
        // The Representation's own statement wins over the inherited one.
        let s = parse(
            &mpd_with_protection(&protection(KID_A), &protection(KID_B)),
            url,
        )
        .unwrap();
        assert_eq!(s.default_kid, Some([0xB2; 16]));
        // Twice the same id on one level is one id.
        let twice = format!("{}{}", protection(KID_A), protection(KID_A));
        let s = parse(&mpd_with_protection(&twice, ""), url).unwrap();
        assert_eq!(s.default_kid, Some([0xA1; 16]));
    }

    /// The attribute is identified by its namespace, not its prefix; a
    /// list of key ids is left to the track's own `tenc`.
    #[test]
    fn default_kid_namespace_and_lists() {
        let url = "https://cdn.example/manifest.mpd";
        // Another prefix bound to the CENC namespace counts …
        let other_prefix = format!(
            r#"<ContentProtection xmlns:c="urn:mpeg:cenc:2013" schemeIdUri="urn:mpeg:dash:mp4protection:2011" c:default_KID="{KID_A}"/>"#
        );
        let s = parse(&mpd_with_protection(&other_prefix, ""), url).unwrap();
        assert_eq!(s.default_kid, Some([0xA1; 16]));
        // … a foreign or missing namespace does not.
        for foreign in [
            format!(
                r#"<ContentProtection xmlns:ext="urn:example:ext" schemeIdUri="urn:example" ext:default_KID="{KID_B}"/>"#
            ),
            format!(r#"<ContentProtection schemeIdUri="urn:example" default_KID="{KID_B}"/>"#),
        ] {
            let both = format!("{}{foreign}", protection(KID_A));
            let s = parse(&mpd_with_protection(&both, ""), url).unwrap();
            assert_eq!(s.default_kid, Some([0xA1; 16]));
            let s = parse(&mpd_with_protection(&foreign, ""), url).unwrap();
            assert_eq!(s.default_kid, None);
        }
        // Several key ids in one value: not unique, the track decides.
        let list = protection(&format!("{KID_A} {KID_B}"));
        let s = parse(&mpd_with_protection(&list, ""), url).unwrap();
        assert_eq!(s.default_kid, None);
        // The same id twice in a list is one id.
        let list = protection(&format!("{KID_A}  {KID_A}"));
        let s = parse(&mpd_with_protection(&list, ""), url).unwrap();
        assert_eq!(s.default_kid, Some([0xA1; 16]));
    }

    #[test]
    fn contradictory_or_malformed_default_kid_is_an_error() {
        let url = "https://cdn.example/manifest.mpd";
        let both = format!("{}{}", protection(KID_A), protection(KID_B));
        assert!(matches!(
            parse(&mpd_with_protection(&both, ""), url),
            Err(MpdError::AmbiguousKeyId)
        ));
        for bad in ["", "a1a1", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"] {
            assert!(matches!(
                parse(&mpd_with_protection(&protection(bad), ""), url),
                Err(MpdError::AmbiguousKeyId)
            ));
        }
    }

    #[test]
    fn content_format_variants() {
        assert_eq!(content_format("mp4a.40.2", 44100, 131072), "AAC_44_131");
        assert_eq!(content_format("mp4a.40.42", 44100, 49502), "XHE_44_50");
        assert_eq!(content_format("ac-4.02.02.00", 48000, 325746), "AC4_48_326");
    }
}
