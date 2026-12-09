//! Read the key id a CENC-protected audio track is encrypted with.
//!
//! A Widevine license can carry several CONTENT keys (AAC-LC titles list two
//! key ids in their PSSH), so the key for a file is chosen by the **track's**
//! key id — the `default_KID` of its `tenc` box:
//!
//! ```text
//! moov / trak / mdia / minf / stbl / stsd / enca / sinf / schi / tenc
//! ```
//!
//! The reader works on a prefix of the file (the init segment comes first in
//! Audible's fMP4) and checks every box length against the bytes it has — a
//! truncated or malformed prefix is an error, never an out-of-bounds read.

use std::path::Path;

/// How much of a file's head is read to find the `moov` box. Audible's init
/// segment is a few kilobytes; the cap only bounds a hostile/odd file.
pub const INIT_READ_LIMIT: u64 = 1024 * 1024;

/// Errors from locating a track key id.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CencError {
    /// A box length points outside the bytes read, or a box is too short.
    #[error("the MP4 header is truncated or malformed")]
    Malformed,
    /// No `moov` box within the bytes read.
    #[error("no MP4 movie header found")]
    NoMovieHeader,
    /// No protected audio track (`tenc`) in the movie header.
    #[error("no CENC-protected audio track found")]
    NoProtectedTrack,
    /// Protected audio tracks use different key ids.
    #[error("the audio needs more than one content key")]
    MultipleKeys,
}

/// One box inside `data`: its type and payload (after the size/type header).
struct Mp4Box<'a> {
    kind: [u8; 4],
    payload: &'a [u8],
}

/// Iterates the boxes laid out back to back in `data`, length-checked.
struct Boxes<'a> {
    data: &'a [u8],
    /// A box that extends past `data` ends the walk silently instead of
    /// failing — only for the top level, where the prefix cuts `mdat`.
    tolerate_cut: bool,
}

impl<'a> Iterator for Boxes<'a> {
    type Item = Result<Mp4Box<'a>, CencError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.is_empty() {
            return None;
        }
        let fail = |this: &mut Self| {
            this.data = &[];
            if this.tolerate_cut {
                None
            } else {
                Some(Err(CencError::Malformed))
            }
        };
        if self.data.len() < 8 {
            return fail(self);
        }
        let size32 = u32::from_be_bytes(self.data[0..4].try_into().expect("4 bytes"));
        let kind: [u8; 4] = self.data[4..8].try_into().expect("4 bytes");
        let (header, size) = match size32 {
            // 0 = "to the end of the file": cannot be bounded by a prefix.
            0 => return fail(self),
            1 => {
                if self.data.len() < 16 {
                    return fail(self);
                }
                let size64 = u64::from_be_bytes(self.data[8..16].try_into().expect("8 bytes"));
                (16usize, size64)
            }
            n => (8usize, u64::from(n)),
        };
        let Ok(size) = usize::try_from(size) else {
            return fail(self);
        };
        if size < header || size > self.data.len() {
            return fail(self);
        }
        let payload = &self.data[header..size];
        self.data = &self.data[size..];
        Some(Ok(Mp4Box { kind, payload }))
    }
}

fn boxes(data: &[u8]) -> Boxes<'_> {
    Boxes {
        data,
        tolerate_cut: false,
    }
}

/// The first child box of type `kind` in `data`.
fn child<'a>(data: &'a [u8], kind: &[u8; 4]) -> Result<Option<&'a [u8]>, CencError> {
    for item in boxes(data) {
        let item = item?;
        if &item.kind == kind {
            return Ok(Some(item.payload));
        }
    }
    Ok(None)
}

/// Follows a chain of nested box types from `data`.
fn descend<'a>(mut data: &'a [u8], path: &[&[u8; 4]]) -> Result<Option<&'a [u8]>, CencError> {
    for kind in path {
        match child(data, kind)? {
            Some(payload) => data = payload,
            None => return Ok(None),
        }
    }
    Ok(Some(data))
}

/// The key id and, for CBCS, the constant IV of the single protected audio
/// track.
struct TrackCrypto {
    kid: [u8; 16],
    /// The `tenc` default constant IV, when the track declares one (CBCS with
    /// `default_Per_Sample_IV_Size == 0` and a 16-byte constant IV).
    constant_iv: Option<[u8; 16]>,
}

/// The protection of the single protected audio track in `prefix` (the head
/// of a CENC/CBCS MP4, at least through its `moov` box): its key id, and the
/// constant IV when it has one.
fn track_crypto(prefix: &[u8]) -> Result<TrackCrypto, CencError> {
    let top = Boxes {
        data: prefix,
        tolerate_cut: true,
    };
    let mut moov = None;
    for item in top {
        let item = item?;
        if &item.kind == b"moov" {
            moov = Some(item.payload);
            break;
        }
    }
    let moov = moov.ok_or(CencError::NoMovieHeader)?;

    let mut found_kid: Option<[u8; 16]> = None;
    let mut found_iv: Option<[u8; 16]> = None;
    for item in boxes(moov) {
        let item = item?;
        if &item.kind != b"trak" {
            continue;
        }
        let Some(mdia) = child(item.payload, b"mdia")? else {
            continue;
        };
        // hdlr: version/flags (4) + pre_defined (4) + handler_type (4).
        let is_audio = child(mdia, b"hdlr")?
            .and_then(|hdlr| hdlr.get(8..12))
            .is_some_and(|handler| handler == b"soun");
        if !is_audio {
            continue;
        }
        let Some(stsd) = descend(mdia, &[b"minf", b"stbl", b"stsd"])? else {
            continue;
        };
        // stsd: version/flags (4) + entry_count (4), then that many sample
        // entries — bytes after them are not entries.
        let entry_count = stsd
            .get(4..8)
            .map(|count| u32::from_be_bytes(count.try_into().expect("4 bytes")))
            .ok_or(CencError::Malformed)?;
        let entries = stsd.get(8..).ok_or(CencError::Malformed)?;
        for entry in boxes(entries).take(entry_count as usize) {
            let entry = entry?;
            let Some(crypto) = sample_entry_crypto(entry.payload)? else {
                continue;
            };
            match found_kid {
                Some(previous) if previous != crypto.kid => {
                    return Err(CencError::MultipleKeys);
                }
                _ => found_kid = Some(crypto.kid),
            }
            if found_iv.is_none() {
                found_iv = crypto.constant_iv;
            }
        }
    }
    let kid = found_kid.ok_or(CencError::NoProtectedTrack)?;
    Ok(TrackCrypto {
        kid,
        constant_iv: found_iv,
    })
}

/// The key id of the protected audio track in `prefix` (the head of a CENC
/// MP4, at least through its `moov` box).
pub fn track_kid(prefix: &[u8]) -> Result<[u8; 16], CencError> {
    track_crypto(prefix).map(|crypto| crypto.kid)
}

/// The CBCS default constant IV of the protected audio track in `prefix`,
/// when it declares one; `None` when the track uses per-sample IVs or carries
/// no comparable (16-byte) constant IV.
pub fn track_constant_iv(prefix: &[u8]) -> Result<Option<[u8; 16]>, CencError> {
    track_crypto(prefix).map(|crypto| crypto.constant_iv)
}

/// The `tenc` protection of one audio sample entry: its key id and, for CBCS,
/// its constant IV. `None` if the entry is unprotected.
fn sample_entry_crypto(entry: &[u8]) -> Result<Option<TrackCrypto>, CencError> {
    // AudioSampleEntry: reserved (6) + data_reference_index (2) + version (2)
    // + revision (2) + vendor (4) + channels (2) + sample size (2) +
    // pre_defined (2) + reserved (2) + sample rate (4) = 28 bytes, then the
    // child boxes. Two families disagree on what a non-zero version adds:
    // ISO `AudioSampleEntryV1` adds nothing, QuickTime adds 16 bytes
    // (version 1) or 36 bytes (version 2). Every offset at which the rest
    // forms a clean box sequence is a candidate; the one that shows a
    // `sinf` box is the real one (a wrong offset can land on inner boxes
    // by coincidence, but then finds no `sinf` at its top level).
    let version = entry
        .get(8..10)
        .map(|v| u16::from_be_bytes([v[0], v[1]]))
        .ok_or(CencError::Malformed)?;
    let offsets: &[usize] = match version {
        0 => &[28],
        1 => &[28, 28 + 16],
        2 => &[28, 28 + 36],
        _ => return Err(CencError::Malformed),
    };
    let mut clean = false;
    let mut tenc = None;
    for children in offsets.iter().filter_map(|offset| entry.get(*offset..)) {
        if children.is_empty() || !boxes(children).all(|item| item.is_ok()) {
            continue;
        }
        clean = true;
        if let Some(found) = descend(children, &[b"sinf", b"schi", b"tenc"])? {
            tenc = Some(found);
            break;
        }
    }
    if !clean {
        return Err(CencError::Malformed);
    }
    let Some(tenc) = tenc else {
        return Ok(None);
    };
    // tenc: version/flags (4) + reserved (1) + reserved or pattern (1) +
    // default_isProtected (1) + default_Per_Sample_IV_Size (1) +
    // default_KID (16). When default_isProtected == 1 and the per-sample IV
    // size is 0 (CBCS constant IV), a 1-byte default_constant_IV_size and the
    // IV itself follow the key id.
    let is_protected = *tenc.get(6).ok_or(CencError::Malformed)? != 0;
    if !is_protected {
        return Ok(None);
    }
    let kid: [u8; 16] = tenc
        .get(8..24)
        .ok_or(CencError::Malformed)?
        .try_into()
        .expect("16 bytes");
    let per_sample_iv_size = *tenc.get(7).ok_or(CencError::Malformed)?;
    let constant_iv = if per_sample_iv_size == 0 {
        match tenc.get(24) {
            // Only a 16-byte constant IV is comparable to a licensed IV; a
            // tenc that stops after the key id carries none.
            Some(&iv_size) => tenc
                .get(25..25 + iv_size as usize)
                .ok_or(CencError::Malformed)?
                .try_into()
                .ok(),
            None => None,
        }
    } else {
        None
    };
    Ok(Some(TrackCrypto { kid, constant_iv }))
}

/// Reads the track key id from the head of a local CENC file.
pub fn file_track_kid(path: &Path) -> std::io::Result<Result<[u8; 16], CencError>> {
    use std::io::Read as _;
    let mut prefix = Vec::new();
    std::fs::File::open(path)?
        .take(INIT_READ_LIMIT)
        .read_to_end(&mut prefix)?;
    Ok(track_kid(&prefix))
}

/// Reads the track's CBCS constant IV from the head of a local file.
pub fn file_track_constant_iv(path: &Path) -> std::io::Result<Result<Option<[u8; 16]>, CencError>> {
    use std::io::Read as _;
    let mut prefix = Vec::new();
    std::fs::File::open(path)?
        .take(INIT_READ_LIMIT)
        .read_to_end(&mut prefix)?;
    Ok(track_constant_iv(&prefix))
}

/// Reads just the original audio codec fourcc from the local MP4's movie
/// header. This is ordinary container metadata: for an `enca` sample entry
/// it is the `frma` box, otherwise it is the sample-entry type itself.
/// Missing or malformed metadata, I/O errors and disagreeing formats all
/// yield `None`. Like the other header readers, this never reads beyond the
/// bounded init prefix or scans media payloads.
pub(crate) fn file_audio_original_format(path: &Path) -> Option<[u8; 4]> {
    use std::io::Read as _;
    let mut prefix = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(INIT_READ_LIMIT)
        .read_to_end(&mut prefix)
        .ok()?;
    audio_original_format(&prefix)
}

/// Unlike `child`, validate the entire child sequence and reject duplicate
/// boxes when choosing a single metadata field.
fn unique_metadata_child<'a>(
    data: &'a [u8],
    kind: &[u8; 4],
) -> Result<Option<&'a [u8]>, CencError> {
    let mut found = None;
    for item in boxes(data) {
        let item = item?;
        if &item.kind == kind && found.replace(item.payload).is_some() {
            return Err(CencError::Malformed);
        }
    }
    Ok(found)
}

fn audio_original_format(prefix: &[u8]) -> Option<[u8; 4]> {
    let mut moov = None;
    // As with the existing prefix reader, a large mdat following the
    // complete movie header need not fit inside INIT_READ_LIMIT.
    for item in (Boxes {
        data: prefix,
        tolerate_cut: true,
    }) {
        let item = item.ok()?;
        if &item.kind == b"moov" && moov.replace(item.payload).is_some() {
            return None;
        }
    }
    let mut format = None;
    for item in boxes(moov?) {
        let item = item.ok()?;
        if &item.kind != b"trak" {
            continue;
        }
        let mdia = unique_metadata_child(item.payload, b"mdia").ok()??;
        let hdlr = unique_metadata_child(mdia, b"hdlr").ok()??;
        if hdlr.get(8..12)? != b"soun" {
            continue;
        }
        let minf = unique_metadata_child(mdia, b"minf").ok()??;
        let stbl = unique_metadata_child(minf, b"stbl").ok()??;
        let stsd = unique_metadata_child(stbl, b"stsd").ok()??;
        let count = u32::from_be_bytes(stsd.get(4..8)?.try_into().ok()?);
        let mut entries = boxes(stsd.get(8..)?);
        if count == 0 {
            return None;
        }
        for _ in 0..count {
            let entry = entries.next()?.ok()?;
            let current = audio_sample_format(&entry)?;
            if format.is_some_and(|previous| previous != current) {
                return None;
            }
            format = Some(current);
        }
        // There must be exactly as many sample entries as advertised.
        if entries.next().is_some() {
            return None;
        }
    }
    format
}

fn audio_sample_format(entry: &Mp4Box<'_>) -> Option<[u8; 4]> {
    let version = u16::from_be_bytes(entry.payload.get(8..10)?.try_into().ok()?);
    // The standard and QuickTime layouts allow different offsets for
    // versioned AudioSampleEntry child boxes. Accept only a layout with
    // well-formed children and reject conflicting codec metadata.
    let offsets: &[usize] = match version {
        0 => &[28],
        1 => &[28, 44],
        2 => &[28, 64],
        _ => return None,
    };
    let mut format = None;
    for children in offsets
        .iter()
        .filter_map(|offset| entry.payload.get(*offset..))
    {
        if !boxes(children).all(|item| item.is_ok()) {
            continue;
        }
        let current = if &entry.kind == b"enca" {
            let Some(sinf) = unique_metadata_child(children, b"sinf").ok()? else {
                continue;
            };
            let frma = unique_metadata_child(sinf, b"frma").ok()??;
            <[u8; 4]>::try_from(frma).ok()?
        } else {
            entry.kind
        };
        if matches!(&current, b"enca" | b"encv")
            || !current.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
            || format.is_some_and(|previous| previous != current)
        {
            return None;
        }
        format = Some(current);
    }
    format
}

/// Test fixtures: a minimal CENC init segment. Public to the crate so the
/// download tests can serve one.
#[cfg(test)]
pub(crate) mod fixtures {
    fn boxed(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&(8 + payload.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    /// A synthetic audio sample entry with original-format metadata and the
    /// same dummy track identifier used by the existing download fixtures.
    pub(crate) fn audio_entry_with_original_format(codec: &[u8; 4]) -> Vec<u8> {
        audio_entry_with_original_format_version(codec, 0, 0)
    }

    pub(super) fn audio_entry_with_original_format_version(
        codec: &[u8; 4],
        version: u16,
        extra: usize,
    ) -> Vec<u8> {
        let mut payload = vec![0u8; 28 + extra];
        payload[8..10].copy_from_slice(&version.to_be_bytes());
        let mut sinf = boxed(b"frma", codec);
        sinf.extend(boxed(b"schi", &tenc([0xA1; 16], true)));
        payload.extend(boxed(b"esds", &[0u8; 12]));
        payload.extend(boxed(b"sinf", &sinf));
        boxed(b"enca", &payload)
    }

    pub(super) fn clear_audio_entry(codec: &[u8; 4]) -> Vec<u8> {
        boxed(codec, &[0u8; 28])
    }

    fn tenc(kid: [u8; 16], protected: bool) -> Vec<u8> {
        let mut payload = vec![0, 0, 0, 0, 0, 0, u8::from(protected), 8];
        payload.extend_from_slice(&kid);
        boxed(b"tenc", &payload)
    }

    /// An `enca` audio sample entry with the given entry `version`, `extra`
    /// bytes between the fixed fields and the child boxes, and a `tenc`
    /// for `kid`.
    pub(crate) fn enca_with(version: u16, extra: usize, kid: [u8; 16], protected: bool) -> Vec<u8> {
        let mut payload = vec![0u8; 28 + extra];
        payload[8..10].copy_from_slice(&version.to_be_bytes());
        payload.extend(boxed(b"esds", &[0u8; 12]));
        payload.extend(boxed(b"sinf", &boxed(b"schi", &tenc(kid, protected))));
        boxed(b"enca", &payload)
    }

    /// A protected (`enca`) audio sample entry carrying `kid`.
    pub(crate) fn enca(kid: [u8; 16]) -> Vec<u8> {
        enca_with(0, 0, kid, true)
    }

    /// A `tenc` declaring a CBCS constant IV (`default_Per_Sample_IV_Size` 0,
    /// then the constant IV).
    fn tenc_cbcs(kid: [u8; 16], iv: [u8; 16]) -> Vec<u8> {
        let mut payload = vec![0, 0, 0, 0, 0, 0, 1, 0];
        payload.extend_from_slice(&kid);
        payload.push(iv.len() as u8);
        payload.extend_from_slice(&iv);
        boxed(b"tenc", &payload)
    }

    /// A protected (`enca`) audio sample entry carrying a CBCS `tenc`.
    pub(crate) fn enca_cbcs(kid: [u8; 16], iv: [u8; 16]) -> Vec<u8> {
        let mut payload = vec![0u8; 28];
        payload.extend(boxed(b"esds", &[0u8; 12]));
        payload.extend(boxed(b"sinf", &boxed(b"schi", &tenc_cbcs(kid, iv))));
        boxed(b"enca", &payload)
    }

    /// A `trak` with the given handler type and sample entries.
    pub(crate) fn trak(handler: &[u8; 4], entries: &[Vec<u8>]) -> Vec<u8> {
        let mut hdlr = vec![0u8; 8];
        hdlr.extend_from_slice(handler);
        hdlr.extend_from_slice(&[0u8; 13]);
        let mut stsd = vec![0, 0, 0, 0];
        stsd.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for entry in entries {
            stsd.extend_from_slice(entry);
        }
        let stbl = boxed(b"stbl", &boxed(b"stsd", &stsd));
        let minf = boxed(b"minf", &stbl);
        let mut mdia = boxed(b"hdlr", &hdlr);
        mdia.extend(minf);
        boxed(b"trak", &boxed(b"mdia", &mdia))
    }

    /// `ftyp` + `moov` holding `traks`.
    pub(crate) fn init_segment(traks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = boxed(b"ftyp", b"isom\0\0\0\0");
        let mut moov = boxed(b"mvhd", &[0u8; 100]);
        for trak in traks {
            moov.extend_from_slice(trak);
        }
        out.extend(boxed(b"moov", &moov));
        out
    }

    /// A whole synthetic CENC file: the init segment for `kid` followed by
    /// `media_len` bytes of opaque media data.
    pub(crate) fn cenc_file(kid: [u8; 16], media_len: usize) -> Vec<u8> {
        let mut out = init_segment(&[trak(b"soun", &[enca(kid)])]);
        out.extend(boxed(b"mdat", &vec![0xAB; media_len]));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    fn format_from_file(bytes: &[u8]) -> Option<[u8; 4]> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("audio.mp4");
        std::fs::write(&file, bytes).unwrap();
        file_audio_original_format(&file)
    }

    #[test]
    fn reads_original_audio_codec_from_file() {
        for codec in [b"ec-3", b"mp4a", b"ac-4"] {
            let audio = trak(b"soun", &[audio_entry_with_original_format(codec)]);
            // Video metadata must not affect the audio format.
            let video = trak(b"vide", &[clear_audio_entry(b"avc1")]);
            let file = init_segment(&[video, audio]);
            assert_eq!(format_from_file(&file), Some(*codec));

            let clear = init_segment(&[trak(b"soun", &[clear_audio_entry(codec)])]);
            assert_eq!(format_from_file(&clear), Some(*codec));
        }
    }

    #[test]
    fn original_codec_handles_versioned_audio_entries() {
        for (version, extra) in [(0, 0), (1, 0), (1, 16), (2, 0), (2, 36)] {
            let entry = audio_entry_with_original_format_version(b"ec-3", version, extra);
            let file = init_segment(&[trak(b"soun", &[entry])]);
            assert_eq!(
                audio_original_format(&file),
                Some(*b"ec-3"),
                "version {version}, extra {extra}"
            );
        }

        for (version, extra) in [(3, 0), (1, 7)] {
            let entry = audio_entry_with_original_format_version(b"ec-3", version, extra);
            assert_eq!(
                audio_original_format(&init_segment(&[trak(b"soun", &[entry])])),
                None
            );
        }
    }

    #[test]
    fn absent_or_invalid_original_codec_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            file_audio_original_format(&dir.path().join("missing.mp4")),
            None
        );
        assert_eq!(format_from_file(b"not an MP4 file"), None);
        assert_eq!(format_from_file(&init_segment(&[])), None);
        let no_audio = init_segment(&[trak(b"vide", &[clear_audio_entry(b"avc1")])]);
        assert_eq!(format_from_file(&no_audio), None);
        let no_frma = init_segment(&[trak(b"soun", &[clear_audio_entry(b"enca")])]);
        assert_eq!(format_from_file(&no_frma), None);

        let entry = audio_entry_with_original_format(b"\0c-3");
        assert_eq!(
            format_from_file(&init_segment(&[trak(b"soun", &[entry])])),
            None
        );
        let mut entry = audio_entry_with_original_format(b"ec-3");
        let frma = entry.windows(4).position(|w| w == b"frma").unwrap();
        entry[frma - 4..frma].copy_from_slice(&13u32.to_be_bytes());
        assert_eq!(
            format_from_file(&init_segment(&[trak(b"soun", &[entry])])),
            None
        );

        let entry = audio_entry_with_original_format(b"ec-3");
        let mut file = init_segment(&[trak(b"soun", &[entry])]);
        let stsd = file.windows(4).position(|w| w == b"stsd").unwrap();
        file[stsd + 8..stsd + 12].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(format_from_file(&file), None);
    }

    #[test]
    fn truncated_movie_header_returns_none() {
        let entry = audio_entry_with_original_format(b"ec-3");
        let file = init_segment(&[trak(b"soun", &[entry])]);
        assert_eq!(audio_original_format(&file), Some(*b"ec-3"));
        for len in [0, 7, file.len() - 1] {
            assert_eq!(format_from_file(&file[..len]), None);
        }
    }

    #[test]
    fn reads_completed_header_even_when_media_exceeds_read_limit() {
        let entry = audio_entry_with_original_format(b"ec-3");
        let mut file = init_segment(&[trak(b"soun", &[entry])]);
        let media_size = INIT_READ_LIMIT as u32 + 8;
        let final_size = file.len() + media_size as usize;
        file.extend_from_slice(&media_size.to_be_bytes());
        file.extend_from_slice(b"mdat");
        file.resize(final_size, 0);
        assert_eq!(format_from_file(&file), Some(*b"ec-3"));
    }

    #[test]
    fn ambiguous_audio_codec_returns_none() {
        let dolby = audio_entry_with_original_format(b"ec-3");
        let aac = audio_entry_with_original_format(b"mp4a");
        let same = init_segment(&[trak(b"soun", &[dolby.clone(), dolby.clone()])]);
        assert_eq!(format_from_file(&same), Some(*b"ec-3"));
        let same = init_segment(&[
            trak(b"soun", std::slice::from_ref(&dolby)),
            trak(b"soun", std::slice::from_ref(&dolby)),
        ]);
        assert_eq!(format_from_file(&same), Some(*b"ec-3"));
        let mixed = init_segment(&[trak(b"soun", &[dolby.clone(), aac.clone()])]);
        assert_eq!(format_from_file(&mixed), None);
        let mixed = init_segment(&[trak(b"soun", &[dolby]), trak(b"soun", &[aac])]);
        assert_eq!(format_from_file(&mixed), None);
    }

    const KID_A: [u8; 16] = [0xA1; 16];
    const KID_B: [u8; 16] = [0xB2; 16];

    #[test]
    fn reads_the_audio_track_kid() {
        let file = cenc_file(KID_A, 64);
        assert_eq!(track_kid(&file), Ok(KID_A));
        // The media data may be cut off by the prefix limit.
        assert_eq!(track_kid(&file[..file.len() - 10]), Ok(KID_A));
    }

    #[test]
    fn reads_the_cbcs_constant_iv() {
        let iv = [0x5A; 16];
        let cbcs = init_segment(&[trak(b"soun", &[enca_cbcs(KID_A, iv)])]);
        assert_eq!(track_kid(&cbcs), Ok(KID_A));
        assert_eq!(track_constant_iv(&cbcs), Ok(Some(iv)));
        // A per-sample-IV (non-CBCS) track declares no constant IV.
        let per_sample = init_segment(&[trak(b"soun", &[enca(KID_A)])]);
        assert_eq!(track_kid(&per_sample), Ok(KID_A));
        assert_eq!(track_constant_iv(&per_sample), Ok(None));
    }

    #[test]
    fn ignores_non_audio_tracks_and_unprotected_entries() {
        let mut plain = vec![0u8; 28];
        plain.extend_from_slice(&[0, 0, 0, 8, b'e', b's', b'd', b's']);
        let mut mp4a = (8 + plain.len() as u32).to_be_bytes().to_vec();
        mp4a.extend_from_slice(b"mp4a");
        mp4a.extend(plain);
        let file = init_segment(&[
            trak(b"vide", &[enca(KID_B)]),
            trak(b"soun", &[mp4a.clone(), enca(KID_A)]),
        ]);
        assert_eq!(track_kid(&file), Ok(KID_A));
        assert_eq!(
            track_kid(&init_segment(&[trak(b"soun", &[mp4a])])),
            Err(CencError::NoProtectedTrack)
        );
    }

    /// ISO and QuickTime disagree on the layout of versioned audio entries;
    /// the key id is found in all of them.
    #[test]
    fn versioned_audio_sample_entries() {
        for (version, extra) in [(0, 0), (1, 0), (1, 16), (2, 36), (2, 0)] {
            let file = init_segment(&[trak(b"soun", &[enca_with(version, extra, KID_A, true)])]);
            assert_eq!(
                track_kid(&file),
                Ok(KID_A),
                "version {version}, extra {extra}"
            );
        }
        // An unknown version, or children that never line up.
        let file = init_segment(&[trak(b"soun", &[enca_with(3, 0, KID_A, true)])]);
        assert_eq!(track_kid(&file), Err(CencError::Malformed));
        let file = init_segment(&[trak(b"soun", &[enca_with(1, 7, KID_A, true)])]);
        assert_eq!(track_kid(&file), Err(CencError::Malformed));
    }

    /// A `tenc` that declares the track clear by default names no key the
    /// track needs.
    #[test]
    fn unprotected_tenc_is_no_key() {
        let clear = enca_with(0, 0, KID_B, false);
        let file = init_segment(&[trak(b"soun", &[clear.clone(), enca(KID_A)])]);
        assert_eq!(track_kid(&file), Ok(KID_A));
        let file = init_segment(&[trak(b"soun", &[clear])]);
        assert_eq!(track_kid(&file), Err(CencError::NoProtectedTrack));
    }

    /// Only `entry_count` entries are sample entries.
    #[test]
    fn bytes_after_the_declared_entries_are_ignored() {
        let mut file = init_segment(&[trak(b"soun", &[enca(KID_A), enca(KID_B)])]);
        // Lower the stsd entry count from 2 to 1.
        let stsd = file.windows(4).position(|w| w == b"stsd").unwrap();
        file[stsd + 8..stsd + 12].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(track_kid(&file), Ok(KID_A));
        file[stsd + 8..stsd + 12].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(track_kid(&file), Err(CencError::NoProtectedTrack));
    }

    #[test]
    fn rejects_tracks_that_need_different_keys() {
        let file = init_segment(&[trak(b"soun", &[enca(KID_A)]), trak(b"soun", &[enca(KID_B)])]);
        assert_eq!(track_kid(&file), Err(CencError::MultipleKeys));
        // The same key id twice is one key.
        let file = init_segment(&[trak(b"soun", &[enca(KID_A)]), trak(b"soun", &[enca(KID_A)])]);
        assert_eq!(track_kid(&file), Ok(KID_A));
    }

    #[test]
    fn truncated_and_malformed_headers_are_errors() {
        let file = cenc_file(KID_A, 0);
        // Cut inside moov: no complete movie header in the prefix.
        let moov_cut = &file[..file.len() - 20];
        assert_eq!(track_kid(moov_cut), Err(CencError::NoMovieHeader));
        assert_eq!(track_kid(&[]), Err(CencError::NoMovieHeader));
        assert_eq!(
            track_kid(b"not an mp4 at all"),
            Err(CencError::NoMovieHeader)
        );

        // A child box whose length runs past its parent.
        let mut broken = init_segment(&[trak(b"soun", &[enca(KID_A)])]);
        let tenc_at = broken.windows(4).position(|w| w == b"tenc").unwrap();
        broken[tenc_at - 4..tenc_at].copy_from_slice(&1000u32.to_be_bytes());
        assert_eq!(track_kid(&broken), Err(CencError::Malformed));

        // A tenc box too short to hold a key id: declare it 18 bytes long
        // and turn the remainder into a `free` box, so the parent lengths
        // stay valid.
        let mut short = init_segment(&[trak(b"soun", &[enca(KID_A)])]);
        let tenc_at = short.windows(4).position(|w| w == b"tenc").unwrap();
        let old = u32::from_be_bytes(short[tenc_at - 4..tenc_at].try_into().unwrap());
        short[tenc_at - 4..tenc_at].copy_from_slice(&18u32.to_be_bytes());
        let free_at = tenc_at + 14;
        short[free_at..free_at + 4].copy_from_slice(&(old - 18).to_be_bytes());
        short[free_at + 4..free_at + 8].copy_from_slice(b"free");
        assert_eq!(track_kid(&short), Err(CencError::Malformed));
    }

    #[test]
    fn reads_from_a_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Book.cenc");
        std::fs::write(&path, cenc_file(KID_B, 32)).unwrap();
        assert_eq!(file_track_kid(&path).unwrap(), Ok(KID_B));
        assert!(file_track_kid(&dir.path().join("missing.cenc")).is_err());
    }
}
