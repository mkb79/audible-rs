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

/// The key id of the protected audio track in `prefix` (the head of a CENC
/// MP4, at least through its `moov` box).
pub fn track_kid(prefix: &[u8]) -> Result<[u8; 16], CencError> {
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

    let mut found: Option<[u8; 16]> = None;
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
        // stsd: version/flags (4) + entry_count (4), then the sample entries.
        let entries = stsd.get(8..).ok_or(CencError::Malformed)?;
        for entry in boxes(entries) {
            let entry = entry?;
            let Some(kid) = sample_entry_kid(entry.payload)? else {
                continue;
            };
            match found {
                Some(previous) if previous != kid => return Err(CencError::MultipleKeys),
                _ => found = Some(kid),
            }
        }
    }
    found.ok_or(CencError::NoProtectedTrack)
}

/// The `tenc` key id of one audio sample entry (`None` if unprotected).
fn sample_entry_kid(entry: &[u8]) -> Result<Option<[u8; 16]>, CencError> {
    // AudioSampleEntry: reserved (6) + data_reference_index (2) + version (2)
    // + revision (2) + vendor (4) + channels (2) + sample size (2) +
    // pre_defined (2) + reserved (2) + sample rate (4) = 28 bytes; the
    // QuickTime-style versions 1 and 2 append 16 / 36 more.
    let version = entry
        .get(8..10)
        .map(|v| u16::from_be_bytes([v[0], v[1]]))
        .ok_or(CencError::Malformed)?;
    let fixed = match version {
        0 => 28,
        1 => 28 + 16,
        2 => 28 + 36,
        _ => return Err(CencError::Malformed),
    };
    let children = entry.get(fixed..).ok_or(CencError::Malformed)?;
    let Some(tenc) = descend(children, &[b"sinf", b"schi", b"tenc"])? else {
        return Ok(None);
    };
    // tenc: version/flags (4) + reserved (1) + reserved or pattern (1) +
    // default_isProtected (1) + default_Per_Sample_IV_Size (1) +
    // default_KID (16).
    let kid = tenc.get(8..24).ok_or(CencError::Malformed)?;
    Ok(Some(kid.try_into().expect("16 bytes")))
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

    fn tenc(kid: [u8; 16]) -> Vec<u8> {
        let mut payload = vec![0, 0, 0, 0, 0, 0, 1, 8];
        payload.extend_from_slice(&kid);
        boxed(b"tenc", &payload)
    }

    /// A protected (`enca`) audio sample entry carrying `kid`.
    pub(crate) fn enca(kid: [u8; 16]) -> Vec<u8> {
        let mut payload = vec![0u8; 28];
        payload.extend(boxed(b"sinf", &boxed(b"schi", &tenc(kid))));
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
