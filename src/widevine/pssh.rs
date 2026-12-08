//! Extract the Widevine init data from a PSSH box (AUD-56a).
//!
//! An MPD's `<cenc:pssh>` carries a base64 PSSH box; the license challenge
//! needs the box's *data* field (the `WidevinePsshData` / cenc header). If the
//! input is already raw init data (no `pssh` box header), it is returned as-is.

/// Error parsing a PSSH box.
#[derive(Debug, thiserror::Error)]
#[error("malformed PSSH box")]
pub struct PsshError;

/// Whether `bytes` begins a PSSH box: a `pssh` fourcc at offset 4 (after the
/// box size), as opposed to already-raw init data. The external Widevine helper
/// needs the complete box, so raw init data cannot be presented as one.
pub fn is_box(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[4..8] == b"pssh"
}

/// Whether `bytes` is a PSSH box whose declared size matches its actual byte
/// length — the one framing check the bridge makes before handing a box to the
/// external helper, so a malformed box is reported locally instead of being
/// forwarded and rejected late. It is a strict **subset** of the helper's own
/// box validation and so never rejects a box the helper would accept: a box
/// that fails here has a length the helper would reject too. The 64-bit
/// `largesize` form (32-bit size == 1) is handled; a size of 0 ("to end of
/// stream") carries no framed length and is treated as inconsistent, as the
/// helper treats it.
pub fn box_len_matches(bytes: &[u8]) -> bool {
    declared_box_len(bytes) == Some(bytes.len() as u64)
}

/// The total length a PSSH box declares in its header, or `None` when `bytes`
/// is not a `pssh` box, its header is truncated, or its size field is 0 (which
/// states no framed length).
fn declared_box_len(bytes: &[u8]) -> Option<u64> {
    if !is_box(bytes) {
        return None;
    }
    let size32 = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match size32 {
        0 => None,
        // A 32-bit size of 1 means the real size is a 64-bit `largesize` that
        // follows the box type.
        1 => Some(u64::from_be_bytes(bytes.get(8..16)?.try_into().ok()?)),
        n => Some(u64::from(n)),
    }
}

/// The Widevine DRM SystemID — the 16-byte UUID
/// (`edef8ba9-79d6-4ace-a3c8-27dcd51d21ed`) a Widevine `pssh` box carries in its
/// full-box header.
pub const WIDEVINE_SYSTEM_ID: [u8; 16] = [
    0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce, 0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
];

/// The SystemID a `pssh` box declares, or `None` when `bytes` is not a `pssh`
/// box or its header is truncated before the SystemID. Skips the optional
/// 64-bit `largesize` and the full-box version/flags, exactly as [`init_data`],
/// so the read lands on the same 16 bytes.
pub fn system_id(bytes: &[u8]) -> Option<[u8; 16]> {
    let mut cur = Cursor::new(bytes);
    let box_size = cur.u32().ok()?;
    if cur.take(4).ok()? != b"pssh" {
        return None;
    }
    if box_size == 1 {
        cur.take(8).ok()?; // 64-bit largesize
    }
    cur.u8().ok()?; // version
    cur.take(3).ok()?; // flags
    cur.take(16).ok()?.try_into().ok()
}

/// Whether `bytes` is a `pssh` box whose embedded SystemID is Widevine's. The
/// MPD's XML scheme label alone does not classify a box: a correctly sized box
/// for another DRM system must not be presented as Widevine.
pub fn is_widevine_box(bytes: &[u8]) -> bool {
    system_id(bytes) == Some(WIDEVINE_SYSTEM_ID)
}

/// Returns the init data of a PSSH box, or the input unchanged when it is not a
/// box (already the raw `WidevinePsshData`).
pub fn init_data(bytes: &[u8]) -> Result<Vec<u8>, PsshError> {
    let mut cur = Cursor::new(bytes);
    let box_size = cur.u32()?;
    if cur.take(4)? != b"pssh" {
        // Not a PSSH box — assume the bytes are already the init data.
        return Ok(bytes.to_vec());
    }
    // A 32-bit size of 1 means the real size is a 64-bit `largesize` that
    // follows the box type; skip it before the full-box fields. This form is
    // new to the parser and never occurs in a real (tiny) Widevine PSSH, so it
    // is read strictly (see the length check below); the shipped 32-bit path
    // stays lenient and keeps trusting `data_size` alone.
    let largesize = if box_size == 1 {
        Some(u64::from_be_bytes(
            cur.take(8)?.try_into().map_err(|_| PsshError)?,
        ))
    } else {
        None
    };
    let version = cur.u8()?;
    let _flags = cur.take(3)?;
    let _system_id = cur.take(16)?;
    if version > 0 {
        let kid_count = cur.u32()? as usize;
        cur.take(kid_count.checked_mul(16).ok_or(PsshError)?)?;
    }
    let data_size = cur.u32()? as usize;
    let data = cur.take(data_size)?.to_vec();
    // An extended-size box's data must lie within its own declared length, so a
    // self-inconsistent box (data past the declared end) is an error here, not
    // a silent over-read into bytes outside the box.
    if let Some(largesize) = largesize
        && cur.pos as u64 > largesize
    {
        return Err(PsshError);
    }
    Ok(data)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], PsshError> {
        let end = self.pos.checked_add(n).ok_or(PsshError)?;
        let slice = self.bytes.get(self.pos..end).ok_or(PsshError)?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, PsshError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, PsshError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_v0_box_data() {
        // size, 'pssh', version 0, flags, 16-byte system id, data_size, data.
        let data = b"WIDEVINE_INIT_DATA";
        let mut boxx = Vec::new();
        boxx.extend_from_slice(&0u32.to_be_bytes()); // size (unused)
        boxx.extend_from_slice(b"pssh");
        boxx.push(0); // version
        boxx.extend_from_slice(&[0, 0, 0]); // flags
        boxx.extend_from_slice(&[0xed; 16]); // system id
        boxx.extend_from_slice(&(data.len() as u32).to_be_bytes());
        boxx.extend_from_slice(data);
        assert_eq!(init_data(&boxx).unwrap(), data);
    }

    #[test]
    fn passes_through_non_box() {
        let raw = b"\x00\x00\x00\x10not-a-pssh-box";
        assert_eq!(init_data(raw).unwrap(), raw);
    }

    /// A v0 box with an explicit declared 32-bit size (for consistency tests).
    fn v0_box(declared_size: u32, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&declared_size.to_be_bytes());
        b.extend_from_slice(b"pssh");
        b.push(0); // version
        b.extend_from_slice(&[0, 0, 0]); // flags
        b.extend_from_slice(&[0xed; 16]); // system id
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(data);
        b
    }

    /// A v0 box in the 64-bit `largesize` form (32-bit size == 1), its
    /// `largesize` set to the box's real byte length.
    fn v0_box_ext(data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_be_bytes()); // size == 1 → largesize follows
        b.extend_from_slice(b"pssh");
        b.extend_from_slice(&[0u8; 8]); // largesize placeholder
        b.push(0); // version
        b.extend_from_slice(&[0, 0, 0]); // flags
        b.extend_from_slice(&[0xed; 16]); // system id
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(data);
        let total = b.len() as u64;
        b[8..16].copy_from_slice(&total.to_be_bytes());
        b
    }

    /// An extended-size (`largesize`) box's data is extracted like a normal
    /// one — the 64-bit size no longer throws the full-box fields off.
    #[test]
    fn extracts_extended_size_box_data() {
        let data = b"WIDEVINE_INIT_DATA";
        assert_eq!(init_data(&v0_box_ext(data)).unwrap(), data);
    }

    /// A self-inconsistent extended-size box — its `largesize` ends before the
    /// data field it declares — is an error, not a silent over-read past the
    /// box into bytes that are not part of it.
    #[test]
    fn extended_size_box_with_data_past_its_declared_length_is_rejected() {
        let mut b = v0_box_ext(&[0x08, 0x01]);
        let short = b.len() as u64 - 2; // declare the box two bytes shorter
        b[8..16].copy_from_slice(&short.to_be_bytes());
        assert!(init_data(&b).is_err());
    }

    #[test]
    fn box_len_matches_only_a_self_consistent_box() {
        let data = b"xx";
        // Well-formed: the declared size equals the byte length.
        let good = v0_box(32 + data.len() as u32, data);
        assert_eq!(good.len(), 34);
        assert!(box_len_matches(&good));
        // Declared size too small or too large.
        assert!(!box_len_matches(&v0_box(8, data)));
        assert!(!box_len_matches(&v0_box(999, data)));
        // Size 0 ("to end of stream") states no framed length.
        assert!(!box_len_matches(&v0_box(0, data)));
        // Not a PSSH box at all.
        assert!(!box_len_matches(b"\x00\x00\x00\x10not-a-pssh-box"));
        // Extended size, consistent.
        assert!(box_len_matches(&v0_box_ext(data)));
        // Extended size with a truncated `largesize` header.
        let mut truncated = v0_box_ext(data);
        truncated.truncate(12);
        assert!(!box_len_matches(&truncated));
    }

    /// A v0 `pssh` box carrying `system_id`, in the plain 32-bit framing.
    fn box_with_system_id(system_id: [u8; 16]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&0u32.to_be_bytes()); // size (unused here)
        b.extend_from_slice(b"pssh");
        b.push(0); // version
        b.extend_from_slice(&[0, 0, 0]); // flags
        b.extend_from_slice(&system_id);
        b.extend_from_slice(&0u32.to_be_bytes()); // empty init data
        b
    }

    #[test]
    fn system_id_identifies_widevine_boxes() {
        // The real Widevine SystemID is recognised; its read lands on the UUID.
        let wv = box_with_system_id(WIDEVINE_SYSTEM_ID);
        assert_eq!(system_id(&wv), Some(WIDEVINE_SYSTEM_ID));
        assert!(is_widevine_box(&wv));
        // A right-shaped box for another DRM system is not Widevine (the
        // `v0_box` helper stamps `[0xed; 16]`, which is not the Widevine UUID).
        assert!(!is_widevine_box(&v0_box(34, b"xx")));
        assert_ne!(system_id(&v0_box(34, b"xx")), Some(WIDEVINE_SYSTEM_ID));
        // The 64-bit `largesize` framing: the read skips the 8-byte largesize
        // and still lands on the SystemID.
        let mut wv_ext = Vec::new();
        wv_ext.extend_from_slice(&1u32.to_be_bytes()); // size == 1 → largesize
        wv_ext.extend_from_slice(b"pssh");
        wv_ext.extend_from_slice(&[0u8; 8]); // largesize (value irrelevant here)
        wv_ext.push(0); // version
        wv_ext.extend_from_slice(&[0, 0, 0]); // flags
        wv_ext.extend_from_slice(&WIDEVINE_SYSTEM_ID);
        wv_ext.extend_from_slice(&0u32.to_be_bytes());
        assert!(is_widevine_box(&wv_ext));
        // Not a `pssh` box at all.
        assert!(!is_widevine_box(b"\x00\x00\x00\x10not-a-pssh-box"));
        assert_eq!(system_id(b"\x00\x00\x00\x10not-a-pssh-box"), None);
    }
}
