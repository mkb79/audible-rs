//! The CENC (Widevine) media transfer (issue #150).
//!
//! The CDN answers a ranged request with as much as it likes: the first
//! `bytes=0-` response ends after the init segment and index, the next one
//! carries the rest. A short `206` is therefore ordinary progress — the
//! transfer keeps asking for `bytes=<end + 1>-` until the **HTTP total**
//! from `Content-Range` is on disk. The license's `content_size` is smaller
//! than that total (it omits the index) and is not a completion criterion.
//!
//! Without an `ETag` the identity of a partial comes from three things kept
//! in a JSON marker next to the `.part`: the license's content version, the
//! HTTP total, and — when the CDN sends one — `x-amz-version-id`. Any change
//! discards the partial; nothing is ever appended to bytes of another object.
//!
//! [`stage`] ends with the complete, verified file still under its `.part`
//! name (or with the existing destination, when that is already complete);
//! [`Staged::publish`] renames it into place. The caller checks the content
//! key against the staged file in between, and holds the per-destination
//! lock ([`with_target_lock`]) around the whole sequence.

use std::path::{Path, PathBuf};

use futures::StreamExt as _;
use indicatif::{MultiProgress, ProgressBar};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, RANGE};
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};

use super::expiry::Expiry;
use super::{
    DownloadError, DownloadOutcome, content_request, content_type_error, content_type_matches,
    part_path, progress_bar, redact_url, version_marker_path,
};

/// The CDN's object version header (S3 versioning behind CloudFront).
const OBJECT_VERSION_HEADER: &str = "x-amz-version-id";

/// The marker format written by this module.
const MARKER_SCHEMA: u32 = 1;

/// What a partial must belong to, from the license grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentIdentity {
    /// `acr:version` — both parts present.
    pub version_tag: String,
    /// `content_reference.file_version`, when the grant carries one.
    pub file_version: Option<String>,
}

/// One CENC transfer.
#[derive(Clone, Copy)]
pub struct CencTransfer<'a> {
    /// The signed media URL.
    pub url: &'a str,
    /// The final destination.
    pub dest: &'a Path,
    /// Ignore a complete destination and any partial; transfer from zero.
    pub replace: bool,
    /// Progress output, if wanted.
    pub progress: Option<&'a MultiProgress>,
    /// Accepted response content types (empty: no check).
    pub expected_content_type: &'a [&'a str],
    /// The grant's content identity; `None` (the grant lacks `acr` or
    /// `version`) disables resume across program runs.
    pub identity: Option<&'a ContentIdentity>,
    /// Deadline check, consulted before every request.
    pub expiry: &'a Expiry,
}

// The URL is signed (its token is a path segment) — `Debug` must not
// print it.
impl std::fmt::Debug for CencTransfer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CencTransfer")
            .field("url", &"<signed URL>")
            .field("dest", &self.dest)
            .field("replace", &self.replace)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// A complete media file that is not published yet.
#[derive(Debug)]
pub enum Staged {
    /// The destination already holds the complete file.
    Existing {
        /// The destination.
        dest: PathBuf,
    },
    /// The complete file sits in the `.part`, ready to be renamed.
    Part {
        /// The staged file.
        part: PathBuf,
        /// Its marker.
        marker: PathBuf,
        /// Where it goes.
        dest: PathBuf,
    },
}

impl Staged {
    /// The complete file as it is on disk right now.
    pub fn path(&self) -> &Path {
        match self {
            Self::Existing { dest } => dest,
            Self::Part { part, .. } => part,
        }
    }

    /// Whether bytes were transferred or the destination was kept.
    pub fn outcome(&self) -> DownloadOutcome {
        match self {
            Self::Existing { .. } => DownloadOutcome::AlreadyComplete,
            Self::Part { .. } => DownloadOutcome::Downloaded,
        }
    }

    /// Moves the staged file onto the destination and returns it.
    pub fn publish(self) -> std::io::Result<PathBuf> {
        match self {
            Self::Existing { dest } => Ok(dest),
            Self::Part { part, marker, dest } => {
                std::fs::rename(&part, &dest)?;
                // The completed file needs no marker.
                let _ = std::fs::remove_file(&marker);
                crate::fsutil::sync_parent_dir(&dest);
                Ok(dest)
            }
        }
    }
}

/// The JSON marker `<dest>.part.ver` of a CENC partial.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Marker {
    schema: u32,
    version_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_version: Option<String>,
    http_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    object_version_id: Option<String>,
}

impl Marker {
    fn belongs_to(&self, identity: &ContentIdentity) -> bool {
        self.schema == MARKER_SCHEMA
            && self.version_tag == identity.version_tag
            && self.file_version == identity.file_version
    }
}

/// What the marker file on disk says.
#[derive(Debug, PartialEq, Eq)]
enum StoredMarker {
    /// A marker of this module's format.
    Json(Marker),
    /// The plain-text `acr:version` marker of earlier releases.
    Legacy(String),
    /// Absent, unreadable, damaged or of an unknown schema.
    Unusable,
}

fn read_marker(path: &Path) -> StoredMarker {
    let Ok(text) = std::fs::read_to_string(path) else {
        return StoredMarker::Unusable;
    };
    if text.trim_start().starts_with('{') {
        return match serde_json::from_str::<Marker>(&text) {
            Ok(marker) if marker.schema == MARKER_SCHEMA && marker.http_total > 0 => {
                StoredMarker::Json(marker)
            }
            _ => StoredMarker::Unusable,
        };
    }
    if text.is_empty() {
        StoredMarker::Unusable
    } else {
        StoredMarker::Legacy(text)
    }
}

fn write_marker(path: &Path, marker: &Marker) -> std::io::Result<()> {
    let json = serde_json::to_vec(marker).map_err(std::io::Error::other)?;
    crate::fsutil::persist_atomically(path, &json, None)
}

/// A real object version id: present, non-empty and not the literal `null`
/// the CDN sends for unversioned objects.
fn object_version(response: &reqwest::Response) -> Option<String> {
    let value = response
        .headers()
        .get(OBJECT_VERSION_HEADER)?
        .to_str()
        .ok()?
        .trim();
    (!value.is_empty() && !value.eq_ignore_ascii_case("null")).then(|| value.to_owned())
}

/// A strong entity tag, if the response has one.
fn strong_etag(response: &reqwest::Response) -> Option<String> {
    let value = response.headers().get(ETAG)?.to_str().ok()?.trim();
    (value.starts_with('"') && value.len() > 2).then(|| value.to_owned())
}

/// An explicit `Content-Length` header (not a length inferred from framing).
fn content_length_header(response: &reqwest::Response) -> Result<Option<u64>, DownloadError> {
    let Some(value) = response.headers().get(CONTENT_LENGTH) else {
        return Ok(None);
    };
    value
        .to_str()
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .map(Some)
        .ok_or_else(|| protocol("the Content-Length header is not a number"))
}

fn protocol(message: impl Into<String>) -> DownloadError {
    DownloadError::Protocol(message.into())
}

/// A parsed `Content-Range: bytes <start>-<end>/<total>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContentRange {
    start: u64,
    end: u64,
    total: u64,
}

impl ContentRange {
    /// Number of body bytes the range announces.
    fn len(&self) -> u64 {
        self.end - self.start + 1
    }
}

/// Parses and validates a `Content-Range` value: byte unit, numeric total,
/// `start <= end < total`. Anything else (`*`, other units) is unusable.
fn parse_content_range(value: &str) -> Option<ContentRange> {
    let rest = value.trim().strip_prefix("bytes")?;
    // RFC 9110: `bytes` SP range — at least one space, no other unit suffix.
    let rest = rest.strip_prefix(' ')?.trim_start();
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let number = |text: &str| {
        let text = text.trim();
        (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    let parsed = ContentRange {
        start: number(start)?,
        end: number(end)?,
        total: number(total)?,
    };
    (parsed.start <= parsed.end && parsed.end < parsed.total).then_some(parsed)
}

fn response_range(response: &reqwest::Response) -> Result<ContentRange, DownloadError> {
    response
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_content_range)
        .ok_or_else(|| protocol("the 206 response has no usable Content-Range"))
}

/// A `200` is the whole object from byte zero. One that also carries a
/// `Content-Range` contradicts itself — its length is not a total.
fn reject_ranged_full_response(response: &reqwest::Response) -> Result<(), DownloadError> {
    if response.headers().contains_key(CONTENT_RANGE) {
        return Err(protocol(
            "the server sent a full response that carries a Content-Range",
        ));
    }
    Ok(())
}

/// Sends one ranged media request. The deadline is checked first; the
/// player User-Agent and a `Range` header are always sent, `If-Range`
/// never (the CDN answers it with 403).
async fn send_range(
    transfer: &CencTransfer<'_>,
    range: String,
) -> Result<reqwest::Response, DownloadError> {
    transfer.expiry.check(transfer.url)?;
    tracing::debug!(range = %range, "requesting a media range");
    Ok(content_request(transfer.url)?
        .header(RANGE, range)
        .send()
        .await?)
}

async fn check_content_type(
    transfer: &CencTransfer<'_>,
    response: reqwest::Response,
) -> Result<reqwest::Response, DownloadError> {
    let got = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if !transfer.expected_content_type.is_empty()
        && let Some(got) = &got
        && !content_type_matches(got, transfer.expected_content_type)
    {
        return Err(content_type_error(response, got, transfer.expected_content_type).await);
    }
    Ok(response)
}

/// Result of a one-byte size probe.
enum Probe {
    /// The object's current total and, if sent, its version id.
    Size {
        total: u64,
        object_version: Option<String>,
    },
    /// The probed position does not exist (any more): the object is
    /// shorter than the local data claims.
    PastEnd,
}

/// Asks for the single byte at `position` to learn the object's total.
/// Unusable headers, transport and permission errors are errors — the
/// caller leaves the local state untouched.
async fn probe(transfer: &CencTransfer<'_>, position: u64) -> Result<Probe, DownloadError> {
    let response = send_range(transfer, format!("bytes={position}-{position}")).await?;
    // An error page served with a success status says nothing about the
    // media file's size.
    let response = if response.status().is_success() {
        check_content_type(transfer, response).await?
    } else {
        response
    };
    match response.status() {
        StatusCode::PARTIAL_CONTENT => {
            let range = response_range(&response)?;
            if range.start != position || range.end != position {
                return Err(protocol("the size probe was answered with another range"));
            }
            if content_length_header(&response)?.is_some_and(|length| length != 1) {
                return Err(protocol(
                    "the size probe's Content-Length contradicts its range",
                ));
            }
            let object_version = object_version(&response);
            let mut received = 0usize;
            let mut body = response.bytes_stream();
            while let Some(chunk) = body.next().await {
                received += chunk?.len();
                if received > 1 {
                    return Err(protocol("the size probe returned more than one byte"));
                }
            }
            if received != 1 {
                return Err(protocol("the size probe returned no data"));
            }
            tracing::debug!(
                position,
                total = range.total,
                object_version = object_version.is_some(),
                "size probe answered"
            );
            Ok(Probe::Size {
                total: range.total,
                object_version,
            })
        }
        StatusCode::OK => {
            reject_ranged_full_response(&response)?;
            match content_length_header(&response)? {
                // The header is enough; the body is dropped unread.
                Some(total) if total > 0 => Ok(Probe::Size {
                    total,
                    object_version: object_version(&response),
                }),
                _ => Err(protocol(
                    "the size probe was answered without a usable length",
                )),
            }
        }
        StatusCode::RANGE_NOT_SATISFIABLE if position > 0 => Ok(Probe::PastEnd),
        status => Err(DownloadError::Status(status)),
    }
}

/// Where the transfer starts.
enum Start {
    /// From byte zero; whatever is in the `.part` is replaced.
    Zero,
    /// Append to a partial that belongs to the current content.
    Resume { offset: u64, marker: Marker },
    /// Append to a partial with an earlier release's plain-text marker,
    /// provided the server confirms the offset.
    Migrate { offset: u64 },
}

/// Tells the user about a restart that discards transferred data.
fn announce(transfer: &CencTransfer<'_>, message: &str) {
    let line = format!("{}: {message}", transfer.dest.display());
    match transfer.progress {
        Some(progress) => {
            let _ = progress.println(&line);
        }
        None => eprintln!("{line}"),
    }
}

const OBJECT_CHANGED: &str = "CDN object version changed, download restarts at byte 0";

/// Brings the complete media file onto disk without publishing it.
///
/// The caller must hold the destination's lock ([`with_target_lock`]).
pub async fn stage(transfer: &CencTransfer<'_>) -> Result<Staged, DownloadError> {
    let dest = transfer.dest;
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let part = part_path(dest);
    let marker_path = version_marker_path(&part);

    // What a probe of this call learned about the object: its total and,
    // if sent, its version id.
    let mut seen: Option<(u64, Option<String>)> = None;

    // A finished destination: compare its size with the object's current
    // total. A truncated file from an earlier release (it stopped after the
    // first range) is smaller and gets replaced.
    if !transfer.replace
        && let Ok(meta) = tokio::fs::metadata(dest).await
        && meta.is_file()
        && meta.len() > 0
    {
        match probe(transfer, 0).await? {
            Probe::Size { total, .. } if total == meta.len() => {
                return Ok(Staged::Existing {
                    dest: dest.to_path_buf(),
                });
            }
            probed => {
                if let Probe::Size {
                    total,
                    object_version,
                } = probed
                {
                    seen = Some((total, object_version));
                }
                tracing::warn!(
                    file = %dest.display(),
                    "the existing file does not have the size of the current content — replacing it"
                );
            }
        }
    }

    let start = if transfer.replace {
        Start::Zero
    } else {
        match plan_start(transfer, &part, &marker_path, seen.as_ref()).await? {
            Planned::Start(start) => start,
            Planned::Complete => {
                return Ok(Staged::Part {
                    part,
                    marker: marker_path,
                    dest: dest.to_path_buf(),
                });
            }
        }
    };

    run_transfer(transfer, &part, &marker_path, start).await?;
    Ok(Staged::Part {
        part,
        marker: marker_path,
        dest: dest.to_path_buf(),
    })
}

enum Planned {
    Start(Start),
    /// The partial is the whole file already.
    Complete,
}

/// Decides from the local partial and its marker how to continue. `seen`
/// is what a probe of this call already said about the object (its total
/// and version id): a partial of another object is not resumed.
async fn plan_start(
    transfer: &CencTransfer<'_>,
    part: &Path,
    marker_path: &Path,
    seen: Option<&(u64, Option<String>)>,
) -> Result<Planned, DownloadError> {
    let offset = match tokio::fs::metadata(part).await {
        Ok(meta) => meta.len(),
        Err(_) => 0,
    };
    let Some(identity) = transfer.identity else {
        return Ok(Planned::Start(Start::Zero));
    };
    if offset == 0 {
        return Ok(Planned::Start(Start::Zero));
    }
    match read_marker(marker_path) {
        StoredMarker::Json(marker) if marker.belongs_to(identity) => {
            if let Some((total, version)) = seen {
                let other_object = matches!(
                    (&marker.object_version_id, version),
                    (Some(recorded), Some(current)) if recorded != current
                );
                if other_object {
                    announce(transfer, OBJECT_CHANGED);
                }
                if other_object || *total != marker.http_total {
                    return Ok(Planned::Start(Start::Zero));
                }
            }
            if offset < marker.http_total {
                return Ok(Planned::Start(Start::Resume { offset, marker }));
            }
            if offset > marker.http_total {
                return Ok(Planned::Start(Start::Zero));
            }
            // Exactly the recorded total: confirm it with a one-byte probe
            // instead of a request past the end. With a recorded object
            // version, probe the last byte — responses from the index
            // onwards are the ones that carry the version id.
            let position = match marker.object_version_id {
                Some(_) => marker.http_total - 1,
                None => 0,
            };
            match probe(transfer, position).await? {
                Probe::Size {
                    total,
                    object_version,
                } if total == marker.http_total => {
                    if let (Some(recorded), Some(current)) =
                        (&marker.object_version_id, &object_version)
                        && recorded != current
                    {
                        announce(transfer, OBJECT_CHANGED);
                        return Ok(Planned::Start(Start::Zero));
                    }
                    Ok(Planned::Complete)
                }
                _ => Ok(Planned::Start(Start::Zero)),
            }
        }
        // The earlier marker stored exactly `acr:version`.
        StoredMarker::Legacy(tag) if tag == identity.version_tag => {
            Ok(Planned::Start(Start::Migrate { offset }))
        }
        _ => Ok(Planned::Start(Start::Zero)),
    }
}

/// The request loop: one range after the other until the total is on disk.
async fn run_transfer(
    transfer: &CencTransfer<'_>,
    part: &Path,
    marker_path: &Path,
    start: Start,
) -> Result<(), DownloadError> {
    let (mut offset, mut marker, mut migrating) = match start {
        Start::Zero => (0, None, false),
        Start::Resume { offset, marker } => (offset, Some(marker), false),
        Start::Migrate { offset } => (offset, None, true),
    };
    // The total the bytes on disk belong to: from the marker, else from the
    // first response accepted in this call (a grant without identity has
    // no marker, but its ranges must still agree with each other).
    let mut known_total = marker.as_ref().map(|marker| marker.http_total);
    // One restart from zero per call, whatever the reason.
    let mut restarted = false;
    // Whether a response of this call has been accepted for the current
    // file: from then on the total is fixed and a change is an error.
    let mut accepted = false;
    let mut etag: Option<String> = None;
    // The object version the bytes on disk belong to: from the marker, else
    // the first one a response of this call carried — a grant without
    // identity has no marker, but its ranges must still be one object.
    let mut object_id = marker
        .as_ref()
        .and_then(|marker| marker.object_version_id.clone());
    let mut bar: Option<ProgressBar> = None;

    tracing::info!(
        url = redact_url(transfer.url),
        resumed_from = offset,
        partial = %part.display(),
        "downloading"
    );

    let result: Result<(), DownloadError> = async {
        loop {
            let response = send_range(transfer, format!("bytes={offset}-")).await?;
            let status = response.status();

            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                // Proves only that the offset is at or past the end — not
                // that the partial holds the file. One clean restart.
                if restarted || offset == 0 {
                    return Err(DownloadError::Status(status));
                }
                tracing::warn!(
                    partial = %part.display(),
                    "the server rejects the resume offset — restarting from byte 0"
                );
                (restarted, offset, marker, migrating, accepted) = (true, 0, None, false, false);
                (known_total, etag, object_id) = (None, None, None);
                continue;
            }

            if status == StatusCode::OK {
                // A full replacement from byte zero — only with an explicit
                // positive length, or there is no way to tell a complete
                // body from a connection that closed early.
                reject_ranged_full_response(&response)?;
                let total = match content_length_header(&response)? {
                    Some(total) if total > 0 => total,
                    _ => {
                        return Err(protocol(
                            "the server sent the file without a Content-Length",
                        ));
                    }
                };
                if accepted {
                    return Err(protocol(
                        "the server switched to a full response in mid-transfer",
                    ));
                }
                let response = check_content_type(transfer, response).await?;
                let fresh = transfer.identity.map(|identity| Marker {
                    schema: MARKER_SCHEMA,
                    version_tag: identity.version_tag.clone(),
                    file_version: identity.file_version.clone(),
                    http_total: total,
                    object_version_id: object_version(&response),
                });
                let mut file = begin_from_zero(part, marker_path, fresh.as_ref()).await?;
                let bar = show_progress(transfer, &mut bar, total, 0);
                write_body(response, &mut file, 0, total, total, bar).await?;
                return Ok(());
            }

            if status != StatusCode::PARTIAL_CONTENT {
                return Err(DownloadError::Status(status));
            }

            let range = response_range(&response)?;
            tracing::debug!(
                start = range.start,
                end = range.end,
                total = range.total,
                object_version = object_version(&response).is_some(),
                "media range answered"
            );
            if range.start != offset {
                return Err(protocol(format!(
                    "asked for bytes from {offset}, the server answered from {}",
                    range.start
                )));
            }
            if content_length_header(&response)?.is_some_and(|length| length != range.len()) {
                return Err(protocol("Content-Length contradicts Content-Range"));
            }
            let response = check_content_type(transfer, response).await?;
            let current_version = object_version(&response);
            let current_etag = strong_etag(&response);

            // Does this response continue the bytes already on disk?
            let total_changed = known_total.is_some_and(|total| total != range.total);
            let version_changed = match (&object_id, &current_version) {
                (Some(recorded), Some(current)) => recorded != current,
                _ => false,
            };
            let etag_changed = match (&etag, &current_etag) {
                (Some(first), Some(current)) => first != current,
                _ => false,
            };
            if offset > 0 && (total_changed || version_changed || etag_changed) {
                if accepted && total_changed {
                    return Err(protocol("the file's total size changed in mid-transfer"));
                }
                if restarted {
                    return Err(protocol(
                        "the remote file keeps changing — giving up for this run",
                    ));
                }
                if version_changed || etag_changed {
                    announce(transfer, OBJECT_CHANGED);
                } else {
                    tracing::warn!(
                        partial = %part.display(),
                        "the file's total size differs from the partial's — restarting from byte 0"
                    );
                }
                (restarted, offset, marker, migrating, accepted) = (true, 0, None, false, false);
                (known_total, etag, object_id) = (None, None, None);
                continue;
            }

            let mut file = if offset == 0 {
                let fresh = transfer.identity.map(|identity| Marker {
                    schema: MARKER_SCHEMA,
                    version_tag: identity.version_tag.clone(),
                    file_version: identity.file_version.clone(),
                    http_total: range.total,
                    object_version_id: current_version.clone(),
                });
                let file = begin_from_zero(part, marker_path, fresh.as_ref()).await?;
                marker = fresh;
                file
            } else {
                if migrating {
                    // The plain-text marker proved the content version;
                    // record everything else before the first new byte.
                    let identity = transfer
                        .identity
                        .expect("a marker is only migrated with an identity");
                    let migrated = Marker {
                        schema: MARKER_SCHEMA,
                        version_tag: identity.version_tag.clone(),
                        file_version: identity.file_version.clone(),
                        http_total: range.total,
                        object_version_id: current_version.clone(),
                    };
                    write_marker(marker_path, &migrated)?;
                    marker = Some(migrated);
                    migrating = false;
                } else if let Some(known) = marker.as_mut()
                    && known.object_version_id.is_none()
                    && current_version.is_some()
                {
                    // First sight of the object version: record it before
                    // any byte of this response is appended.
                    let mut updated = known.clone();
                    updated.object_version_id = current_version.clone();
                    write_marker(marker_path, &updated)?;
                    *known = updated;
                }
                // Opened for writing, not appending: an append handle
                // cannot be truncated on every platform, and an overlong
                // response has to be cut back off the file.
                let mut file = tokio::fs::OpenOptions::new().write(true).open(part).await?;
                if file.seek(std::io::SeekFrom::End(0)).await? != offset {
                    return Err(protocol(
                        "the partial file changed size during the transfer",
                    ));
                }
                file
            };
            if etag.is_none() {
                etag = current_etag;
            }
            if object_id.is_none() {
                object_id = current_version;
            }
            known_total = Some(range.total);
            accepted = true;

            let shown = show_progress(transfer, &mut bar, range.total, offset);
            write_body(response, &mut file, offset, range.len(), range.total, shown).await?;
            drop(file);
            offset = range.end + 1;
            if offset == range.total {
                return Ok(());
            }
            // A complete short range is ordinary progress: ask for the next.
        }
    }
    .await;

    if let Some(bar) = &bar {
        bar.finish_and_clear();
    }
    result
}

/// Creates or repositions the progress bar for a known total.
fn show_progress<'bar>(
    transfer: &CencTransfer<'_>,
    bar: &'bar mut Option<ProgressBar>,
    total: u64,
    position: u64,
) -> Option<&'bar ProgressBar> {
    let multi = transfer.progress?;
    let bar = bar.get_or_insert_with(|| {
        let name = transfer
            .dest
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        multi.add(progress_bar(Some(total), &name))
    });
    bar.set_length(total);
    bar.set_position(position);
    Some(bar)
}

/// The switch to a transfer from byte zero, after the start response's
/// headers were accepted. The order makes every crash point safe: without
/// the old marker the old bytes cannot be resumed; the new marker exists
/// before the first new byte. A marker that is already gone is fine —
/// every other failure stops the switch.
async fn begin_from_zero(
    part: &Path,
    marker_path: &Path,
    fresh: Option<&Marker>,
) -> Result<tokio::fs::File, DownloadError> {
    match tokio::fs::remove_file(marker_path).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(part)
        .await?;
    if let Some(marker) = fresh {
        write_marker(marker_path, marker)?;
    }
    Ok(file)
}

/// Appends exactly `expected` body bytes to `file`, which holds `offset`
/// bytes of a file of `total` bytes.
///
/// - A chunk that would exceed `expected` is rejected before it is written,
///   and the file is cut back to `offset`: a response that sends more than
///   it announced is not the range it claims to be, so none of it is kept.
/// - The **last byte of the whole file** is written only after the body
///   ended cleanly. A partial whose length equals the total therefore
///   always stems from a response that was read to its regular end — which
///   a later size probe could not tell (an HTTP/2 stream can deliver every
///   announced byte and then fail).
/// - A stream error or early end keeps the bytes written so far.
async fn write_body(
    response: reqwest::Response,
    file: &mut tokio::fs::File,
    offset: u64,
    expected: u64,
    total: u64,
    bar: Option<&ProgressBar>,
) -> Result<(), DownloadError> {
    let completes_file = offset.checked_add(expected) == Some(total);
    let mut received: u64 = 0;
    let mut held_back: Option<u8> = None;
    let mut overran = false;
    let mut body = response.bytes_stream();

    let streamed: Result<(), DownloadError> = async {
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            if chunk.is_empty() {
                continue;
            }
            let Some(after) = received
                .checked_add(chunk.len() as u64)
                .filter(|after| *after <= expected)
            else {
                overran = true;
                return Err(protocol("the server sent more data than it announced"));
            };
            if let Some(byte) = held_back.take() {
                file.write_all(&[byte]).await?;
            }
            let writable = if completes_file && after == expected {
                held_back = chunk.last().copied();
                &chunk[..chunk.len() - 1]
            } else {
                &chunk[..]
            };
            file.write_all(writable).await?;
            received = after;
            if let Some(bar) = bar {
                bar.set_position(offset + received);
            }
        }
        if received != expected {
            return Err(DownloadError::ShortTransfer {
                written: offset + received,
                expected: total,
            });
        }
        // The body ended where it should: the file may now become complete.
        if let Some(byte) = held_back.take() {
            file.write_all(&[byte]).await?;
        }
        Ok(())
    }
    .await;

    // Whatever happened, what was written must reach the disk: the next
    // run resumes from the file's length.
    // Each step is attempted whatever the one before it returned: a failed
    // flush must not keep the bytes of an overlong response in the file.
    let flushed = file.flush().await;
    let rolled_back = if overran {
        file.set_len(offset).await
    } else {
        Ok(())
    };
    let synced = file.sync_data().await;
    // A failed write to disk is reported before a failed stream: it is the
    // one that needs the user's attention, and the next run cannot trust
    // the file's length without it.
    flushed.and(rolled_back).and(synced)?;
    streamed?;
    Ok(())
}

/// Runs `work` while holding the cross-process lock of `dest`.
///
/// The lock file lives in `lock_dir` (created owner-only) and is named after
/// the SHA-256 of the destination's full path — parent directory
/// canonicalized, so two spellings of the same destination meet at the same
/// lock even before the file exists. The file is never removed: unlinking
/// it would let two processes lock different inodes of the same name. The
/// operating system releases the lock when the process ends, however it
/// ends. A destination that is locked already fails at once with
/// [`DownloadError::Busy`].
pub async fn with_target_lock<T, E, Fut>(
    lock_dir: &Path,
    dest: &Path,
    work: impl FnOnce() -> Fut,
) -> Result<T, E>
where
    E: From<DownloadError>,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let mut lock = open_target_lock(lock_dir, dest).map_err(DownloadError::from)?;
    let _guard = match lock.try_write() {
        Ok(guard) => guard,
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            return Err(DownloadError::Busy(dest.to_path_buf()).into());
        }
        Err(error) => return Err(DownloadError::from(error).into()),
    };
    work().await
}

fn open_target_lock(
    lock_dir: &Path,
    dest: &Path,
) -> std::io::Result<fd_lock::RwLock<std::fs::File>> {
    crate::fsutil::create_private_dir(lock_dir)?;
    crate::fsutil::write_lock(&lock_dir.join(target_lock_name(dest)?))
}

/// The lock file stem for `dest`: the hex SHA-256 of its canonical path.
fn target_lock_name(dest: &Path) -> std::io::Result<String> {
    use sha2::{Digest as _, Sha256};

    let parent = match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let file_name = dest.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the download destination has no file name",
        )
    })?;
    let canonical = parent.canonicalize()?.join(file_name);
    Ok(hex::encode(Sha256::digest(
        canonical.as_os_str().as_encoded_bytes(),
    )))
}

/// Test support: a mock CDN that serves byte ranges the way the real one
/// does. Shared with the Widevine download tests.
#[cfg(test)]
pub(crate) mod testing {
    use wiremock::{Request, Respond, ResponseTemplate};

    /// A ranged object. A response never crosses one of the `cuts` — with
    /// `cuts = [8, 20]` a request for `bytes=0-` gets `0-7`, like the real
    /// CDN ends its first response after the index.
    #[derive(Clone)]
    pub(crate) struct Cdn {
        pub(crate) body: Vec<u8>,
        pub(crate) cuts: Vec<u64>,
        /// `x-amz-version-id` for responses starting at or after the offset.
        pub(crate) version: Option<(u64, &'static str)>,
    }

    impl Cdn {
        pub(crate) fn new(body: &[u8]) -> Self {
            Self {
                body: body.to_vec(),
                cuts: Vec::new(),
                version: None,
            }
        }

        pub(crate) fn cuts(mut self, cuts: &[u64]) -> Self {
            self.cuts = cuts.to_vec();
            self
        }

        pub(crate) fn version(mut self, from: u64, id: &'static str) -> Self {
            self.version = Some((from, id));
            self
        }
    }

    /// The `(start, end)` of a `Range: bytes=<start>-[<end>]` header.
    pub(crate) fn requested_range(request: &Request) -> Option<(u64, Option<u64>)> {
        let value = request.headers.get("range")?.to_str().ok()?;
        let (start, end) = value.strip_prefix("bytes=")?.split_once('-')?;
        Some((start.parse().ok()?, end.parse().ok()))
    }

    /// A `206` for `body[start..=end]` of a `total`-byte object.
    pub(crate) fn partial(body: &[u8], start: u64, end: u64) -> ResponseTemplate {
        ResponseTemplate::new(206)
            .insert_header("Content-Type", "audio/mp4")
            .insert_header(
                "Content-Range",
                format!("bytes {start}-{end}/{}", body.len()).as_str(),
            )
            .set_body_bytes(&body[start as usize..=end as usize])
    }

    impl Respond for Cdn {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let total = self.body.len() as u64;
            let Some((start, end)) = requested_range(request) else {
                return ResponseTemplate::new(400);
            };
            if start >= total {
                return ResponseTemplate::new(416)
                    .insert_header("Content-Range", format!("bytes */{total}").as_str());
            }
            let mut last = end.unwrap_or(total - 1).min(total - 1);
            if let Some(cut) = self.cuts.iter().copied().find(|cut| *cut > start) {
                last = last.min(cut - 1);
            }
            let mut response = partial(&self.body, start, last);
            if let Some((from, id)) = self.version
                && start >= from
            {
                response = response.insert_header("x-amz-version-id", id);
            }
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::testing::{Cdn, partial, requested_range};
    use super::*;

    /// 24 bytes: the HTTP total of the issue's scenario (the license would
    /// say 20).
    const BODY: &[u8] = b"0123456789ABCDEFGHIJklmn";

    fn identity() -> ContentIdentity {
        ContentIdentity {
            version_tag: "acr:1".into(),
            file_version: Some("1".into()),
        }
    }

    /// A destination in a temp dir plus a mock CDN.
    struct Fixture {
        dir: tempfile::TempDir,
        server: MockServer,
        dest: PathBuf,
        part: PathBuf,
        marker: PathBuf,
    }

    impl Fixture {
        async fn new(responder: impl wiremock::Respond + 'static) -> Self {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(responder)
                .mount(&server)
                .await;
            let dir = tempfile::tempdir().unwrap();
            let dest = dir.path().join("Book.AAC_44_128.cenc");
            let part = part_path(&dest);
            let marker = version_marker_path(&part);
            Self {
                dir,
                server,
                dest,
                part,
                marker,
            }
        }

        /// Replaces the CDN's behaviour (a "new program run" against a
        /// changed server).
        async fn serve(&self, responder: impl wiremock::Respond + 'static) {
            self.server.reset().await;
            Mock::given(method("GET"))
                .respond_with(responder)
                .mount(&self.server)
                .await;
        }

        async fn stage_as(
            &self,
            identity: Option<&ContentIdentity>,
            replace: bool,
        ) -> Result<Staged, DownloadError> {
            let url = format!("{}/book.mp4", self.server.uri());
            stage(&CencTransfer {
                url: &url,
                dest: &self.dest,
                replace,
                progress: None,
                expected_content_type: &["audio/mp4"],
                identity,
                expiry: &Expiry::unknown(),
            })
            .await
        }

        async fn stage(&self) -> Result<Staged, DownloadError> {
            self.stage_as(Some(&identity()), false).await
        }

        /// The `Range` header of every request since the last `serve`.
        async fn ranges(&self) -> Vec<String> {
            self.server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|request| request.headers["range"].to_str().unwrap().to_owned())
                .collect()
        }

        /// Puts a partial with a current-format marker on disk.
        fn partial(&self, bytes: &[u8], total: u64, object_version: Option<&str>) {
            std::fs::write(&self.part, bytes).unwrap();
            write_marker(
                &self.marker,
                &Marker {
                    schema: MARKER_SCHEMA,
                    version_tag: "acr:1".into(),
                    file_version: Some("1".into()),
                    http_total: total,
                    object_version_id: object_version.map(str::to_owned),
                },
            )
            .unwrap();
        }

        fn marker(&self) -> Marker {
            match read_marker(&self.marker) {
                StoredMarker::Json(marker) => marker,
                other => panic!("no JSON marker: {other:?}"),
            }
        }

        fn part_bytes(&self) -> Vec<u8> {
            std::fs::read(&self.part).unwrap()
        }
    }

    /// Asserts a staged `.part` holding `BODY`, publishes it and checks the
    /// destination.
    fn publish_body(fixture: &Fixture, staged: Staged) {
        assert_eq!(staged.outcome(), DownloadOutcome::Downloaded);
        assert_eq!(staged.path(), fixture.part);
        assert_eq!(std::fs::read(staged.path()).unwrap(), BODY);
        assert!(!fixture.dest.exists() || std::fs::read(&fixture.dest).unwrap() != BODY);
        let dest = staged.publish().unwrap();
        assert_eq!(dest, fixture.dest);
        assert_eq!(std::fs::read(&dest).unwrap(), BODY);
        assert!(!fixture.part.exists());
        assert!(!fixture.marker.exists());
    }

    fn protocol_message(error: DownloadError) -> String {
        match error {
            DownloadError::Protocol(message) => message,
            other => panic!("expected a protocol error, got: {other}"),
        }
    }

    // ---- one run -------------------------------------------------------

    /// The issue: three short ranges are one download. Exactly the offsets
    /// 0, 8 and 20 are requested; no license size is involved at all.
    #[tokio::test]
    async fn short_ranges_are_followed_to_the_http_total() {
        let fixture = Fixture::new(Cdn::new(BODY).cuts(&[8, 20])).await;
        let staged = fixture.stage().await.unwrap();
        assert_eq!(
            fixture.ranges().await,
            ["bytes=0-", "bytes=8-", "bytes=20-"]
        );
        assert_eq!(fixture.marker().http_total, 24);
        publish_body(&fixture, staged);
    }

    /// The same without a content identity: no marker, but complete.
    #[tokio::test]
    async fn short_ranges_without_identity() {
        let fixture = Fixture::new(Cdn::new(BODY).cuts(&[8, 20])).await;
        let staged = fixture.stage_as(None, false).await.unwrap();
        assert_eq!(
            fixture.ranges().await,
            ["bytes=0-", "bytes=8-", "bytes=20-"]
        );
        assert!(!fixture.marker.exists());
        publish_body(&fixture, staged);
    }

    // ---- resume --------------------------------------------------------

    /// A partial exactly at the *license* size (20) but below the HTTP
    /// total continues at byte 20 — with a new grant, i.e. a new URL.
    #[tokio::test]
    async fn partial_below_the_total_resumes_at_its_length() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(&BODY[..20], 24, None);
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=20-"]);
        publish_body(&fixture, staged);
    }

    /// A partial at the total needs one probe byte and no transfer.
    #[tokio::test]
    async fn complete_partial_is_confirmed_by_a_first_byte_probe() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(BODY, 24, None);
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-0"]);
        publish_body(&fixture, staged);
    }

    /// With a recorded object version the probe asks for the last byte,
    /// where the CDN states the version.
    #[tokio::test]
    async fn complete_partial_with_object_version_probes_the_last_byte() {
        let fixture = Fixture::new(Cdn::new(BODY).version(1, "A")).await;
        fixture.partial(BODY, 24, Some("A"));
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=23-23"]);
        publish_body(&fixture, staged);

        // No comparable id in the probe (absent or `null`): the content
        // version and the total decide.
        for unknown in [None, Some("null")] {
            let mut cdn = Cdn::new(BODY);
            cdn.version = unknown.map(|id| (0, id));
            let fixture = Fixture::new(cdn).await;
            fixture.partial(BODY, 24, Some("A"));
            let staged = fixture.stage().await.unwrap();
            assert_eq!(fixture.ranges().await, ["bytes=23-23"]);
            publish_body(&fixture, staged);
        }

        // Another object version at the same total: start over.
        let fixture = Fixture::new(Cdn::new(BODY).version(1, "B")).await;
        fixture.partial(b"XXXXXXXXXXXXXXXXXXXXXXXX", 24, Some("A"));
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=23-23", "bytes=0-"]);
        publish_body(&fixture, staged);
    }

    /// A probe that reports another total, or finds the last byte gone,
    /// discards the partial.
    #[tokio::test]
    async fn complete_partial_of_another_total_restarts() {
        // The object grew.
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(&[b'X'; 20], 20, None);
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-0", "bytes=0-"]);
        publish_body(&fixture, staged);

        // The object shrank below the recorded last byte.
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(&[b'X'; 30], 30, Some("A"));
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=29-29", "bytes=0-"]);
        publish_body(&fixture, staged);
    }

    /// A partial longer than its recorded total is corrupt.
    #[tokio::test]
    async fn oversized_partial_restarts() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(&[b'X'; 30], 24, None);
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        publish_body(&fixture, staged);
    }

    /// Everything that makes a marker foreign starts the transfer at zero.
    #[tokio::test]
    async fn foreign_markers_restart_from_zero() {
        let cases: Vec<(&str, Option<String>)> = vec![
            ("no marker", None),
            (
                "other version",
                Some(
                    r#"{"schema":1,"version_tag":"acr:2","file_version":"1","http_total":24}"#
                        .into(),
                ),
            ),
            (
                "other file version",
                Some(
                    r#"{"schema":1,"version_tag":"acr:1","file_version":"2","http_total":24}"#
                        .into(),
                ),
            ),
            (
                "file version only in the grant",
                Some(r#"{"schema":1,"version_tag":"acr:1","http_total":24}"#.into()),
            ),
            (
                "damaged JSON",
                Some(r#"{"schema":1,"version_tag":"acr:1","#.into()),
            ),
            (
                "unknown schema",
                Some(
                    r#"{"schema":2,"version_tag":"acr:1","file_version":"1","http_total":24}"#
                        .into(),
                ),
            ),
            ("legacy marker of another version", Some("acr:2".into())),
            ("legacy three-field tag", Some("acr:1:1".into())),
        ];
        for (name, marker) in cases {
            let fixture = Fixture::new(Cdn::new(BODY)).await;
            std::fs::write(&fixture.part, b"XXXXXXXXXXXX").unwrap();
            if let Some(marker) = marker {
                std::fs::write(&fixture.marker, marker).unwrap();
            }
            let staged = fixture.stage().await.unwrap();
            assert_eq!(fixture.ranges().await, ["bytes=0-"], "{name}");
            publish_body(&fixture, staged);
        }

        // The grant lost its file version, the marker has one.
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(b"XXXXXXXXXXXX", 24, None);
        let bare = ContentIdentity {
            version_tag: "acr:1".into(),
            file_version: None,
        };
        let staged = fixture.stage_as(Some(&bare), false).await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        publish_body(&fixture, staged);

        // Without an identity nothing vouches for a partial.
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(&BODY[..12], 24, None);
        let staged = fixture.stage_as(None, false).await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        publish_body(&fixture, staged);
    }

    /// File version absent on both sides: tag and total decide.
    #[tokio::test]
    async fn resume_without_file_version_on_both_sides() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        std::fs::write(&fixture.part, &BODY[..12]).unwrap();
        std::fs::write(
            &fixture.marker,
            r#"{"schema":1,"version_tag":"acr:1","http_total":24}"#,
        )
        .unwrap();
        let bare = ContentIdentity {
            version_tag: "acr:1".into(),
            file_version: None,
        };
        let staged = fixture.stage_as(Some(&bare), false).await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=12-"]);
        publish_body(&fixture, staged);
    }

    /// A marker without a partial (orphaned) is replaced like any other
    /// start from zero.
    #[tokio::test]
    async fn orphaned_marker_is_replaced() {
        let fixture = Fixture::new(Cdn::new(BODY).cuts(&[8])).await;
        std::fs::write(&fixture.marker, "acr:0").unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-", "bytes=8-"]);
        publish_body(&fixture, staged);
    }

    /// The total changed between two runs: the resume response reveals it
    /// before anything is appended.
    #[tokio::test]
    async fn changed_total_on_resume_restarts() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(&[b'X'; 12], 30, None);
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=12-", "bytes=0-"]);
        assert_eq!(fixture.marker().http_total, 24);
        publish_body(&fixture, staged);
    }

    /// The earlier plain-text marker: migrated on a valid `206` at the
    /// partial's length — file version and total recorded before the first
    /// appended byte.
    #[tokio::test]
    async fn legacy_marker_migrates_on_a_valid_resume() {
        let fixture = Fixture::new(Cdn::new(BODY).cuts(&[20]).version(1, "A")).await;
        std::fs::write(&fixture.part, &BODY[..12]).unwrap();
        std::fs::write(&fixture.marker, "acr:1").unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=12-", "bytes=20-"]);
        assert_eq!(
            fixture.marker(),
            Marker {
                schema: MARKER_SCHEMA,
                version_tag: "acr:1".into(),
                file_version: Some("1".into()),
                http_total: 24,
                object_version_id: Some("A".into()),
            }
        );
        publish_body(&fixture, staged);
    }

    /// A legacy partial the server no longer accepts (offset past the end)
    /// restarts once.
    #[tokio::test]
    async fn legacy_marker_with_a_rejected_offset_restarts() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        std::fs::write(&fixture.part, [b'X'; 40]).unwrap();
        std::fs::write(&fixture.marker, "acr:1").unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=40-", "bytes=0-"]);
        publish_body(&fixture, staged);
    }

    // ---- object version ------------------------------------------------

    /// The first response (init + index) carries no version id; the second
    /// does. It is recorded before that response's bytes are appended, and
    /// a later run compares against it.
    #[tokio::test]
    async fn object_version_is_recorded_and_compared() {
        // Run 1: the id appears with the second range; the third fails.
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let cdn = Cdn::new(BODY).cuts(&[8, 16]).version(8, "A");
        let fixture = Fixture::new(move |request: &Request| {
            if counter.fetch_add(1, Ordering::SeqCst) == 2 {
                return ResponseTemplate::new(503);
            }
            wiremock::Respond::respond(&cdn, request)
        })
        .await;
        assert!(matches!(
            fixture.stage().await,
            Err(DownloadError::Status(StatusCode::SERVICE_UNAVAILABLE))
        ));
        assert_eq!(fixture.part_bytes(), &BODY[..16]);
        assert_eq!(fixture.marker().object_version_id.as_deref(), Some("A"));

        // Run 2a: the id is absent or `null` — A stays, the bytes append.
        for unknown in [None, Some("null")] {
            let copy = Fixture::new(Cdn::new(BODY)).await;
            copy.partial(&BODY[..16], 24, Some("A"));
            let mut cdn = Cdn::new(BODY).cuts(&[20]);
            cdn.version = unknown.map(|id| (0, id));
            copy.serve(cdn).await;
            let staged = copy.stage().await.unwrap();
            assert_eq!(copy.ranges().await, ["bytes=16-", "bytes=20-"]);
            assert_eq!(copy.marker().object_version_id.as_deref(), Some("A"));
            publish_body(&copy, staged);
        }

        // Run 2b: the same id — append.
        fixture.serve(Cdn::new(BODY).version(8, "A")).await;
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=16-"]);
        publish_body(&fixture, staged);
    }

    /// Another object version at the same total and content version: the
    /// partial is discarded before anything is appended.
    #[tokio::test]
    async fn changed_object_version_restarts_before_appending() {
        let fixture = Fixture::new(Cdn::new(BODY).cuts(&[8]).version(8, "B")).await;
        fixture.partial(&[b'X'; 16], 24, Some("A"));
        let staged = fixture.stage().await.unwrap();
        assert_eq!(
            fixture.ranges().await,
            ["bytes=16-", "bytes=0-", "bytes=8-"]
        );
        // The restart reset the recorded id to the new object's.
        assert_eq!(fixture.marker().object_version_id.as_deref(), Some("B"));
        publish_body(&fixture, staged);
    }

    /// The marker update for a first-seen object version fails: the call
    /// ends before the first byte of that response is written.
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_object_version_update_appends_nothing() {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = Fixture::new(Cdn::new(BODY).version(8, "A")).await;
        fixture.partial(&BODY[..16], 24, None);
        let before = std::fs::read(&fixture.marker).unwrap();
        // A read-only directory: the atomic writer cannot create its temp
        // file, while the existing partial stays writable.
        let dir = fixture.dir.path();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let writable = std::fs::File::create(dir.join("probe")).is_ok();
        let result = fixture.stage().await;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        if writable {
            // Running as root: the permission bits do not bind. Nothing to
            // assert about the failure path then.
            return;
        }
        assert!(matches!(result, Err(DownloadError::Io(_))), "{result:?}");
        assert_eq!(fixture.part_bytes(), &BODY[..16]);
        assert_eq!(std::fs::read(&fixture.marker).unwrap(), before);
    }

    // ---- existing destination -------------------------------------------

    #[tokio::test]
    async fn complete_destination_needs_only_the_probe() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        std::fs::write(&fixture.dest, BODY).unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(staged.outcome(), DownloadOutcome::AlreadyComplete);
        assert_eq!(staged.path(), fixture.dest);
        assert_eq!(staged.publish().unwrap(), fixture.dest);
        assert_eq!(fixture.ranges().await, ["bytes=0-0"]);
    }

    /// What the pre-fix transfer left behind: the first range published as
    /// the whole file. It is smaller than the total and gets replaced.
    #[tokio::test]
    async fn truncated_destination_is_replaced() {
        let fixture = Fixture::new(Cdn::new(BODY).cuts(&[8])).await;
        std::fs::write(&fixture.dest, &BODY[..8]).unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(
            fixture.ranges().await,
            ["bytes=0-0", "bytes=0-", "bytes=8-"]
        );
        // Until it is published the old file is still in place.
        assert_eq!(std::fs::read(&fixture.dest).unwrap(), &BODY[..8]);
        publish_body(&fixture, staged);
    }

    /// `replace` (`--force`) ignores a complete destination and a valid
    /// partial alike.
    #[tokio::test]
    async fn replace_transfers_from_zero() {
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        std::fs::write(&fixture.dest, BODY).unwrap();
        fixture.partial(&BODY[..12], 24, None);
        let staged = fixture.stage_as(Some(&identity()), true).await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        assert_eq!(staged.outcome(), DownloadOutcome::Downloaded);
        assert_eq!(std::fs::read(staged.path()).unwrap(), BODY);
    }

    /// A probe that fails leaves everything as it was.
    #[tokio::test]
    async fn failed_probe_keeps_the_local_state() {
        for status in [403u16, 500] {
            let fixture = Fixture::new(ResponseTemplate::new(status)).await;
            std::fs::write(&fixture.dest, &BODY[..8]).unwrap();
            fixture.partial(BODY, 24, None);
            let marker = std::fs::read(&fixture.marker).unwrap();
            let error = fixture.stage().await.unwrap_err();
            assert!(matches!(error, DownloadError::Status(got) if got.as_u16() == status));
            assert_eq!(std::fs::read(&fixture.dest).unwrap(), &BODY[..8]);
            assert_eq!(fixture.part_bytes(), BODY);
            assert_eq!(std::fs::read(&fixture.marker).unwrap(), marker);
        }

        // Unusable probe answers.
        let unusable: Vec<(&str, ResponseTemplate)> = vec![
            ("another range", partial(BODY, 0, 7)),
            (
                "no total",
                ResponseTemplate::new(206)
                    .insert_header("Content-Range", "bytes 0-0/*")
                    .set_body_bytes(&BODY[..1]),
            ),
            (
                "two bytes for one",
                ResponseTemplate::new(206)
                    .insert_header("Content-Range", "bytes 0-0/24")
                    .set_body_bytes(&BODY[..2]),
            ),
            ("lengthless 200", ResponseTemplate::new(200)),
        ];
        for (name, response) in unusable {
            let fixture = Fixture::new(response).await;
            fixture.partial(BODY, 24, None);
            let error = fixture.stage().await.unwrap_err();
            assert!(
                matches!(error, DownloadError::Protocol(_)),
                "{name}: {error}"
            );
            assert_eq!(fixture.part_bytes(), BODY, "{name}");
            assert_eq!(fixture.ranges().await, ["bytes=0-0"], "{name}");
        }
    }

    /// A `200` with a positive length answers the probe by its header.
    #[tokio::test]
    async fn probe_accepts_a_full_response_by_its_length() {
        let fixture = Fixture::new(move |request: &Request| match requested_range(request) {
            Some((0, Some(0))) => ResponseTemplate::new(200)
                .insert_header("Content-Type", "audio/mp4")
                .set_body_bytes(BODY),
            _ => ResponseTemplate::new(500),
        })
        .await;
        std::fs::write(&fixture.dest, BODY).unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(staged.outcome(), DownloadOutcome::AlreadyComplete);
    }

    /// A truncated destination next to a partial: what the destination's
    /// probe says about the object decides whether the partial is resumed.
    #[tokio::test]
    async fn destination_probe_can_invalidate_the_partial() {
        // (marker total, marker id, id the probe reports, resumed?)
        for (marker_total, recorded, probed, resumed) in [
            (24, Some("A"), Some("B"), false),
            (30, Some("A"), Some("A"), false),
            (24, Some("A"), Some("A"), true),
            (24, Some("A"), None, true),
            (24, None, Some("B"), true),
        ] {
            let fixture = Fixture::new(move |request: &Request| {
                let (start, end) = match requested_range(request) {
                    Some((0, Some(0))) => (0, 0),
                    Some((start, None)) => (start, 23),
                    _ => return ResponseTemplate::new(500),
                };
                let response = partial(BODY, start, end);
                match probed {
                    Some(id) => response.insert_header("x-amz-version-id", id),
                    None => response,
                }
            })
            .await;
            std::fs::write(&fixture.dest, &BODY[..8]).unwrap();
            fixture.partial(&BODY[..12], marker_total, recorded);
            let staged = fixture.stage().await.unwrap();
            let expected = if resumed {
                ["bytes=0-0", "bytes=12-"]
            } else {
                ["bytes=0-0", "bytes=0-"]
            };
            assert_eq!(
                fixture.ranges().await,
                expected,
                "{marker_total} {recorded:?} {probed:?}"
            );
            publish_body(&fixture, staged);
        }
    }

    /// A success status with another content type is an error page, not
    /// the media file: its length confirms nothing.
    #[tokio::test]
    async fn probe_checks_the_content_type() {
        let fixture = Fixture::new(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "text/html")
                .set_body_bytes(BODY),
        )
        .await;
        std::fs::write(&fixture.dest, BODY).unwrap();
        assert!(matches!(
            fixture.stage().await,
            Err(DownloadError::ContentType { .. })
        ));
        assert_eq!(std::fs::read(&fixture.dest).unwrap(), BODY);
    }

    // ---- 200 and 416 ----------------------------------------------------

    /// A `200` that carries a `Content-Range` is no full file: neither the
    /// transfer nor the probe takes its length for a total.
    #[tokio::test]
    async fn full_response_with_a_content_range_is_rejected() {
        let ranged_200 = || {
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "audio/mp4")
                .insert_header("Content-Range", "bytes 12-23/24")
                .set_body_bytes(&BODY[12..])
        };
        // On a resume: the partial and its marker stay as they were.
        let fixture = Fixture::new(ranged_200()).await;
        fixture.partial(&BODY[..12], 24, None);
        let message = protocol_message(fixture.stage().await.unwrap_err());
        assert!(message.contains("carries a Content-Range"), "{message}");
        assert_eq!(fixture.part_bytes(), &BODY[..12]);
        assert_eq!(fixture.marker().http_total, 24);

        // On the size probe of a finished file.
        let fixture = Fixture::new(ranged_200()).await;
        std::fs::write(&fixture.dest, &BODY[12..]).unwrap();
        let message = protocol_message(fixture.stage().await.unwrap_err());
        assert!(message.contains("carries a Content-Range"), "{message}");
        assert_eq!(std::fs::read(&fixture.dest).unwrap(), &BODY[12..]);
    }

    /// Without a content identity there is no marker — the ranges of one
    /// call must still come from one object version.
    #[tokio::test]
    async fn object_version_change_is_seen_without_a_marker() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let fixture = Fixture::new(move |request: &Request| {
            let call = counter.fetch_add(1, Ordering::SeqCst);
            match (call, requested_range(request)) {
                (0, Some((0, None))) => partial(BODY, 0, 7),
                (1, Some((8, None))) => partial(BODY, 8, 15).insert_header("x-amz-version-id", "A"),
                (2, Some((16, None))) => {
                    partial(BODY, 16, 23).insert_header("x-amz-version-id", "B")
                }
                (3, Some((0, None))) => partial(BODY, 0, 23).insert_header("x-amz-version-id", "B"),
                _ => ResponseTemplate::new(500),
            }
        })
        .await;
        let staged = fixture.stage_as(None, false).await.unwrap();
        assert_eq!(
            fixture.ranges().await,
            ["bytes=0-", "bytes=8-", "bytes=16-", "bytes=0-"]
        );
        assert!(!fixture.marker.exists());
        publish_body(&fixture, staged);
    }

    /// A `200` with a valid length replaces whatever was there — on a
    /// fresh start and on a resume — and its length is the new total.
    #[tokio::test]
    async fn full_response_restarts_from_zero() {
        let full = || {
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "audio/mp4")
                .insert_header("x-amz-version-id", "B")
                .set_body_bytes(BODY)
        };
        let fixture = Fixture::new(full()).await;
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        assert_eq!(fixture.marker().http_total, 24);
        publish_body(&fixture, staged);

        let fixture = Fixture::new(full()).await;
        fixture.partial(&[b'X'; 12], 30, Some("A"));
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=12-"]);
        assert_eq!(
            (
                fixture.marker().http_total,
                fixture.marker().object_version_id
            ),
            (24, Some("B".to_owned()))
        );
        publish_body(&fixture, staged);
    }

    /// A restart after `416` forgets the old object's ETag: the new
    /// object's ranges are compared with each other, not with it.
    #[tokio::test]
    async fn restart_after_416_forgets_the_old_etag() {
        let fixture = Fixture::new(move |request: &Request| match requested_range(request) {
            // The first range of the old object, then its offset is gone.
            Some((12, None)) => ResponseTemplate::new(416),
            Some((0, None)) => partial(BODY, 0, 7).insert_header("ETag", "\"new\""),
            Some((start, None)) => partial(BODY, start, 23).insert_header("ETag", "\"new\""),
            _ => ResponseTemplate::new(500),
        })
        .await;
        fixture.partial(&[b'X'; 12], 30, None);
        let staged = fixture.stage().await.unwrap();
        assert_eq!(
            fixture.ranges().await,
            ["bytes=12-", "bytes=0-", "bytes=8-"]
        );
        publish_body(&fixture, staged);
    }

    /// A strong ETag that changes between two ranges of one transfer means
    /// another object: one restart, then the new object's ranges agree.
    #[tokio::test]
    async fn changed_etag_restarts_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let fixture = Fixture::new(move |request: &Request| {
            let call = counter.fetch_add(1, Ordering::SeqCst);
            let tag = if call == 0 { "\"old\"" } else { "\"new\"" };
            match requested_range(request) {
                Some((0, None)) => partial(BODY, 0, 7).insert_header("ETag", tag),
                Some((start, None)) => partial(BODY, start, 23).insert_header("ETag", tag),
                _ => ResponseTemplate::new(500),
            }
        })
        .await;
        let staged = fixture.stage().await.unwrap();
        assert_eq!(
            fixture.ranges().await,
            ["bytes=0-", "bytes=8-", "bytes=0-", "bytes=8-"]
        );
        publish_body(&fixture, staged);

        // Debug output of a transfer never shows its URL.
        let url = format!("{}/SECRET-TOKEN/book.mp4", fixture.server.uri());
        let expiry = Expiry::unknown();
        let printed = format!(
            "{:?}",
            CencTransfer {
                url: &url,
                dest: &fixture.dest,
                replace: false,
                progress: None,
                expected_content_type: &[],
                identity: None,
                expiry: &expiry,
            }
        );
        assert!(!printed.contains("SECRET-TOKEN"), "{printed}");
    }

    /// `416` restarts at most once per call, with or without `bytes */N`.
    #[tokio::test]
    async fn range_not_satisfiable_restarts_at_most_once() {
        for with_total in [true, false] {
            let reject = move || {
                let response = ResponseTemplate::new(416);
                if with_total {
                    response.insert_header("Content-Range", "bytes */24")
                } else {
                    response
                }
            };
            // The resume offset is rejected, the restart works.
            let fixture = Fixture::new(move |request: &Request| match requested_range(request) {
                Some((0, None)) => partial(BODY, 0, 23),
                _ => reject(),
            })
            .await;
            fixture.partial(&[b'X'; 12], 30, None);
            let staged = fixture.stage().await.unwrap();
            assert_eq!(fixture.ranges().await, ["bytes=12-", "bytes=0-"]);
            publish_body(&fixture, staged);

            // Rejected again from zero: give up, keep the partial.
            let fixture = Fixture::new(reject()).await;
            fixture.partial(&[b'X'; 12], 30, None);
            let error = fixture.stage().await.unwrap_err();
            assert!(matches!(
                error,
                DownloadError::Status(StatusCode::RANGE_NOT_SATISFIABLE)
            ));
            assert_eq!(fixture.ranges().await, ["bytes=12-", "bytes=0-"]);
            assert_eq!(fixture.part_bytes(), [b'X'; 12]);

            // A fresh start that is rejected does not loop either.
            let fixture = Fixture::new(reject()).await;
            assert!(fixture.stage().await.is_err());
            assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        }
    }

    // ---- contradictory 206 responses -----------------------------------

    /// Header contradictions are found before the first byte is written.
    #[tokio::test]
    async fn contradictory_ranges_append_nothing() {
        let cases: Vec<(&str, ResponseTemplate, &str)> = vec![
            ("wrong start", partial(BODY, 16, 23), "answered from 16"),
            (
                "start before the offset",
                partial(BODY, 0, 23),
                "answered from 0",
            ),
            (
                "no Content-Range",
                ResponseTemplate::new(206).set_body_bytes(&BODY[12..]),
                "no usable Content-Range",
            ),
            (
                "unknown total",
                ResponseTemplate::new(206)
                    .insert_header("Content-Range", "bytes 12-23/*")
                    .set_body_bytes(&BODY[12..]),
                "no usable Content-Range",
            ),
            (
                "end before start",
                ResponseTemplate::new(206)
                    .insert_header("Content-Range", "bytes 12-11/24")
                    .set_body_bytes(&BODY[12..]),
                "no usable Content-Range",
            ),
            (
                "end past the total",
                ResponseTemplate::new(206)
                    .insert_header("Content-Range", "bytes 12-24/24")
                    .set_body_bytes(&BODY[12..]),
                "no usable Content-Range",
            ),
        ];
        for (name, response, expected) in cases {
            let fixture = Fixture::new(response).await;
            fixture.partial(&BODY[..12], 24, None);
            let message = protocol_message(fixture.stage().await.unwrap_err());
            assert!(message.contains(expected), "{name}: {message}");
            assert_eq!(fixture.part_bytes(), &BODY[..12], "{name}");
            assert_eq!(fixture.ranges().await, ["bytes=12-"], "{name}");
        }
    }

    /// The total must be the same in every range of one transfer.
    #[tokio::test]
    async fn total_changing_in_mid_transfer_is_an_error() {
        let fixture = Fixture::new(move |request: &Request| match requested_range(request) {
            Some((0, None)) => partial(BODY, 0, 7),
            _ => ResponseTemplate::new(206)
                .insert_header("Content-Type", "audio/mp4")
                .insert_header("Content-Range", "bytes 8-23/30")
                .set_body_bytes(&BODY[8..]),
        })
        .await;
        for identity in [Some(identity()), None] {
            let _ = std::fs::remove_file(&fixture.part);
            let _ = std::fs::remove_file(&fixture.marker);
            let message = protocol_message(
                fixture
                    .stage_as(identity.as_ref(), false)
                    .await
                    .unwrap_err(),
            );
            assert!(message.contains("total size changed"), "{message}");
            assert_eq!(fixture.part_bytes(), &BODY[..8]);
        }
    }

    /// A wrong content type (an error page) is never written.
    #[tokio::test]
    async fn wrong_content_type_is_rejected() {
        let fixture = Fixture::new(
            ResponseTemplate::new(206)
                .insert_header("Content-Type", "text/html")
                .insert_header("Content-Range", "bytes 0-5/6")
                .set_body_bytes(b"<html>".as_slice()),
        )
        .await;
        let error = fixture.stage().await.unwrap_err();
        assert!(
            matches!(error, DownloadError::ContentType { .. }),
            "{error}"
        );
        assert!(!fixture.part.exists());
    }

    // ---- framing: raw HTTP/1.1 responses -------------------------------

    /// A server that answers each connection with the next canned response
    /// and closes it. Returns the base URL.
    async fn raw_server(responses: Vec<Vec<u8>>) -> String {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for response in responses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut seen = Vec::new();
                let mut buffer = [0u8; 2048];
                while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => seen.extend_from_slice(&buffer[..read]),
                    }
                }
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    fn raw(head: &str, body: &[u8]) -> Vec<u8> {
        let mut response = head.replace('\n', "\r\n").into_bytes();
        response.extend_from_slice(b"Connection: close\r\n\r\n");
        response.extend_from_slice(body);
        response
    }

    /// Chunked transfer coding of `chunks`, properly terminated.
    fn chunked(chunks: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for chunk in chunks {
            body.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            body.extend_from_slice(chunk);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");
        body
    }

    async fn stage_raw(
        dir: &Path,
        responses: Vec<Vec<u8>>,
    ) -> (Result<Staged, DownloadError>, PathBuf) {
        let base = raw_server(responses).await;
        let dest = dir.join("Book.cenc");
        let url = format!("{base}/book.mp4");
        let identity = identity();
        let result = stage(&CencTransfer {
            url: &url,
            dest: &dest,
            replace: false,
            progress: None,
            expected_content_type: &["audio/mp4"],
            identity: Some(&identity),
            expiry: &Expiry::unknown(),
        })
        .await;
        (result, dest)
    }

    const HEAD_206: &str = "HTTP/1.1 206 Partial Content\nContent-Type: audio/mp4\n";

    /// `206` without `Content-Length` (chunked): the range alone says how
    /// many bytes belong to it.
    #[tokio::test]
    async fn chunked_ranges_are_counted_against_the_content_range() {
        // Exactly the announced bytes, in two chunks.
        let dir = tempfile::tempdir().unwrap();
        let head = format!("{HEAD_206}Content-Range: bytes 0-23/24\nTransfer-Encoding: chunked\n");
        let body = chunked(&[&BODY[..10], &BODY[10..]]);
        let (result, dest) = stage_raw(dir.path(), vec![raw(&head, &body)]).await;
        assert_eq!(std::fs::read(result.unwrap().path()).unwrap(), BODY);
        assert!(!dest.exists());

        // Too few: the clean end comes early — the prefix is kept.
        let dir = tempfile::tempdir().unwrap();
        let body = chunked(&[&BODY[..10]]);
        let (result, dest) = stage_raw(dir.path(), vec![raw(&head, &body)]).await;
        assert!(matches!(
            result,
            Err(DownloadError::ShortTransfer {
                written: 10,
                expected: 24
            })
        ));
        assert_eq!(std::fs::read(part_path(&dest)).unwrap(), &BODY[..10]);

        // Too many: nothing of that response is kept.
        let dir = tempfile::tempdir().unwrap();
        let body = chunked(&[&BODY[..10], &BODY[10..], b"extra"]);
        let (result, dest) = stage_raw(dir.path(), vec![raw(&head, &body)]).await;
        let message = protocol_message(result.unwrap_err());
        assert!(message.contains("more data than it announced"), "{message}");
        assert_eq!(std::fs::read(part_path(&dest)).unwrap(), b"");

        // Too many on a resume: the partial is cut back to where the
        // response started, so the next run cannot append to its bytes.
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("Book.cenc");
        let part = part_path(&dest);
        std::fs::write(&part, &BODY[..12]).unwrap();
        write_marker(
            &version_marker_path(&part),
            &Marker {
                schema: MARKER_SCHEMA,
                version_tag: "acr:1".into(),
                file_version: Some("1".into()),
                http_total: 24,
                object_version_id: None,
            },
        )
        .unwrap();
        let head = format!("{HEAD_206}Content-Range: bytes 12-23/24\nTransfer-Encoding: chunked\n");
        // The server claims the tail but sends the file from its start.
        let body = chunked(&[&BODY[..6], &BODY[6..]]);
        let (result, _) = stage_raw(dir.path(), vec![raw(&head, &body)]).await;
        let message = protocol_message(result.unwrap_err());
        assert!(message.contains("more data than it announced"), "{message}");
        assert_eq!(std::fs::read(&part).unwrap(), &BODY[..12]);
    }

    /// `206` with `Content-Length`: it must agree with the range, and the
    /// body must deliver it.
    #[tokio::test]
    async fn content_length_must_match_the_range_and_the_body() {
        // Contradiction between the two headers: nothing is written.
        let dir = tempfile::tempdir().unwrap();
        let head = format!("{HEAD_206}Content-Range: bytes 0-23/24\nContent-Length: 20\n");
        let (result, dest) = stage_raw(dir.path(), vec![raw(&head, BODY)]).await;
        let message = protocol_message(result.unwrap_err());
        assert!(message.contains("contradicts"), "{message}");
        assert!(!part_path(&dest).exists());

        // Matching headers, but the connection closes after 5 bytes.
        let dir = tempfile::tempdir().unwrap();
        let head = format!("{HEAD_206}Content-Range: bytes 0-23/24\nContent-Length: 24\n");
        let (result, dest) = stage_raw(dir.path(), vec![raw(&head, &BODY[..5])]).await;
        assert!(matches!(result, Err(DownloadError::Http(_))), "{result:?}");
        assert_eq!(std::fs::read(part_path(&dest)).unwrap(), &BODY[..5]);

        // … and the next run continues from there.
        let tail = format!("{HEAD_206}Content-Range: bytes 5-23/24\nContent-Length: 19\n");
        let (result, _) = stage_raw(dir.path(), vec![raw(&tail, &BODY[5..])]).await;
        assert_eq!(std::fs::read(result.unwrap().path()).unwrap(), BODY);
    }

    /// A `200` without a length that closes after 5 bytes looks exactly
    /// like a complete 5-byte file. It is refused before any file changes
    /// — on a fresh start and on a resume.
    #[tokio::test]
    async fn lengthless_full_response_changes_nothing() {
        let head = "HTTP/1.1 200 OK\nContent-Type: audio/mp4\n";

        let dir = tempfile::tempdir().unwrap();
        let (result, dest) = stage_raw(dir.path(), vec![raw(head, &BODY[..5])]).await;
        let message = protocol_message(result.unwrap_err());
        assert!(message.contains("without a Content-Length"), "{message}");
        assert!(!part_path(&dest).exists());
        assert!(!dest.exists());

        // Resume: partial, marker and destination all survive.
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("Book.cenc");
        let part = part_path(&dest);
        let marker = version_marker_path(&part);
        std::fs::write(&dest, b"old destination").unwrap();
        std::fs::write(&part, &BODY[..12]).unwrap();
        std::fs::write(
            &marker,
            r#"{"schema":1,"version_tag":"acr:1","file_version":"1","http_total":24}"#,
        )
        .unwrap();
        let before = std::fs::read(&marker).unwrap();
        // First connection: the probe for the existing destination.
        let probe = format!("{HEAD_206}Content-Range: bytes 0-0/24\nContent-Length: 1\n");
        let (result, _) = stage_raw(
            dir.path(),
            vec![raw(&probe, &BODY[..1]), raw(head, &BODY[..5])],
        )
        .await;
        assert!(matches!(result, Err(DownloadError::Protocol(_))));
        assert_eq!(std::fs::read(&dest).unwrap(), b"old destination");
        assert_eq!(std::fs::read(&part).unwrap(), &BODY[..12]);
        assert_eq!(std::fs::read(&marker).unwrap(), before);
    }

    // ---- the last byte --------------------------------------------------

    /// An HTTP/2 stream can deliver every announced byte and fail
    /// afterwards. The last byte of the file is only written after a clean
    /// end, so the partial stays below the total and resumable.
    #[tokio::test]
    async fn stream_error_after_the_full_body_withholds_the_last_byte() {
        use http_body_util::StreamBody;
        use hyper::body::Frame;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(|_request| async {
                // All announced bytes first, the failure a moment later —
                // so the data frame is on the wire before the reset.
                let frames = futures::stream::unfold(0u8, |step| async move {
                    match step {
                        0 => Some((Ok(Frame::data(bytes::Bytes::from_static(BODY))), 1)),
                        1 => {
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                            Some((Err(std::io::Error::other("stream reset")), 2))
                        }
                        _ => None,
                    }
                });
                hyper::Response::builder()
                    .status(206)
                    .header("Content-Type", "audio/mp4")
                    .header("Content-Range", "bytes 0-23/24")
                    .header("Content-Length", "24")
                    .body(StreamBody::new(frames))
            });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
                .await;
        });

        let response = reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .unwrap()
            .get(format!("http://{addr}/book.mp4"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.version(), reqwest::Version::HTTP_2);

        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("Book.cenc.part");
        let mut file = tokio::fs::File::create(&part).await.unwrap();
        let result = write_body(response, &mut file, 0, 24, 24, None).await;
        drop(file);
        assert!(matches!(result, Err(DownloadError::Http(_))), "{result:?}");
        assert_eq!(std::fs::read(&part).unwrap(), &BODY[..23]);
    }

    /// The rule only concerns the file's last byte: a range that ends
    /// earlier is written out completely.
    #[tokio::test]
    async fn only_the_final_range_withholds_a_byte() {
        let fixture = Fixture::new(move |request: &Request| match requested_range(request) {
            Some((0, None)) => partial(BODY, 0, 7),
            _ => ResponseTemplate::new(503),
        })
        .await;
        assert!(fixture.stage().await.is_err());
        assert_eq!(fixture.part_bytes(), &BODY[..8]);
    }

    // ---- deadlines ------------------------------------------------------

    /// The deadline is checked before every request: when it passes
    /// between two ranges the transfer stops and keeps its partial.
    #[tokio::test]
    async fn deadline_reached_between_two_ranges() {
        const T: i64 = 1_800_000_000_000;
        let fixture = Fixture::new(Cdn::new(BODY).cuts(&[8])).await;
        let token = super::super::expiry::token_segment(&serde_json::json!({ "exp": T }));
        let url = format!("{}/{token}/book.mp4", fixture.server.uri());

        // The clock reaches `exp` exactly after the first check.
        let now = Arc::new(AtomicI64::new(T - 1));
        let clock = Arc::clone(&now);
        let expiry = Expiry::with_clock(Some("3000-01-01T00:00:00Z"), move || {
            clock.fetch_add(1, Ordering::SeqCst)
        });
        let identity = identity();
        let error = stage(&CencTransfer {
            url: &url,
            dest: &fixture.dest,
            replace: false,
            progress: None,
            expected_content_type: &["audio/mp4"],
            identity: Some(&identity),
            expiry: &expiry,
        })
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            DownloadError::Expired(super::super::expiry::Expired::Url(T))
        ));
        assert!(!error.to_string().contains(&token));
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        assert_eq!(fixture.part_bytes(), &BODY[..8]);
        assert_eq!(fixture.marker().http_total, 24);
    }

    // ---- switching to a transfer from zero ------------------------------

    /// The order of the switch: old marker gone, partial emptied, new
    /// marker written — then data.
    #[tokio::test]
    async fn begin_from_zero_orders_its_steps() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("Book.cenc.part");
        let marker_path = dir.path().join("Book.cenc.part.ver");
        std::fs::write(&part, b"old bytes").unwrap();
        std::fs::write(&marker_path, "acr:0").unwrap();
        let fresh = Marker {
            schema: MARKER_SCHEMA,
            version_tag: "acr:1".into(),
            file_version: None,
            http_total: 24,
            object_version_id: None,
        };
        let file = begin_from_zero(&part, &marker_path, Some(&fresh))
            .await
            .unwrap();
        drop(file);
        assert_eq!(std::fs::read(&part).unwrap(), b"");
        assert_eq!(read_marker(&marker_path), StoredMarker::Json(fresh.clone()));

        // Without an identity no marker is left behind.
        std::fs::write(&part, b"old bytes").unwrap();
        drop(begin_from_zero(&part, &marker_path, None).await.unwrap());
        assert!(!marker_path.exists());
        assert_eq!(std::fs::read(&part).unwrap(), b"");

        // A marker that is already gone is no error.
        drop(
            begin_from_zero(&part, &marker_path, Some(&fresh))
                .await
                .unwrap(),
        );
    }

    /// Each step's failure stops the switch where it is.
    #[cfg(unix)]
    #[tokio::test]
    async fn begin_from_zero_stops_at_the_first_failure() {
        use std::os::unix::fs::PermissionsExt as _;

        let fresh = Marker {
            schema: MARKER_SCHEMA,
            version_tag: "acr:1".into(),
            file_version: None,
            http_total: 24,
            object_version_id: None,
        };

        // Removing the old marker fails (it is a non-empty directory):
        // the partial is not touched.
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("Book.cenc.part");
        let marker_path = dir.path().join("Book.cenc.part.ver");
        std::fs::write(&part, b"old bytes").unwrap();
        std::fs::create_dir(&marker_path).unwrap();
        std::fs::write(marker_path.join("x"), b"").unwrap();
        assert!(
            begin_from_zero(&part, &marker_path, Some(&fresh))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&part).unwrap(), b"old bytes");

        // Emptying the partial fails (it is a directory): the old marker
        // is gone already, no new one is written.
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("Book.cenc.part");
        let marker_path = dir.path().join("Book.cenc.part.ver");
        std::fs::create_dir(&part).unwrap();
        std::fs::write(&marker_path, "acr:0").unwrap();
        assert!(
            begin_from_zero(&part, &marker_path, Some(&fresh))
                .await
                .is_err()
        );
        assert!(!marker_path.exists());

        // Writing the new marker fails (read-only directory): the partial
        // is empty and has no marker — the next run starts from zero.
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("Book.cenc.part");
        let marker_path = dir.path().join("Book.cenc.part.ver");
        std::fs::write(&part, b"old bytes").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let writable = std::fs::File::create(dir.path().join("probe")).is_ok();
        let result = begin_from_zero(&part, &marker_path, Some(&fresh)).await;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        if !writable {
            assert!(result.is_err());
            assert_eq!(std::fs::read(&part).unwrap(), b"");
            assert!(!marker_path.exists());
        }
    }

    /// A crash between the steps of the switch — whatever is left on disk,
    /// the next run starts from zero and ends with the right file.
    #[tokio::test]
    async fn interrupted_switch_recovers() {
        // After step 1 (old marker removed): old bytes without a marker.
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        std::fs::write(&fixture.part, b"old bytes").unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        publish_body(&fixture, staged);

        // After step 2 (partial emptied): an empty partial, no marker.
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        std::fs::write(&fixture.part, b"").unwrap();
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        publish_body(&fixture, staged);

        // After step 3 (new marker written): an empty partial with marker.
        let fixture = Fixture::new(Cdn::new(BODY)).await;
        fixture.partial(b"", 24, None);
        let staged = fixture.stage().await.unwrap();
        assert_eq!(fixture.ranges().await, ["bytes=0-"]);
        publish_body(&fixture, staged);
    }

    // ---- the destination lock -------------------------------------------

    #[tokio::test]
    async fn lock_excludes_a_second_holder_and_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let dest = sub.join("Book.cenc");
        // Another spelling of the same, not yet existing destination.
        let alias = dir.path().join("sub/../sub/./Book.cenc");

        let outer: Result<(), DownloadError> = with_target_lock(&locks, &dest, || async {
            let inner: Result<(), DownloadError> =
                with_target_lock(&locks, &alias, || async { Ok(()) }).await;
            assert!(matches!(inner, Err(DownloadError::Busy(path)) if path == alias));
            // Another destination is independent.
            let other: Result<(), DownloadError> =
                with_target_lock(&locks, &sub.join("Other.cenc"), || async { Ok(()) }).await;
            other.unwrap();
            Ok(())
        })
        .await;
        outer.unwrap();

        // Released after a normal end — and after a failed one. The lock
        // file stays and is simply taken again.
        let failed: Result<(), DownloadError> =
            with_target_lock(&locks, &dest, || async { Err(protocol("boom")) }).await;
        assert!(failed.is_err());
        let again: Result<(), DownloadError> =
            with_target_lock(&locks, &alias, || async { Ok(()) }).await;
        again.unwrap();

        let files: Vec<String> = std::fs::read_dir(&locks)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(
            files
                .iter()
                .all(|name| name.ends_with(".lock") && name.len() == 69)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&locks).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    /// The lock is the operating system's: it is held against another
    /// process and gone when that process ends — also when it is killed.
    #[cfg(unix)]
    #[tokio::test]
    async fn lock_of_another_process_ends_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let dest = dir.path().join("Book.cenc");
        std::fs::create_dir(&locks).unwrap();
        let lock_file = locks.join(format!("{}.lock", target_lock_name(&dest).unwrap()));

        // `flock(1)` takes the same advisory lock on the same file. `-o`
        // keeps the descriptor out of its child, so the lock lives and dies
        // with the `flock` process alone; the child (`cat`) just blocks on
        // our pipe and ends when we drop it.
        let Ok(mut holder) = std::process::Command::new("flock")
            .arg("-o")
            .arg(&lock_file)
            .arg("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
        else {
            return; // no flock(1) on this machine
        };
        let mut busy = false;
        for _ in 0..300 {
            let attempt: Result<(), DownloadError> =
                with_target_lock(&locks, &dest, || async { Ok(()) }).await;
            if matches!(attempt, Err(DownloadError::Busy(_))) {
                busy = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(busy, "the other process never held the lock");

        // Killed, not asked to finish: the lock must go with the process.
        holder.kill().unwrap();
        holder.wait().unwrap();
        drop(holder);
        let mut free = false;
        for _ in 0..200 {
            let attempt: Result<(), DownloadError> =
                with_target_lock(&locks, &dest, || async { Ok(()) }).await;
            if attempt.is_ok() {
                free = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(free, "the lock was not released with its holder");
    }

    #[test]
    fn content_range_parsing() {
        let range = |start, end, total| Some(ContentRange { start, end, total });
        assert_eq!(parse_content_range("bytes 0-7/24"), range(0, 7, 24));
        assert_eq!(parse_content_range("bytes 23-23/24"), range(23, 23, 24));
        assert_eq!(parse_content_range(" bytes  8-19/24 "), range(8, 19, 24));
        assert_eq!(
            parse_content_range("bytes 0-18446744073709551614/18446744073709551615"),
            range(0, u64::MAX - 1, u64::MAX)
        );
        for bad in [
            "",
            "bytes",
            "bytes 0-7",
            "bytes 0-7/*",
            "bytes */24",
            "bytes 8-7/24",
            "bytes 0-24/24",
            "bytes 0-23/0",
            "bytes -7/24",
            "bytes 0-/24",
            "bytes +0-7/24",
            "bytes 0-7/24x",
            "bytes 0-18446744073709551616/18446744073709551617",
            "items 0-7/24",
            "bytes0-7/24",
            "bytesx 0-7/24",
        ] {
            assert_eq!(parse_content_range(bad), None, "{bad:?}");
        }
        assert_eq!(range(8, 19, 24).unwrap().len(), 12);
        assert_eq!(range(0, u64::MAX - 1, u64::MAX).unwrap().len(), u64::MAX);
    }

    #[test]
    fn marker_formats() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Book.cenc.part.ver");
        assert_eq!(read_marker(&path), StoredMarker::Unusable);

        let marker = Marker {
            schema: MARKER_SCHEMA,
            version_tag: "acr:1".into(),
            file_version: Some("1".into()),
            http_total: 24,
            object_version_id: Some("v1".into()),
        };
        write_marker(&path, &marker).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            r#"{"schema":1,"version_tag":"acr:1","file_version":"1","http_total":24,"object_version_id":"v1"}"#
        );
        assert_eq!(read_marker(&path), StoredMarker::Json(marker));

        // Optional fields may be absent.
        std::fs::write(
            &path,
            r#"{"schema":1,"version_tag":"acr:1","http_total":24}"#,
        )
        .unwrap();
        let StoredMarker::Json(sparse) = read_marker(&path) else {
            panic!("expected a JSON marker");
        };
        assert_eq!(
            (sparse.file_version, sparse.object_version_id),
            (None, None)
        );

        // The earlier plain-text marker.
        std::fs::write(&path, "acr:1").unwrap();
        assert_eq!(read_marker(&path), StoredMarker::Legacy("acr:1".into()));

        for unusable in [
            "",
            "{",
            r#"{"schema":2,"version_tag":"acr:1","http_total":24}"#,
            r#"{"schema":1,"version_tag":"acr:1","http_total":0}"#,
            r#"{"schema":1,"version_tag":"acr:1"}"#,
            r#"{"schema":1,"http_total":24}"#,
            r#"{"schema":1,"version_tag":7,"http_total":24}"#,
        ] {
            std::fs::write(&path, unusable).unwrap();
            assert_eq!(read_marker(&path), StoredMarker::Unusable, "{unusable}");
        }
    }

    #[test]
    fn marker_identity() {
        let marker = Marker {
            schema: MARKER_SCHEMA,
            version_tag: "acr:1".into(),
            file_version: Some("1".into()),
            http_total: 24,
            object_version_id: None,
        };
        let identity = |tag: &str, file_version: Option<&str>| ContentIdentity {
            version_tag: tag.into(),
            file_version: file_version.map(str::to_owned),
        };
        assert!(marker.belongs_to(&identity("acr:1", Some("1"))));
        assert!(!marker.belongs_to(&identity("acr:2", Some("1"))));
        assert!(!marker.belongs_to(&identity("acr:1", Some("2"))));
        // Present on one side only is a change, too.
        assert!(!marker.belongs_to(&identity("acr:1", None)));
        let bare = Marker {
            file_version: None,
            ..marker
        };
        assert!(bare.belongs_to(&identity("acr:1", None)));
        assert!(!bare.belongs_to(&identity("acr:1", Some("1"))));
    }

    #[test]
    fn lock_names_ignore_the_spelling_of_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let plain = target_lock_name(&sub.join("Book.cenc")).unwrap();
        let dotted = target_lock_name(&sub.join(".").join("Book.cenc")).unwrap();
        let parent = target_lock_name(&dir.path().join("sub/../sub/Book.cenc")).unwrap();
        assert_eq!(plain, dotted);
        assert_eq!(plain, parent);
        assert_eq!(plain.len(), 64);
        assert_ne!(plain, target_lock_name(&sub.join("Other.cenc")).unwrap());
    }
}
