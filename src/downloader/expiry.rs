//! Deadline checks for a Widevine download (issue #150).
//!
//! Two clocks limit a grant: the license's own `expiration_date`, and the
//! signed URLs. A Widevine URL carries its signature as a JWT inside one
//! **path segment** (`<36-char prefix>.<header>.<payload>.<signature>`); the
//! payload's `exp` (and `nbf`) are Unix **milliseconds**. The MPD URL and
//! the media URL are signed separately, so each request checks its own URL.
//!
//! The claims are read locally for this check only — nothing here verifies
//! the signature or decides access; the server does. A missing or unreadable
//! claim means "unknown", never "expired".

use std::sync::Arc;

use base64::Engine as _;
use time::OffsetDateTime;

/// A deadline that has been reached. The message names the cause and the
/// time, never the URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Expired {
    /// `content_license.expiration_date` has passed.
    #[error("the license expired at {} — request the title again", format_utc(*.0))]
    License(i64),
    /// The signed URL's `exp` has passed.
    #[error(
        "the signed download URL expired at {} — run the download again for a fresh one",
        format_utc(*.0)
    )]
    Url(i64),
}

/// The time claims of a signed URL, in Unix milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UrlClaims {
    /// Expiry (`exp`).
    pub exp: Option<i64>,
    /// Not-before (`nbf`).
    pub nbf: Option<i64>,
}

/// Checks requests against the license expiry and each URL's own expiry.
#[derive(Clone)]
pub struct Expiry {
    license_expires_ms: Option<i64>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl std::fmt::Debug for Expiry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Expiry")
            .field("license_expires_ms", &self.license_expires_ms)
            .finish_non_exhaustive()
    }
}

impl Expiry {
    /// A check against the system clock. `license_expiration` is the grant's
    /// `expiration_date` (RFC 3339); absent or unparseable means unknown.
    pub fn new(license_expiration: Option<&str>) -> Self {
        Self::with_clock(license_expiration, || {
            let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
            i64::try_from(nanos / 1_000_000).unwrap_or(i64::MAX)
        })
    }

    /// [`Expiry::new`] with an explicit clock (Unix milliseconds).
    pub fn with_clock(
        license_expiration: Option<&str>,
        clock: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Self {
        Self {
            license_expires_ms: license_expiration.and_then(parse_rfc3339_ms),
            clock: Arc::new(clock),
        }
    }

    /// No deadline known at all (non-Widevine callers, tests).
    pub fn unknown() -> Self {
        Self::new(None)
    }

    /// Fails when the license or `url` has reached its deadline — the
    /// earlier one is reported. Call before every request to `url`.
    pub fn check(&self, url: &str) -> Result<(), Expired> {
        let now = (self.clock)();
        let claims = url_claims(url);
        if let Some(nbf) = claims.nbf
            && nbf > now
        {
            // The server decides; a local clock that runs behind is the
            // likely cause and worth a hint when the request then fails.
            tracing::warn!(
                "the signed URL is not valid yet according to the local clock — \
                 if the request fails, check the system time"
            );
        }
        let license = self.license_expires_ms.map(Expired::License);
        let url = claims.exp.map(Expired::Url);
        let mut reached: Vec<Expired> = [license, url]
            .into_iter()
            .flatten()
            .filter(|deadline| deadline.at() <= now)
            .collect();
        reached.sort_by_key(Expired::at);
        match reached.into_iter().next() {
            Some(deadline) => Err(deadline),
            None => Ok(()),
        }
    }
}

impl Expired {
    fn at(&self) -> i64 {
        match self {
            Self::License(at) | Self::Url(at) => *at,
        }
    }
}

/// Reads `exp`/`nbf` from the JWT embedded in a path segment of `url`.
/// Empty claims when there is none or it cannot be read.
pub fn url_claims(url: &str) -> UrlClaims {
    let Ok(parsed) = url::Url::parse(url) else {
        return UrlClaims::default();
    };
    let Some(segments) = parsed.path_segments() else {
        return UrlClaims::default();
    };
    for segment in segments {
        // `<prefix>.<header>.<payload>.<signature>` — or a bare JWT: the
        // payload is the second-to-last dot part either way.
        let parts: Vec<&str> = segment.split('.').collect();
        if parts.len() < 3 {
            continue;
        }
        let payload = parts[parts.len() - 2];
        let Ok(bytes) =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('='))
        else {
            continue;
        };
        let Ok(serde_json::Value::Object(claims)) = serde_json::from_slice(&bytes) else {
            continue;
        };
        let claim = |name: &str| claims.get(name).and_then(claim_ms);
        let found = UrlClaims {
            exp: claim("exp"),
            nbf: claim("nbf"),
        };
        if found != UrlClaims::default() {
            return found;
        }
    }
    UrlClaims::default()
}

/// A numeric time claim as Unix milliseconds. Integral values only.
fn claim_ms(value: &serde_json::Value) -> Option<i64> {
    value.as_i64().filter(|ms| *ms > 0)
}

fn parse_rfc3339_ms(value: &str) -> Option<i64> {
    let parsed =
        OffsetDateTime::parse(value.trim(), &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
}

fn format_utc(unix_ms: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(unix_ms) * 1_000_000)
        .ok()
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| format!("{unix_ms} ms"))
}

/// Test helper: a signed-URL path segment of the observed shape (36-char
/// prefix + JWT) with the given payload JSON.
#[cfg(test)]
pub(crate) fn token_segment(payload: &serde_json::Value) -> String {
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    format!(
        "{}.{}.{}.{}",
        "a".repeat(36),
        encode(br#"{"alg":"x"}"#),
        encode(payload.to_string().as_bytes()),
        encode(b"signature")
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    const T: i64 = 1_800_000_000_000; // 2027-01-15T08:00:00Z

    fn url(payload: serde_json::Value) -> String {
        format!(
            "https://cdn.example/{}/book/1/cenc/g1/book.mp4?sidx=1",
            token_segment(&payload)
        )
    }

    fn at(now: i64, license: Option<&str>) -> Expiry {
        Expiry::with_clock(license, move || now)
    }

    #[test]
    fn reads_claims_from_the_path_token() {
        let claims = url_claims(&url(serde_json::json!({"exp": T, "nbf": T - 5, "x": "y"})));
        assert_eq!(
            claims,
            UrlClaims {
                exp: Some(T),
                nbf: Some(T - 5)
            }
        );
        // A bare three-part JWT segment works the same.
        let bare = token_segment(&serde_json::json!({"exp": T}));
        let bare = bare.split_once('.').unwrap().1;
        assert_eq!(
            url_claims(&format!("https://cdn.example/{bare}/x.mpd")).exp,
            Some(T)
        );
    }

    #[test]
    fn missing_or_broken_claims_are_unknown() {
        for unreadable in [
            "https://cdn.example/plain/path/book.mp4".to_owned(),
            "https://cdn.example/a.b.c/book.mp4".to_owned(),
            "not a url".to_owned(),
            url(serde_json::json!({"exp": "soon"})),
            url(serde_json::json!({"exp": 1.5})),
            url(serde_json::json!({"exp": -1})),
            url(serde_json::json!({"other": 1})),
            url(serde_json::json!([1, 2])),
        ] {
            assert_eq!(
                url_claims(&unreadable),
                UrlClaims::default(),
                "{unreadable}"
            );
            assert_eq!(at(i64::MAX, None).check(&unreadable), Ok(()));
        }
    }

    #[test]
    fn url_expiry_with_a_valid_license() {
        let media = url(serde_json::json!({"exp": T}));
        let license = Some("3000-01-01T00:00:00Z");
        assert_eq!(at(T - 1, license).check(&media), Ok(()));
        // The boundary counts as expired.
        assert_eq!(at(T, license).check(&media), Err(Expired::Url(T)));
        assert_eq!(at(T + 1, license).check(&media), Err(Expired::Url(T)));
        let message = Expired::Url(T).to_string();
        assert!(message.contains("2027-01-15T08:00:00Z"), "{message}");
        assert!(!message.contains("cdn.example"), "{message}");
    }

    #[test]
    fn license_expiry_with_a_valid_url() {
        let media = url(serde_json::json!({"exp": T + 10_000}));
        let license = Some("2027-01-15T08:00:00Z"); // == T
        assert_eq!(at(T - 1, license).check(&media), Ok(()));
        assert_eq!(at(T, license).check(&media), Err(Expired::License(T)));
        // Both reached: the earlier deadline is the one reported.
        assert_eq!(
            at(T + 20_000, license).check(&media),
            Err(Expired::License(T))
        );
        // Unparseable license dates are unknown.
        assert_eq!(at(T + 1, Some("someday")).check(&media), Ok(()));
    }

    #[test]
    fn each_url_has_its_own_deadline() {
        let mpd = url(serde_json::json!({"exp": T}));
        let media = url(serde_json::json!({"exp": T + 60_000}));
        let expiry = at(T + 1, None);
        assert_eq!(expiry.check(&mpd), Err(Expired::Url(T)));
        assert_eq!(expiry.check(&media), Ok(()));
    }

    #[test]
    fn future_nbf_leaves_the_decision_to_the_server() {
        let media = url(serde_json::json!({"exp": T + 60_000, "nbf": T + 500}));
        assert_eq!(at(T, None).check(&media), Ok(()));
    }

    #[test]
    fn the_clock_is_read_at_every_check() {
        let now = Arc::new(AtomicI64::new(T - 1));
        let clock = Arc::clone(&now);
        let expiry = Expiry::with_clock(None, move || clock.load(Ordering::SeqCst));
        let media = url(serde_json::json!({"exp": T}));
        assert_eq!(expiry.check(&media), Ok(()));
        now.store(T, Ordering::SeqCst);
        assert_eq!(expiry.check(&media), Err(Expired::Url(T)));
    }
}
