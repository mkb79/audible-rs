//! HLS walk for the FairPlay download path: from the grant's HLS master URL to
//! the single encrypted MP4 and the title's content id.
//!
//! Every request stays on the signed host (scheme, host and each redirect are
//! checked), every response is size-bounded, and the signed token — a path
//! segment of the URL — is stripped from every error.

use anyhow::{Result, anyhow, bail};
use reqwest::Url;

use crate::downloader::expiry::Expiry;

/// Largest playlist we will read, in bytes.
const MAX_PLAYLIST: u64 = 1024 * 1024;

/// The media the HLS walk resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FairPlayStream {
    /// The title's content id — the `skd://` key URI without its scheme.
    pub(crate) content_id: String,
    /// The encrypted fMP4 resource, on the signed host.
    pub(crate) mp4_url: String,
}

/// Walks the HLS master at `master_url` to the VOD media playlist and returns
/// its single content id and MP4 resource. `expiry` guards each request.
pub(crate) async fn walk(master_url: &str, expiry: &Expiry) -> Result<FairPlayStream> {
    let host = host_of(master_url)?;
    let (text, effective) = fetch_playlist(master_url, &host, expiry).await?;
    let (text, base) = if is_media_playlist(&text) {
        (text, effective)
    } else {
        let pointer = pointer_media_uri(&text, &effective)
            .ok_or_else(|| anyhow!("the Download playlist is not a media playlist"))?;
        same_host(&pointer, &host)?;
        fetch_playlist(&pointer, &host, expiry).await?
    };
    parse_media(&text, &base, &host)
}

/// The https host of `url`, or an error if it is not https.
fn host_of(url: &str) -> Result<String> {
    let parsed = Url::parse(url).map_err(|_| anyhow!("the license response is not a valid URL"))?;
    if parsed.scheme() != "https" {
        bail!("the license response is not HTTPS");
    }
    parsed
        .host_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("the license response URL has no host"))
}

/// Requires `url` to stay on the signed `host` over https; returns the parsed
/// URL. The URL itself never reaches the error (it is signed).
fn same_host(url: &str, host: &str) -> Result<Url> {
    let parsed = Url::parse(url).map_err(|_| anyhow!("a playlist URL is not valid"))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some(host) {
        bail!("a playlist URL left the signed host");
    }
    Ok(parsed)
}

/// Fetches a playlist (bounded, uncompressed, player UA), re-checks the host
/// after any redirect, and returns its text with the effective URL (the base
/// for resolving relative resources).
async fn fetch_playlist(url: &str, host: &str, expiry: &Expiry) -> Result<(String, Url)> {
    same_host(url, host)?;
    expiry.check(url)?;
    // `content_request` sets the player UA and the no-compression client; the
    // signed token is a path segment, so strip the URL from every error.
    let mut response = crate::downloader::content_request(url)
        .map_err(reqwest::Error::without_url)?
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(reqwest::Error::without_url)?
        .error_for_status()
        .map_err(reqwest::Error::without_url)?;
    let effective = response.url().clone();
    if effective.scheme() != "https" || effective.host_str() != Some(host) {
        bail!("a playlist redirect left the signed host");
    }
    let mut body = Vec::new();
    while (body.len() as u64) <= MAX_PLAYLIST {
        match response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            Some(chunk) => body.extend_from_slice(&chunk),
            None => break,
        }
    }
    if body.len() as u64 > MAX_PLAYLIST {
        bail!("the playlist is too large");
    }
    if !body.starts_with(b"#EXTM3U") {
        bail!("not an HLS playlist");
    }
    let text = String::from_utf8(body).map_err(|_| anyhow!("the playlist is not valid UTF-8"))?;
    Ok((text, effective))
}

/// Whether `text` is a media playlist (it carries an `#EXT-X-MAP`).
fn is_media_playlist(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().starts_with("#EXT-X-MAP:"))
}

/// A master/pointer playlist that holds exactly one media URI → that URI
/// resolved against `base`. `None` otherwise.
fn pointer_media_uri(text: &str, base: &Url) -> Option<String> {
    let uris: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    match uris.as_slice() {
        [only] => base.join(only).ok().map(|url| url.to_string()),
        _ => None,
    }
}

/// Parses a VOD media playlist: exactly one `#EXT-X-MAP` (the MP4), a single
/// `skd://` content id across its `#EXT-X-KEY` lines, and an `#EXT-X-ENDLIST`.
fn parse_media(text: &str, base: &Url, host: &str) -> Result<FairPlayStream> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.first() != Some(&"#EXTM3U") {
        bail!("invalid media playlist");
    }
    let maps: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.starts_with("#EXT-X-MAP:"))
        .collect();
    let keys: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.starts_with("#EXT-X-KEY:"))
        .collect();
    if maps.len() != 1 || keys.is_empty() || !lines.contains(&"#EXT-X-ENDLIST") {
        bail!("expected a VOD media playlist with one MAP");
    }

    let mut ids = std::collections::BTreeSet::new();
    for key in &keys {
        let uri = attr(key, "URI").unwrap_or_default();
        let id = uri
            .strip_prefix("skd://")
            .ok_or_else(|| anyhow!("unexpected media key URI"))?;
        ids.insert(id.to_owned());
    }
    if ids.len() != 1 {
        bail!("expected one FairPlay content id, got {}", ids.len());
    }
    let content_id = ids.into_iter().next().expect("one id");

    let mut map_uri = attr(maps[0], "URI").ok_or_else(|| anyhow!("missing MAP URI"))?;
    // Resolve an `#EXT-X-DEFINE` substitution (`{$name}`).
    if let Some(name) = map_uri
        .strip_prefix("{$")
        .and_then(|rest| rest.strip_suffix('}'))
        && let Some(value) = definition(&lines, name)
    {
        map_uri = value;
    }
    let mp4 = base
        .join(&map_uri)
        .map_err(|_| anyhow!("the MAP URI is not valid"))?;
    if mp4.scheme() != "https" || mp4.host_str() != Some(host) {
        bail!("the MAP resource left the signed host");
    }
    if !mp4.path().ends_with(".mp4") {
        bail!("the MAP resource is not an MP4");
    }
    Ok(FairPlayStream {
        content_id,
        mp4_url: mp4.to_string(),
    })
}

/// The value of attribute `key` in an HLS tag line such as
/// `#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://id",KEYFORMAT="…"`. A quoted value
/// (which may contain commas) is returned without its quotes.
fn attr(line: &str, key: &str) -> Option<String> {
    let fields = line.split_once(':')?.1;
    let bytes = fields.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let name_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b',' {
            // An attribute without a value — skip it.
            i += usize::from(i < bytes.len());
            continue;
        }
        let name = &fields[name_start..i];
        i += 1; // past '='
        let value = if bytes.get(i) == Some(&b'"') {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let value = &fields[start..i];
            i += usize::from(i < bytes.len()); // past closing quote
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            value
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            &fields[start..i]
        };
        if name == key {
            return Some(value.to_owned());
        }
        i += usize::from(i < bytes.len() && bytes[i] == b','); // past ','
    }
    None
}

/// The `VALUE` of an `#EXT-X-DEFINE:NAME=…,VALUE=…` whose `NAME` matches.
fn definition(lines: &[&str], name: &str) -> Option<String> {
    lines
        .iter()
        .filter(|line| line.starts_with("#EXT-X-DEFINE:"))
        .find_map(|line| {
            (attr(line, "NAME").as_deref() == Some(name)).then(|| attr(line, "VALUE"))?
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://cdn.example.com/a/b/stream.m3u8").unwrap()
    }

    #[test]
    fn attr_reads_quoted_and_bare_values() {
        let line = r#"#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://the,id",KEYFORMAT="com.apple.streamingkeydelivery""#;
        assert_eq!(attr(line, "METHOD").as_deref(), Some("SAMPLE-AES"));
        // A quoted value keeps its internal comma.
        assert_eq!(attr(line, "URI").as_deref(), Some("skd://the,id"));
        assert_eq!(
            attr(line, "KEYFORMAT").as_deref(),
            Some("com.apple.streamingkeydelivery")
        );
        assert_eq!(attr(line, "MISSING"), None);
    }

    #[test]
    fn is_media_playlist_needs_a_map() {
        assert!(is_media_playlist("#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n"));
        assert!(!is_media_playlist(
            "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nmedia.m3u8\n"
        ));
    }

    #[test]
    fn pointer_resolves_a_single_media_uri() {
        let master = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nmedia.m3u8\n";
        assert_eq!(
            pointer_media_uri(master, &base()).as_deref(),
            Some("https://cdn.example.com/a/b/media.m3u8")
        );
        // More than one media URI is not a simple pointer.
        let two = "#EXTM3U\nmedia1.m3u8\nmedia2.m3u8\n";
        assert_eq!(pointer_media_uri(two, &base()), None);
    }

    #[test]
    fn parse_media_extracts_the_id_and_mp4() {
        let text = concat!(
            "#EXTM3U\n",
            "#EXT-X-MAP:URI=\"init.mp4\"\n",
            "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://ABC123\",KEYFORMAT=\"com.apple.streamingkeydelivery\"\n",
            "#EXTINF:6.0,\n",
            "seg0.m4s\n",
            "#EXT-X-ENDLIST\n",
        );
        let stream = parse_media(text, &base(), "cdn.example.com").unwrap();
        assert_eq!(stream.content_id, "ABC123");
        assert_eq!(stream.mp4_url, "https://cdn.example.com/a/b/init.mp4");
    }

    #[test]
    fn parse_media_resolves_an_ext_x_define() {
        let text = concat!(
            "#EXTM3U\n",
            "#EXT-X-DEFINE:NAME=\"path\",VALUE=\"map/init.mp4\"\n",
            "#EXT-X-MAP:URI=\"{$path}\"\n",
            "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://ID\"\n",
            "#EXT-X-ENDLIST\n",
        );
        let stream = parse_media(text, &base(), "cdn.example.com").unwrap();
        assert_eq!(stream.mp4_url, "https://cdn.example.com/a/b/map/init.mp4");
    }

    #[test]
    fn parse_media_rejects_two_content_ids() {
        let text = concat!(
            "#EXTM3U\n",
            "#EXT-X-MAP:URI=\"init.mp4\"\n",
            "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://ONE\"\n",
            "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://TWO\"\n",
            "#EXT-X-ENDLIST\n",
        );
        let error = parse_media(text, &base(), "cdn.example.com").unwrap_err();
        assert!(
            error.to_string().contains("one FairPlay content id"),
            "{error}"
        );
    }

    #[test]
    fn parse_media_rejects_a_foreign_map_host() {
        let text = concat!(
            "#EXTM3U\n",
            "#EXT-X-MAP:URI=\"https://evil.example.net/init.mp4\"\n",
            "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://ID\"\n",
            "#EXT-X-ENDLIST\n",
        );
        let error = parse_media(text, &base(), "cdn.example.com").unwrap_err();
        assert!(
            error.to_string().contains("left the signed host"),
            "{error}"
        );
    }

    #[test]
    fn host_of_requires_https() {
        assert_eq!(
            host_of("https://cdn.example.com/x").unwrap(),
            "cdn.example.com"
        );
        assert!(host_of("http://cdn.example.com/x").is_err());
        assert!(host_of("not a url").is_err());
    }

    #[test]
    fn same_host_rejects_foreign_or_plain_http() {
        assert!(same_host("https://cdn.example.com/y", "cdn.example.com").is_ok());
        assert!(same_host("https://evil.example.net/y", "cdn.example.com").is_err());
        assert!(same_host("http://cdn.example.com/y", "cdn.example.com").is_err());
        // The signed host is a path segment of real URLs; the error carries
        // only the generic message, never the URL.
        let error =
            same_host("https://evil.example.net/secret-token/y", "cdn.example.com").unwrap_err();
        assert!(!error.to_string().contains("secret-token"), "{error}");
    }
}
