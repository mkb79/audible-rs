//! Integration tests for the resumable file downloader against
//! wiremock: a fresh download, a resume from a partial file, and an
//! already-complete file.

use audible_rs::api::client::Client;
use audible_rs::auth::Authenticator;
use audible_rs::downloader::{DownloadOutcome, download_cenc_to_file, download_to_file};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const FULL: &[u8] = b"0123456789ABCDEFGHIJ"; // 20 bytes

/// A client whose default locale points at the mock server, so
/// authed_get builds requests against it (auth headers are ignored by
/// the mock).
fn make_client(server: &MockServer) -> Client {
    let auth = Authenticator::from_value(serde_json::json!({
        "country_code": "de",
        "bearer": { "access_token": "Atna|synthetic", "expires": 9999999999.0 }
    }))
    .unwrap();
    let url = reqwest::Url::parse(&server.uri()).unwrap();
    Client::builder(auth)
        .api_base_override(url.clone())
        .auth_base_override(url)
        .build()
        .unwrap()
}

#[tokio::test]
async fn fresh_download_writes_the_whole_file() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(FULL))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::Downloaded);
    assert_eq!(std::fs::read(&dest).unwrap(), FULL);
    // The partial file is gone after the rename.
    assert!(!dest.with_file_name("Book.aaxc.part").exists());
}

#[tokio::test]
async fn resumes_from_a_partial_file() {
    let server = MockServer::start().await;
    // A range request from byte 8 returns the remaining bytes as 206.
    Mock::given(method("GET"))
        .and(path("/file"))
        .and(header("range", "bytes=8-"))
        .respond_with(|req: &Request| {
            // Echo the tail starting at the requested offset.
            let range = req
                .headers
                .get("range")
                .unwrap()
                .to_str()
                .unwrap()
                .trim_start_matches("bytes=")
                .trim_end_matches('-');
            let start: usize = range.parse().unwrap();
            ResponseTemplate::new(206).set_body_bytes(&FULL[start..])
        })
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    // Seed a partial with the first 8 bytes.
    std::fs::write(dest.with_file_name("Book.aaxc.part"), &FULL[..8]).unwrap();

    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::Downloaded);
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        FULL,
        "resumed file is complete"
    );
}

#[tokio::test]
async fn already_complete_file_is_not_refetched() {
    let server = MockServer::start().await;
    // No mock mounted: any request would 404 and fail the download.
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    std::fs::write(&dest, FULL).unwrap();

    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::AlreadyComplete);
}

/// The already-complete pre-check also covers extension-corrected files
/// (audit A16): an audio served as `audio/mpeg` landed as `X.mp3`, and
/// probing only the planned `X.aaxc` re-transferred it on every
/// record-less run.
#[tokio::test]
async fn an_extension_corrected_file_counts_as_complete() {
    let server = MockServer::start().await;
    // No mock mounted: any request would 404 and fail the download.
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    std::fs::write(dir.path().join("Book.mp3"), FULL).unwrap();

    let client = make_client(&server);
    let (outcome, path) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[("audio/mpeg", "mp3"), ("audio/mp4", "m4a")],
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::AlreadyComplete);
    assert!(path.ends_with("Book.mp3"), "{}", path.display());
}

#[tokio::test]
async fn force_refetches_an_already_complete_file() {
    let server = MockServer::start().await;
    // A fresh 200 with new content; force must request it despite the
    // existing complete file and overwrite it.
    let fresh: &[u8] = b"NEWNEWNEWNEWNEWNEWNE"; // 20 bytes
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(fresh))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    std::fs::write(&dest, FULL).unwrap();

    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        true,
        None,
        &[],
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::Downloaded);
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        fresh,
        "force overwrote the file"
    );
}

#[tokio::test]
async fn rejects_wrong_content_type() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(
            // wiremock serves a string body as text/plain — a type not in the
            // audio set, so the download must be rejected.
            ResponseTemplate::new(200).set_body_string("<html>error</html>"),
        )
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    let client = make_client(&server);
    let err = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        None,
        false,
        None,
        &["audio/aax", "audio/vnd.audible.aax", "audio/mpeg"],
        &[],
        None,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("unexpected content type"), "{msg}");
    assert!(msg.contains("error"), "{msg}"); // the text body is surfaced
    assert!(msg.contains("please report it"), "{msg}"); // report hint (AUD-105)
    // A rejected response is not written to disk (no file, no partial).
    assert!(!dest.exists());
    assert!(!dest.with_file_name("Book.aaxc.part").exists());
}

/// The Widevine/CENC path (`download_cenc_to_file`) verifies the content-type
/// too (AUD-105): a `200 text/plain` is rejected, not written as a broken file.
#[tokio::test]
async fn cenc_rejects_wrong_content_type() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/cenc"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>error</html>"))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.cenc");
    let err = download_cenc_to_file(
        &format!("{}/cenc", server.uri()),
        &dest,
        None,
        false,
        None,
        &["audio/mp4", "video/mp4"],
        None,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("unexpected content type"), "{msg}");
    assert!(msg.contains("please report it"), "{msg}");
    assert!(!dest.exists());
    assert!(!dest.with_file_name("Book.cenc.part").exists());
}

/// A 416 no longer "completes" an unvalidated partial (audit A9): the
/// partial is discarded and the file re-fetched from scratch — a shrunk
/// replacement PDF/cover would otherwise strand truncated old bytes as
/// the "complete" file.
#[tokio::test]
async fn a_416_discards_the_partial_and_restarts() {
    let server = MockServer::start().await;
    let fresh: &[u8] = b"SHRUNKFILE"; // 10 bytes — smaller than the stale partial
    // The resume attempt (Range) answers 416; the clean retry answers 200.
    Mock::given(method("GET"))
        .and(path("/file"))
        .and(header("range", "bytes=16-"))
        .respond_with(ResponseTemplate::new(416))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(fresh))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.pdf");
    // A stale 16-byte partial of the old, larger file; size unknown (PDF).
    std::fs::write(dest.with_file_name("Book.pdf.part"), b"OLDOLDOLDOLDOLD!").unwrap();

    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        None,
        false,
        None,
        &[],
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::Downloaded);
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        fresh,
        "the shrunk replacement is fetched whole — no stale bytes survive"
    );
    assert!(!dest.with_file_name("Book.pdf.part").exists());
}

/// A transfer that ends short of the expected size errors instead of
/// renaming a truncated file into place (audit A9); the partial stays
/// for the next resume.
#[tokio::test]
async fn a_short_transfer_keeps_the_partial_and_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(&FULL[..12]))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    let client = make_client(&server);
    let err = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[],
        None,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("12 of 20 bytes"), "{msg}");
    assert!(!dest.exists(), "no truncated file is renamed into place");
    assert_eq!(
        std::fs::read(dest.with_file_name("Book.aaxc.part")).unwrap(),
        &FULL[..12],
        "the partial survives for the next resume"
    );
}

/// A transfer that produces more bytes than expected errors and discards
/// the partial (audit A9): the remote file changed, so an appended-to
/// partial would be head-of-old + tail-of-new.
#[tokio::test]
async fn an_oversized_transfer_discards_the_partial_and_errors() {
    let server = MockServer::start().await;
    let bigger: &[u8] = b"0123456789ABCDEFGHIJKLMNO"; // 25 bytes, expected 20
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bigger))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    let client = make_client(&server);
    let err = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[],
        None,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("25 bytes") && msg.contains("20"), "{msg}");
    assert!(!dest.exists());
    assert!(
        !dest.with_file_name("Book.aaxc.part").exists(),
        "a mixed-content partial must not survive"
    );
}

/// A9: a `.part` from a different content version is discarded and the
/// file re-fetched clean — the CDN gives no HTTP validator, so the guard
/// is the license version stamped in a `<part>.ver` marker. This catches
/// the one case the size check cannot: a corrected re-release at the
/// exact same byte length.
#[tokio::test]
async fn a_partial_of_a_different_version_is_discarded() {
    let server = MockServer::start().await;
    // The whole file is served fresh (no Range honoured) — a clean
    // restart must fetch all 20 bytes, not resume the 8 stale ones.
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(FULL))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    // A stale 8-byte partial stamped with an OLD version marker.
    std::fs::write(dest.with_file_name("Book.aaxc.part"), b"OLDBYTES").unwrap();
    std::fs::write(dest.with_file_name("Book.aaxc.part.ver"), "CR!OLD:1:1").unwrap();

    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[],
        Some("CR!NEW:2:1"), // the current license is a newer version
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::Downloaded);
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        FULL,
        "the new version is fetched whole; no stale bytes survive"
    );
    // Both the partial and its marker are gone after completion.
    assert!(!dest.with_file_name("Book.aaxc.part").exists());
    assert!(!dest.with_file_name("Book.aaxc.part.ver").exists());
}

/// A9: a `.part` with a MATCHING version marker is resumed normally, and
/// the marker is cleaned up on completion.
#[tokio::test]
async fn a_partial_of_the_same_version_resumes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/file"))
        .and(header("range", "bytes=8-"))
        .respond_with(ResponseTemplate::new(206).set_body_bytes(&FULL[8..]))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    std::fs::write(dest.with_file_name("Book.aaxc.part"), &FULL[..8]).unwrap();
    std::fs::write(dest.with_file_name("Book.aaxc.part.ver"), "CR!SAME:7:1").unwrap();

    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &[],
        &[],
        Some("CR!SAME:7:1"),
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::Downloaded);
    assert_eq!(std::fs::read(&dest).unwrap(), FULL, "resumed to completion");
    assert!(!dest.with_file_name("Book.aaxc.part.ver").exists());
}

#[tokio::test]
async fn accepts_matching_content_type() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/file"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "audio/aax")
                .set_body_bytes(FULL),
        )
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.aaxc");
    let client = make_client(&server);
    let (outcome, _) = download_to_file(
        &client,
        &format!("{}/file", server.uri()),
        &dest,
        Some(20),
        false,
        None,
        &["audio/aax"],
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, DownloadOutcome::Downloaded);
    assert_eq!(std::fs::read(&dest).unwrap(), FULL);
}

/// A synthetic signed URL path token of the observed Widevine shape: a
/// 36-char prefix followed by a JWT, all in one path segment.
fn path_token() -> String {
    format!(
        "{}.eyJhbGciOiJ4In0.eyJleHAiOjF9.c2lnbmF0dXJl",
        "a".repeat(36)
    )
}

/// The signed token is part of the URL path, and `reqwest::Error` prints
/// its URL — no download error may carry it (transport failure here:
/// nothing listens on the port).
#[tokio::test]
async fn cenc_transport_errors_never_carry_the_signed_url() {
    // A port nothing listens on: bind, note the address, release.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let token = path_token();
    let url = format!("http://{addr}/{token}/book.mp4?sidx=1&ss_sec=20");

    let dir = tempfile::tempdir().unwrap();
    let err = download_cenc_to_file(
        &url,
        &dir.path().join("Book.cenc"),
        None,
        false,
        None,
        &["audio/mp4"],
        None,
    )
    .await
    .unwrap_err();
    let chain = format!("{err} / {err:?}");
    assert!(chain.contains("download transfer failed"), "{chain}");
    assert!(!chain.contains(&token), "{chain}");
    assert!(!chain.contains("ss_sec"), "{chain}");
}

/// Same for a failure while the body is streaming (the connection drops
/// before the announced length arrived).
#[tokio::test]
async fn cenc_body_errors_never_carry_the_signed_url() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let mut seen = Vec::new();
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&buf[..n]);
        }
        sock.write_all(
            b"HTTP/1.1 206 Partial Content\r\nContent-Type: audio/mp4\r\n\
              Content-Range: bytes 0-23/24\r\nContent-Length: 24\r\n\r\n01234",
        )
        .await
        .unwrap();
        let _ = sock.shutdown().await;
    });

    let token = path_token();
    let dir = tempfile::tempdir().unwrap();
    let err = download_cenc_to_file(
        &format!("http://{addr}/{token}/book.mp4?sidx=1&ss_sec=20"),
        &dir.path().join("Book.cenc"),
        None,
        false,
        None,
        &["audio/mp4"],
        None,
    )
    .await
    .unwrap_err();
    let chain = format!("{err} / {err:?}");
    assert!(chain.contains("download transfer failed"), "{chain}");
    assert!(!chain.contains(&token), "{chain}");
    assert!(!chain.contains("ss_sec"), "{chain}");
    // The failure really came from the body: the partial is only created
    // once the response headers were accepted.
    assert!(dir.path().join("Book.cenc.part").exists());
}

/// An error page that quotes the request back must not carry the token
/// into the error message.
#[tokio::test]
async fn cenc_error_pages_never_carry_the_signed_url() {
    let token = path_token();
    let server = MockServer::start().await;
    let echoed = token.clone();
    Mock::given(method("GET"))
        .respond_with(move |request: &Request| {
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "text/html")
                .set_body_string(format!("<h1>Denied</h1> {} {echoed}", request.url))
        })
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let err = download_cenc_to_file(
        &format!("{}/{token}/book.mp4?sidx=1&ss_sec=20", server.uri()),
        &dir.path().join("Book.cenc"),
        None,
        false,
        None,
        &["audio/mp4"],
        None,
    )
    .await
    .unwrap_err();
    let chain = format!("{err} / {err:?}");
    assert!(chain.contains("Denied"), "{chain}");
    assert!(!chain.contains(&token), "{chain}");
    assert!(!chain.contains("ss_sec"), "{chain}");
}

/// Issue #150 through the public API: the CDN answers `bytes=0-` with a
/// short `206` (the license would say 20 bytes, the HTTP total is 24).
/// The transfer follows the ranges 0-7, 8-19 and 20-23 to the HTTP total,
/// and a second call finds the published file complete with one probe.
#[tokio::test]
async fn cenc_transfer_follows_short_ranges_to_the_http_total() {
    use audible_rs::downloader::DownloadError;
    use audible_rs::downloader::cenc::{CencTransfer, ContentIdentity, stage, with_target_lock};
    use audible_rs::downloader::expiry::Expiry;

    const BODY: &[u8] = b"0123456789ABCDEFGHIJklmn";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(|request: &Request| {
            let range = request.headers["range"].to_str().unwrap();
            let (start, end) = range
                .strip_prefix("bytes=")
                .unwrap()
                .split_once('-')
                .unwrap();
            let start: usize = start.parse().unwrap();
            // The response ends at the next boundary (8, 20) or the end.
            let cut = [8usize, 20, 24]
                .into_iter()
                .find(|cut| *cut > start)
                .unwrap();
            let last = end.parse::<usize>().map_or(cut - 1, |end| end.min(cut - 1));
            ResponseTemplate::new(206)
                .insert_header("Content-Type", "audio/mp4")
                .insert_header("Content-Range", format!("bytes {start}-{last}/24").as_str())
                .set_body_bytes(&BODY[start..=last])
        })
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("Book.AAC_44_128.cenc");
    let locks = dir.path().join("locks");
    let url = format!("{}/book.mp4", server.uri());
    let identity = ContentIdentity {
        version_tag: "acr:1".into(),
        file_version: Some("1".into()),
    };
    let expiry = Expiry::unknown();
    let transfer = CencTransfer {
        url: &url,
        dest: &dest,
        replace: false,
        progress: None,
        expected_content_type: &["audio/mp4"],
        identity: Some(&identity),
        expiry: &expiry,
    };
    let run = || async {
        let outcome: Result<DownloadOutcome, DownloadError> =
            with_target_lock(&locks, &dest, || async {
                let staged = stage(&transfer).await?;
                let outcome = staged.outcome();
                staged.publish()?;
                Ok(outcome)
            })
            .await;
        outcome.unwrap()
    };

    assert_eq!(run().await, DownloadOutcome::Downloaded);
    assert_eq!(std::fs::read(&dest).unwrap(), BODY);
    assert_eq!(run().await, DownloadOutcome::AlreadyComplete);

    let ranges: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.headers["range"].to_str().unwrap().to_owned())
        .collect();
    assert_eq!(ranges, ["bytes=0-", "bytes=8-", "bytes=20-", "bytes=0-0"]);
}
