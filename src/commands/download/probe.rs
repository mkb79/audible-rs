//! `download --license-only`: ask Audible for the audio license a fresh
//! download with the same arguments would get, and print what was granted.
//!
//! The probe takes the download's path choice ([`super::route`]) and sends the
//! same licenserequest, then stops at the grant: no content-key exchange
//! (`drmlicense`), no licensing helper, no manifest, no downloaded files, and
//! no license or download records. "Fresh" because it reads neither: it never
//! reuses a stored license and never sees a recorded download, so the repair
//! of a recorded Widevine original (a download-only route) is out of its view.
//! A forced path is probed without a key source, since only the key exchange
//! needs one. The output never holds a secret: no voucher, key, certificate or
//! signed URL, only whether each was granted.

use anyhow::{Result, anyhow};

use crate::api::client::{ApiError, Client};
use crate::config::ctx::Ctx;
use crate::downloader::{
    FairPlayGrant, MpegGrant, Quality, WidevineGrant, WidevineLicense, request_fairplay_license,
    request_license, request_widevine_license,
};
use crate::models::content::DownloadLicense;
use crate::output::Output;

use super::license::is_no_aaxc_asset;
use super::route::{self, AudioPath};

/// What the probe asks for: the run's request options plus the account's
/// Widevine key source, which decides the streaming-only step and the spatial
/// offer exactly as in the download.
pub(super) struct ProbeOptions<'a> {
    pub(super) marketplace: &'a str,
    pub(super) quality: Quality,
    pub(super) widevine: bool,
    pub(super) fairplay: bool,
    pub(super) xhe: bool,
    pub(super) spatial: bool,
    /// Whether the account has a Widevine key source (CDM or helper).
    pub(super) widevine_source: bool,
    /// The local CDM's security level, `None` when no CDM is the key source.
    pub(super) cdm_level: Option<u8>,
}

/// One title's answer: which request was sent and what came back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Probe {
    asin: String,
    path: AudioPath,
    /// `Granted` or `Denied`.
    status: String,
    drm_type: Option<String>,
    content_format: Option<String>,
    size_bytes: Option<u64>,
    has_voucher: bool,
    /// The local voucher decrypt check (aaxc grants only), never the voucher.
    voucher: String,
    pdf_url: bool,
    /// Whether the answer carries a usable content URL (aaxc/MP3 file, MPD
    /// or HLS master); always so for a grant. Only its presence is reported:
    /// the URL is signed.
    download_url: bool,
    /// The server's reason for a denial.
    message: Option<String>,
}

/// The output columns, in order: the keys the aaxc probe has always printed,
/// with their values as before (`has_voucher` stays `true`/`false`, `voucher`
/// the local decrypt check), plus the request `path` and the denial `message`.
/// Signed URLs are reported by presence only (`yes`/`-`).
const COLUMNS: [&str; 11] = [
    "asin",
    "path",
    "status",
    "drm_type",
    "content_format",
    "size_bytes",
    "has_voucher",
    "voucher",
    "pdf_url",
    "download_url",
    "message",
];

/// The reason an aaxc grant without a download URL is reported as denied.
const NO_DOWNLOAD_URL: &str = "granted without a download URL";

/// Whether a grant's content URL can be fetched: present and not blank.
fn usable_url(url: Option<&str>) -> bool {
    url.is_some_and(|url| !url.trim().is_empty())
}

/// Refuses a grant whose content URL is blank: the download would take it and
/// fail fetching it, so the probe reports the error a malformed grant gets
/// from the grant parser (`ApiError::LicenseResponse`), on every path.
fn require_url(asin: &str, url: Option<&str>) -> Result<()> {
    if usable_url(url) {
        Ok(())
    } else {
        Err(ApiError::LicenseResponse(asin.to_owned()).into())
    }
}

impl Probe {
    fn granted(asin: &str, path: AudioPath) -> Self {
        Self {
            asin: asin.to_owned(),
            path,
            status: "Granted".to_owned(),
            drm_type: None,
            content_format: None,
            size_bytes: None,
            has_voucher: false,
            voucher: "-".to_owned(),
            pdf_url: false,
            download_url: false,
            message: None,
        }
    }

    fn denied(asin: &str, path: AudioPath, message: String) -> Self {
        Self {
            status: "Denied".to_owned(),
            message: Some(message),
            ..Self::granted(asin, path)
        }
    }

    /// An aaxc-request answer (Adrm, Mpeg or a denial), classified as the
    /// download classifies it. Any status but `Granted` fails the title with
    /// the server's own status and reason; a grant without a download URL is
    /// the download's denial (`DownloadLicense::is_granted`); a blank URL is
    /// an error, as the download's transfer of it would be. The row keeps the
    /// metadata the server sent either way. Runs the local voucher decrypt
    /// check on a grant, as the probe always has; the voucher stays unseen.
    fn adrm(client: &Client, asin: &str, license: &DownloadLicense) -> Result<Self> {
        let row = Self {
            drm_type: license.drm_type.clone(),
            content_format: license.content_format.clone(),
            size_bytes: license.content_size,
            has_voucher: license.has_voucher,
            pdf_url: license.pdf_url.is_some(),
            download_url: usable_url(license.offline_url.as_deref()),
            ..Self::granted(asin, AudioPath::Adrm)
        };
        if license.status_code != "Granted" {
            // `denial_message` is only filled for `Denied`; the reason is
            // kept whatever the status is called.
            let reason = license
                .denial_message
                .clone()
                .or_else(|| {
                    license.raw["content_license"]["message"]
                        .as_str()
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "no reason given".to_owned());
            let status = if license.status_code.is_empty() {
                "Denied".to_owned()
            } else {
                license.status_code.clone()
            };
            return Ok(Self {
                status,
                message: Some(reason),
                ..row
            });
        }
        if !license.is_granted() {
            return Ok(Self {
                status: "Denied".to_owned(),
                message: Some(NO_DOWNLOAD_URL.to_owned()),
                ..row
            });
        }
        require_url(asin, license.offline_url.as_deref())?;
        let voucher = if !license.has_voucher {
            "-".to_owned()
        } else {
            match (
                client.device_type(),
                client.device_serial(),
                client.customer_id(),
            ) {
                (Some(dt), Some(ds), Some(cid)) => match license.decrypt_voucher(dt, ds, cid) {
                    Ok(_voucher) => "decrypted".to_owned(),
                    Err(error) => format!("failed ({error})"),
                },
                _ => "missing device/customer data in auth file".to_owned(),
            }
        };
        Ok(Self { voucher, ..row })
    }

    /// A streaming grant without its content URL is refused by the grant
    /// parser already; a blank one is an error too, as the download's fetch
    /// of it would be (see [`require_url`]).
    fn widevine(asin: &str, license: &WidevineLicense) -> Result<Self> {
        require_url(asin, Some(&license.mpd_url))?;
        Ok(Self {
            drm_type: Some("Widevine".to_owned()),
            content_format: license.content_format.clone(),
            size_bytes: license.content_size,
            pdf_url: license.pdf_url.is_some(),
            download_url: true,
            ..Self::granted(asin, AudioPath::Widevine)
        })
    }

    /// A plain MP3 instead of a Widevine grant (podcasts, asset-less titles).
    fn mpeg(asin: &str, grant: &MpegGrant) -> Result<Self> {
        require_url(asin, Some(&grant.offline_url))?;
        Ok(Self {
            drm_type: Some("Mpeg".to_owned()),
            content_format: Some(grant.content_format.clone()),
            size_bytes: grant.content_size,
            pdf_url: grant.pdf_url.is_some(),
            download_url: true,
            ..Self::granted(asin, AudioPath::Widevine)
        })
    }

    fn fairplay(asin: &str, grant: &FairPlayGrant) -> Result<Self> {
        require_url(asin, Some(&grant.master_url))?;
        Ok(Self {
            drm_type: Some("FairPlay".to_owned()),
            content_format: grant.content_format.clone(),
            size_bytes: grant.content_size,
            pdf_url: grant.pdf_url.is_some(),
            download_url: true,
            ..Self::granted(asin, AudioPath::FairPlay)
        })
    }

    fn is_denied(&self) -> bool {
        self.status != "Granted"
    }

    fn cells(&self) -> Vec<String> {
        let or_dash = |value: Option<String>| value.unwrap_or_else(|| "-".to_owned());
        let yes = |present: bool| if present { "yes" } else { "-" }.to_owned();
        vec![
            self.asin.clone(),
            self.path.label().to_owned(),
            self.status.clone(),
            or_dash(self.drm_type.clone()),
            or_dash(self.content_format.clone()),
            or_dash(self.size_bytes.map(|n| n.to_string())),
            self.has_voucher.to_string(),
            self.voucher.clone(),
            yes(self.pdf_url),
            yes(self.download_url),
            or_dash(self.message.clone()),
        ]
    }
}

/// Sends the licenserequest(s) a download would send for `asin` and returns
/// the answer. A denial is an answer, not an error; a failed request is an
/// error, as in the download.
async fn probe_one(
    ctx: &Ctx,
    client: &Client,
    asin: &str,
    options: &ProbeOptions<'_>,
) -> Result<Probe> {
    match AudioPath::first(options.widevine, options.fairplay) {
        AudioPath::FairPlay => probe_fairplay(client, asin, options).await,
        AudioPath::Widevine => probe_widevine(ctx, client, asin, options).await,
        AudioPath::Adrm => {
            match request_license(client, options.marketplace, asin, options.quality).await {
                Ok(license) => Probe::adrm(client, asin, &license),
                Err(error) => {
                    let error = anyhow::Error::from(error);
                    if !is_no_aaxc_asset(&error) {
                        return Err(error);
                    }
                    route::continue_after_no_aaxc_asset(asin, options.widevine_source)?;
                    probe_widevine(ctx, client, asin, options).await
                }
            }
        }
    }
}

async fn probe_widevine(
    ctx: &Ctx,
    client: &Client,
    asin: &str,
    options: &ProbeOptions<'_>,
) -> Result<Probe> {
    let spatial = route::widevine_spatial(ctx, asin, options.spatial, options.cdm_level);
    let grant = request_widevine_license(
        client,
        options.marketplace,
        asin,
        options.quality,
        spatial,
        options.xhe,
    )
    .await;
    match grant {
        Ok(WidevineGrant::Widevine(license)) => Probe::widevine(asin, &license),
        Ok(WidevineGrant::Mpeg(grant)) => Probe::mpeg(asin, &grant),
        Err(ApiError::LicenseDenied(reason)) => {
            Ok(Probe::denied(asin, AudioPath::Widevine, reason))
        }
        Err(error) => Err(error.into()),
    }
}

async fn probe_fairplay(client: &Client, asin: &str, options: &ProbeOptions<'_>) -> Result<Probe> {
    let grant = request_fairplay_license(
        client,
        options.marketplace,
        asin,
        options.quality,
        options.spatial,
        options.xhe,
    )
    .await;
    match grant {
        Ok(grant) => Probe::fairplay(asin, &grant),
        Err(ApiError::LicenseDenied(reason)) => {
            Ok(Probe::denied(asin, AudioPath::FairPlay, reason))
        }
        Err(error) => Err(error.into()),
    }
}

/// The run's one output: a key-value view for a single title (the shape the
/// probe has always printed), a table for several. `None` when no title got an
/// answer.
fn probe_output(probes: &[Probe], single: bool) -> Option<Output> {
    match probes {
        [] => None,
        [probe] if single => Some(Output::KeyValue(
            COLUMNS
                .iter()
                .map(|column| (*column).to_owned())
                .zip(probe.cells())
                .collect(),
        )),
        _ => Some(Output::table(
            COLUMNS.to_vec(),
            probes.iter().map(Probe::cells).collect(),
        )),
    }
}

/// The answers of one probe run: what each title got, and how many titles
/// failed with an error instead (those have no answer to print).
struct ProbeRun {
    probes: Vec<Probe>,
    errors: usize,
    total: usize,
}

/// Probes every title. Like the download, a batch goes on past a title whose
/// request fails (the error goes to stderr and is counted); a single title's
/// error is the run's error.
async fn run_probes(
    ctx: &Ctx,
    client: &Client,
    asins: &[String],
    options: &ProbeOptions<'_>,
) -> Result<ProbeRun> {
    let total = asins.len();
    let mut run = ProbeRun {
        probes: Vec::new(),
        errors: 0,
        total,
    };
    for asin in asins {
        match probe_one(ctx, client, asin, options).await {
            Ok(probe) => run.probes.push(probe),
            Err(error) if total == 1 => return Err(error),
            Err(error) => {
                eprintln!("error for {asin}: {error:#}");
                run.errors += 1;
            }
        }
    }
    Ok(run)
}

impl ProbeRun {
    /// The run's output and its error, decided together, so that `-o json`
    /// carries both in one envelope. A denial fails its title: one title fails
    /// the run with the reason, several end with "N of M item(s) failed", as
    /// the download does.
    fn report(&self) -> (Option<Output>, Option<anyhow::Error>) {
        let single = self.total == 1;
        let output = probe_output(&self.probes, single);
        let denied: Vec<&Probe> = self.probes.iter().filter(|p| p.is_denied()).collect();
        let failure = match denied.as_slice() {
            [probe] if single => {
                let reason = probe
                    .message
                    .clone()
                    .unwrap_or_else(|| "no reason given".to_owned());
                Some(ApiError::LicenseDenied(reason).into())
            }
            _ => {
                let failed = self.errors + denied.len();
                (failed > 0).then(|| anyhow!("{failed} of {} item(s) failed", self.total))
            }
        };
        (output, failure)
    }
}

/// `--license-only` for the run's titles: probe them, print the answers once,
/// and fail the run when a title was denied or failed, so the exit code tells
/// whether every license was granted.
pub(super) async fn probe_licenses(
    ctx: &Ctx,
    client: &Client,
    asins: &[String],
    options: &ProbeOptions<'_>,
) -> Result<()> {
    let (output, failure) = run_probes(ctx, client, asins, options).await?.report();
    match (&output, &failure) {
        (Some(output), Some(error)) => ctx.print_with_error(output, &format!("{error:#}")),
        (Some(output), None) => ctx.print(output),
        (None, _) => {}
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::download::route::test_ctx;
    use crate::output::{OutputFormat, render};
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ASIN: &str = "B0PROBE001";
    /// Stands in for every signed URL and the certificate: none may reach the
    /// output.
    const SECRET: &str = "SECRET-TOKEN";

    fn client(server: &MockServer) -> Client {
        let auth = crate::auth::Authenticator::from_value(serde_json::json!({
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

    fn options() -> ProbeOptions<'static> {
        ProbeOptions {
            marketplace: "de",
            quality: Quality::High,
            widevine: false,
            fairplay: false,
            xhe: false,
            spatial: false,
            widevine_source: false,
            cdm_level: None,
        }
    }

    fn licenserequest() -> wiremock::MockBuilder {
        Mock::given(method("POST")).and(path(format!("/1.0/content/{ASIN}/licenserequest")))
    }

    /// No probe may exchange a content key.
    async fn forbid_key_exchange(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path(format!("/1.0/content/{ASIN}/drmlicense")))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(server)
            .await;
    }

    fn adrm_grant() -> serde_json::Value {
        serde_json::json!({ "content_license": {
            "status_code": "Granted", "asin": ASIN, "drm_type": "Adrm",
            "license_response": format!("{SECRET}-VOUCHER"),
            "content_metadata": {
                "content_url": { "offline_url": format!("https://cdn.example/{SECRET}/book.aaxc") },
                "content_reference": { "content_format": "AAX_44_128", "content_size_in_bytes": 1000 }
            }
        }})
    }

    fn widevine_grant() -> serde_json::Value {
        serde_json::json!({ "content_license": {
            "status_code": "Granted", "drm_type": "Widevine",
            "license_response": format!("https://cdn.example/{SECRET}/book.mpd"),
            "content_metadata": {
                "pdf_url": format!("https://cdn.example/{SECRET}/book.pdf"),
                "content_reference": { "content_format": "M4A_XHE", "content_size_in_bytes": 2000 }
            }
        }})
    }

    fn fairplay_grant() -> serde_json::Value {
        serde_json::json!({ "content_license": {
            "status_code": "Granted", "drm_type": "FairPlay",
            "certificate": format!("{SECRET}-CERTIFICATE"),
            "license_response": format!("https://cdn.example/{SECRET}/master.m3u8"),
            "license_id": "lid-1",
            "content_metadata": {
                "content_reference": { "content_format": "AAC_44_128", "content_size_in_bytes": 3000 }
            }
        }})
    }

    fn denied() -> serde_json::Value {
        serde_json::json!({ "content_license": {
            "status_code": "Denied", "asin": ASIN, "message": "not covered"
        }})
    }

    fn no_aaxc_asset() -> ResponseTemplate {
        ResponseTemplate::new(400)
            .set_body_json(serde_json::json!({ "error_code": "000307", "message": "acr:null" }))
    }

    /// Every output format of `probes`, so a secret in any of them is caught.
    fn rendered(probes: &[Probe], single: bool) -> String {
        let output = probe_output(probes, single).expect("an answer to print");
        [OutputFormat::Table, OutputFormat::Json, OutputFormat::Plain]
            .into_iter()
            .map(|format| render(&output, format, &[]))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The default probe is the aaxc request, and only that.
    #[tokio::test]
    async fn the_default_probe_sends_the_aaxc_request() {
        let server = MockServer::start().await;
        forbid_key_exchange(&server).await;
        licenserequest()
            .and(body_string_contains(
                r#""supported_drm_types":["Mpeg","Adrm"]"#,
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(adrm_grant()))
            .expect(1)
            .mount(&server)
            .await;

        let probe = probe_one(&test_ctx(), &client(&server), ASIN, &options())
            .await
            .unwrap();
        assert_eq!(probe.path, AudioPath::Adrm);
        assert_eq!(probe.drm_type.as_deref(), Some("Adrm"));
        assert_eq!(probe.content_format.as_deref(), Some("AAX_44_128"));
        assert!(probe.has_voucher && probe.download_url);
        // Synthetic auth carries no device data: the check says so.
        assert_eq!(probe.voucher, "missing device/customer data in auth file");
        assert!(!rendered(&[probe], true).contains(SECRET));
    }

    /// `--widevine` sends the Widevine request with the run's codec offer,
    /// even without a key source, and stops at the grant.
    #[tokio::test]
    async fn widevine_sends_the_widevine_request_without_a_key_source() {
        let server = MockServer::start().await;
        forbid_key_exchange(&server).await;
        licenserequest()
            .and(body_string_contains(r#""drm_types":["Widevine","Mpeg"]"#))
            .and(body_string_contains(
                r#""codecs":["mp4a.40.2","mp4a.40.42"]"#,
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(widevine_grant()))
            .expect(1)
            .mount(&server)
            .await;

        let probe = probe_one(
            &test_ctx(),
            &client(&server),
            ASIN,
            &ProbeOptions {
                widevine: true,
                xhe: true,
                ..options()
            },
        )
        .await
        .unwrap();
        assert_eq!(probe.path, AudioPath::Widevine);
        assert_eq!(probe.drm_type.as_deref(), Some("Widevine"));
        assert_eq!(probe.content_format.as_deref(), Some("M4A_XHE"));
        assert_eq!(probe.size_bytes, Some(2000));
        assert!(probe.pdf_url && probe.download_url && !probe.has_voucher);
        assert!(!rendered(&[probe], true).contains(SECRET));
    }

    /// `--fairplay` sends the FairPlay request, needs no helper, and prints
    /// neither the certificate nor the master URL.
    #[tokio::test]
    async fn fairplay_sends_the_fairplay_request_without_a_helper() {
        let server = MockServer::start().await;
        forbid_key_exchange(&server).await;
        licenserequest()
            .and(body_string_contains(r#""drm_types":["FairPlay"]"#))
            .and(body_string_contains(r#""spatial":true"#))
            .respond_with(ResponseTemplate::new(200).set_body_json(fairplay_grant()))
            .expect(1)
            .mount(&server)
            .await;

        let probe = probe_one(
            &test_ctx(),
            &client(&server),
            ASIN,
            &ProbeOptions {
                fairplay: true,
                spatial: true,
                ..options()
            },
        )
        .await
        .unwrap();
        assert_eq!(probe.path, AudioPath::FairPlay);
        assert_eq!(probe.drm_type.as_deref(), Some("FairPlay"));
        assert_eq!(probe.content_format.as_deref(), Some("AAC_44_128"));
        assert!(probe.download_url && !probe.pdf_url);
        assert!(!rendered(&[probe], true).contains(SECRET));
    }

    /// A streaming-only title moves on to the Widevine request when a Widevine
    /// key source is configured, as the download does.
    #[tokio::test]
    async fn no_aaxc_asset_moves_on_to_widevine_with_a_key_source() {
        let server = MockServer::start().await;
        forbid_key_exchange(&server).await;
        licenserequest()
            .and(body_string_contains("Adrm"))
            .respond_with(no_aaxc_asset())
            .expect(1)
            .mount(&server)
            .await;
        licenserequest()
            .and(body_string_contains(r#""drm_types":["Widevine","Mpeg"]"#))
            .respond_with(ResponseTemplate::new(200).set_body_json(widevine_grant()))
            .expect(1)
            .mount(&server)
            .await;

        let probe = probe_one(
            &test_ctx(),
            &client(&server),
            ASIN,
            &ProbeOptions {
                widevine_source: true,
                ..options()
            },
        )
        .await
        .unwrap();
        assert_eq!(probe.path, AudioPath::Widevine);
        assert_eq!(probe.drm_type.as_deref(), Some("Widevine"));
    }

    /// Without a key source the download stops at the aaxc rejection, and so
    /// does the probe: no Widevine request.
    #[tokio::test]
    async fn no_aaxc_asset_without_a_key_source_stops_there() {
        let server = MockServer::start().await;
        licenserequest()
            .and(body_string_contains("Adrm"))
            .respond_with(no_aaxc_asset())
            .expect(1)
            .mount(&server)
            .await;
        licenserequest()
            .and(body_string_contains("Widevine"))
            .respond_with(ResponseTemplate::new(200).set_body_json(widevine_grant()))
            .expect(0)
            .mount(&server)
            .await;

        let error = probe_one(&test_ctx(), &client(&server), ASIN, &options())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Widevine key source"), "{error}");
    }

    /// A CDM below L1 asks for stereo, as the download does; the helper (no
    /// CDM level) keeps the spatial offer.
    #[tokio::test]
    async fn an_l3_cdm_drops_the_spatial_offer() {
        let server = MockServer::start().await;
        licenserequest()
            .and(body_string_contains(r#""spatial":false"#))
            .and(body_string_contains(r#""codecs":["mp4a.40.2"]"#))
            .respond_with(ResponseTemplate::new(200).set_body_json(widevine_grant()))
            .expect(1)
            .mount(&server)
            .await;
        let l3 = ProbeOptions {
            widevine: true,
            spatial: true,
            widevine_source: true,
            cdm_level: Some(3),
            ..options()
        };
        probe_one(&test_ctx(), &client(&server), ASIN, &l3)
            .await
            .unwrap();

        let server = MockServer::start().await;
        licenserequest()
            .and(body_string_contains(r#""spatial":true"#))
            .and(body_string_contains(r#""ec+3""#))
            .respond_with(ResponseTemplate::new(200).set_body_json(widevine_grant()))
            .expect(1)
            .mount(&server)
            .await;
        let helper = ProbeOptions {
            cdm_level: None,
            ..l3
        };
        probe_one(&test_ctx(), &client(&server), ASIN, &helper)
            .await
            .unwrap();
    }

    /// An aaxc grant without a download URL is the download's denial
    /// (`DownloadLicense::is_granted`), and the row keeps what the server
    /// sent. A blank URL passes that test, and the download would fail
    /// fetching it, so the probe reports an error.
    #[tokio::test]
    async fn an_aaxc_grant_without_a_usable_url_is_classified_as_the_download_does() {
        let grant = |url: Option<&str>| {
            let mut grant = serde_json::json!({ "content_license": {
                "status_code": "Granted", "asin": ASIN, "drm_type": "Adrm"
            }});
            if let Some(url) = url {
                grant["content_license"]["content_metadata"]["content_url"]["offline_url"] =
                    url.into();
            }
            grant
        };
        let answer = |grant: serde_json::Value| async move {
            let server = MockServer::start().await;
            licenserequest()
                .respond_with(ResponseTemplate::new(200).set_body_json(grant))
                .mount(&server)
                .await;
            probe_one(&test_ctx(), &client(&server), ASIN, &options()).await
        };

        let probe = answer(grant(None)).await.unwrap();
        assert!(probe.is_denied());
        assert!(!probe.download_url);
        assert_eq!(probe.message.as_deref(), Some(NO_DOWNLOAD_URL));
        assert_eq!(probe.drm_type.as_deref(), Some("Adrm"), "metadata kept");

        for blank in ["", "  \t "] {
            let error = answer(grant(Some(blank))).await.unwrap_err();
            assert!(
                error.to_string().contains("unexpected response"),
                "{blank:?}: {error}"
            );
        }
    }

    /// A streaming grant without its content URL is refused by the grant
    /// parser as an unexpected response, an error in the download too; a
    /// blank URL is refused the same way, so neither reads as granted.
    #[tokio::test]
    async fn a_streaming_grant_without_a_usable_url_is_an_error() {
        let with_url = |base: serde_json::Value, url: Option<serde_json::Value>| {
            let mut grant = base;
            if let Some(url) = url {
                grant["content_license"]["license_response"] = url.clone();
                grant["content_license"]["content_metadata"]["content_url"]["offline_url"] = url;
            }
            grant
        };
        let widevine = serde_json::json!({ "content_license": {
            "status_code": "Granted", "drm_type": "Widevine"
        }});
        let mpeg = serde_json::json!({ "content_license": {
            "status_code": "Granted", "drm_type": "Mpeg"
        }});
        let fairplay = serde_json::json!({ "content_license": {
            "status_code": "Granted", "drm_type": "FairPlay", "certificate": "CERT"
        }});
        for url in [
            None,
            Some(serde_json::Value::Null),
            Some("".into()),
            Some("  \t ".into()),
        ] {
            for (base, widevine_flag, fairplay_flag) in [
                (&widevine, true, false),
                (&mpeg, true, false),
                (&fairplay, false, true),
            ] {
                let server = MockServer::start().await;
                licenserequest()
                    .respond_with(
                        ResponseTemplate::new(200)
                            .set_body_json(with_url(base.clone(), url.clone())),
                    )
                    .mount(&server)
                    .await;
                let forced = ProbeOptions {
                    widevine: widevine_flag,
                    fairplay: fairplay_flag,
                    ..options()
                };
                let error = probe_one(&test_ctx(), &client(&server), ASIN, &forced)
                    .await
                    .unwrap_err();
                assert!(
                    error.to_string().contains("unexpected response"),
                    "{url:?}: {error}"
                );
            }
        }
    }

    /// An aaxc answer with a status other than `Granted` fails the title and
    /// keeps the server's own status and reason, whatever the status is.
    #[tokio::test]
    async fn an_unusual_aaxc_status_keeps_the_servers_status_and_reason() {
        let server = MockServer::start().await;
        licenserequest()
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content_license": {
                    "status_code": "Restricted", "asin": ASIN, "message": "region locked"
                }
            })))
            .mount(&server)
            .await;
        let probe = probe_one(&test_ctx(), &client(&server), ASIN, &options())
            .await
            .unwrap();
        assert!(probe.is_denied());
        assert_eq!(probe.status, "Restricted");
        assert_eq!(probe.message.as_deref(), Some("region locked"));
    }

    /// `--quality` reaches the request on every path.
    #[tokio::test]
    async fn the_quality_reaches_every_request() {
        for (widevine, fairplay, grant) in [
            (false, false, adrm_grant()),
            (true, false, widevine_grant()),
            (false, true, fairplay_grant()),
        ] {
            let server = MockServer::start().await;
            licenserequest()
                .and(body_string_contains(r#""quality":"Normal""#))
                .respond_with(ResponseTemplate::new(200).set_body_json(grant))
                .expect(1)
                .mount(&server)
                .await;
            let normal = ProbeOptions {
                quality: Quality::Normal,
                widevine,
                fairplay,
                ..options()
            };
            probe_one(&test_ctx(), &client(&server), ASIN, &normal)
                .await
                .unwrap();
        }
    }

    /// A denial is an answer on every path: status `Denied` and the reason.
    #[tokio::test]
    async fn a_denial_is_reported_on_every_path() {
        for (widevine, fairplay, path) in [
            (false, false, AudioPath::Adrm),
            (true, false, AudioPath::Widevine),
            (false, true, AudioPath::FairPlay),
        ] {
            let server = MockServer::start().await;
            licenserequest()
                .respond_with(ResponseTemplate::new(200).set_body_json(denied()))
                .mount(&server)
                .await;
            let probe = probe_one(
                &test_ctx(),
                &client(&server),
                ASIN,
                &ProbeOptions {
                    widevine,
                    fairplay,
                    ..options()
                },
            )
            .await
            .unwrap();
            assert_eq!(probe.path, path);
            assert!(probe.is_denied(), "{path:?}");
            assert_eq!(probe.message.as_deref(), Some("not covered"), "{path:?}");
        }
    }

    /// A podcast answers the Widevine request with a plain MP3.
    #[tokio::test]
    async fn an_mpeg_answer_to_the_widevine_request_is_reported() {
        let server = MockServer::start().await;
        licenserequest()
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content_license": {
                    "status_code": "Granted", "drm_type": "Mpeg",
                    "content_metadata": {
                        "content_url": { "offline_url": format!("https://cdn.example/{SECRET}/ep.mp3") },
                        "content_reference": { "content_format": "MPEG" },
                        "pdf_url": format!("https://cdn.example/{SECRET}/ep.pdf")
                    }
                }
            })))
            .mount(&server)
            .await;
        let probe = probe_one(
            &test_ctx(),
            &client(&server),
            ASIN,
            &ProbeOptions {
                widevine: true,
                ..options()
            },
        )
        .await
        .unwrap();
        assert_eq!(probe.drm_type.as_deref(), Some("Mpeg"));
        assert_eq!(probe.content_format.as_deref(), Some("MPEG"));
        assert!(probe.download_url && probe.pdf_url);
        assert!(!rendered(&[probe], true).contains(SECRET));
    }

    /// Like the download, a batch goes on past a failed title and counts a
    /// denial as a failure; the run's error names how many failed.
    #[tokio::test]
    async fn a_batch_goes_on_past_a_failure_and_counts_denials() {
        let server = MockServer::start().await;
        let answers = [
            (
                "B0BATCH001",
                ResponseTemplate::new(200).set_body_json(adrm_grant()),
            ),
            ("B0BATCH002", ResponseTemplate::new(500)),
            (
                "B0BATCH003",
                ResponseTemplate::new(200).set_body_json(denied()),
            ),
            (
                "B0BATCH004",
                ResponseTemplate::new(200).set_body_json(adrm_grant()),
            ),
        ];
        for (asin, answer) in answers {
            Mock::given(method("POST"))
                .and(path(format!("/1.0/content/{asin}/licenserequest")))
                .respond_with(answer)
                .expect(1)
                .mount(&server)
                .await;
        }
        let asins: Vec<String> = ["B0BATCH001", "B0BATCH002", "B0BATCH003", "B0BATCH004"]
            .map(str::to_owned)
            .into();

        let run = run_probes(&test_ctx(), &client(&server), &asins, &options())
            .await
            .unwrap();
        let (output, failure) = run.report();
        // The run's one output holds every answer, the denial included; the
        // failed request has no answer to show.
        let Some(Output::Table { rows, .. }) = output else {
            panic!("a batch prints one table");
        };
        let answered: Vec<(&str, &str)> = rows
            .iter()
            .map(|row| (row[0].as_str(), row[2].as_str()))
            .collect();
        assert_eq!(
            answered,
            [
                ("B0BATCH001", "Granted"),
                ("B0BATCH003", "Denied"),
                ("B0BATCH004", "Granted"),
            ]
        );
        assert_eq!(failure.unwrap().to_string(), "2 of 4 item(s) failed");
    }

    /// A single title's failed request is the run's error, as in the download.
    #[tokio::test]
    async fn a_single_failed_request_is_the_runs_error() {
        let server = MockServer::start().await;
        licenserequest()
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;
        let error = run_probes(
            &test_ctx(),
            &client(&server),
            &[ASIN.to_owned()],
            &options(),
        )
        .await
        .err()
        .expect("the request failed");
        assert!(error.to_string().contains("HTTP 500"), "{error}");
    }

    /// An all-granted batch prints its answers and does not fail.
    #[test]
    fn a_granted_run_has_no_failure() {
        let run = ProbeRun {
            probes: vec![
                Probe::granted("B01", AudioPath::Adrm),
                Probe::granted("B02", AudioPath::FairPlay),
            ],
            errors: 0,
            total: 2,
        };
        let (output, failure) = run.report();
        assert!(matches!(output, Some(Output::Table { .. })));
        assert!(failure.is_none());
    }

    /// A single title's denial is printed and fails the run with the reason.
    #[tokio::test]
    async fn a_single_denial_fails_the_run() {
        let server = MockServer::start().await;
        licenserequest()
            .respond_with(ResponseTemplate::new(200).set_body_json(denied()))
            .expect(1)
            .mount(&server)
            .await;
        let ctx = test_ctx();

        let error = probe_licenses(&ctx, &client(&server), &[ASIN.to_owned()], &options())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "license denied: not covered");

        // A grant passes.
        let server = MockServer::start().await;
        licenserequest()
            .respond_with(ResponseTemplate::new(200).set_body_json(adrm_grant()))
            .mount(&server)
            .await;
        probe_licenses(&ctx, &client(&server), &[ASIN.to_owned()], &options())
            .await
            .unwrap();
    }

    /// One title keeps the key-value view; several make one table, so `-o json`
    /// prints a single envelope for the run.
    #[test]
    fn one_title_is_a_key_value_view_and_several_are_one_table() {
        let granted = Probe::granted("B01", AudioPath::Adrm);
        let denied = Probe::denied("B02", AudioPath::Widevine, "not covered".into());

        let Some(Output::KeyValue(pairs)) = probe_output(std::slice::from_ref(&granted), true)
        else {
            panic!("one title is a key-value view");
        };
        let keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, COLUMNS);

        let Some(Output::Table { columns, rows }) =
            probe_output(&[granted.clone(), denied.clone()], false)
        else {
            panic!("several titles are one table");
        };
        assert_eq!(columns, COLUMNS);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1][2], "Denied");
        assert_eq!(rows[1][10], "not covered");

        // A batch in which only one title answered is still a table.
        assert!(matches!(
            probe_output(std::slice::from_ref(&denied), false),
            Some(Output::Table { .. })
        ));
        assert!(probe_output(&[], false).is_none());
    }
}
