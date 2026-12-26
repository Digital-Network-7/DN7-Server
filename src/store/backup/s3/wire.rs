//! Bind the S3 signature to the final path, query, byte range and payload.
use super::{Client, Error, Http, Response, Result, Url, check_status, header, rustls};
use aws_sigv4::{
    http_request::{
        PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
        UriPathNormalizationMode, sign,
    },
    sign::v4,
};
use reqwest::{
    Method, StatusCode,
    blocking::{ClientBuilder, Request as Signed},
    header::{
        ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_RANGE, HeaderName, HeaderValue,
    },
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

const CONNECT: Duration = Duration::from_secs(15);
const UPLOAD: Duration = Duration::from_secs(180);
const MERGE: Duration = Duration::from_secs(300);
const DOWNLOAD: Duration = Duration::from_secs(300);

pub(super) fn http(builder: ClientBuilder, roots: rustls::RootCertStore) -> Result<Http> {
    if roots.is_empty() {
        return Err(Error::Config);
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| Error::Config)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    builder
        .use_preconfigured_tls(tls)
        .https_only(true)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .connect_timeout(CONNECT)
        .build()
        .map_err(|_| Error::Config)
}

pub(super) enum Request<'a> {
    Put(&'a [u8]),
    Part(&'a [u8]),
    Start,
    Complete(&'a [u8]),
    Get,
    Range(&'a str),
}

impl Client {
    fn signed(&self, url: Url, action: Request<'_>) -> Result<Signed> {
        let (method, body, extra, timeout): (_, &[u8], _, _) = match action {
            Request::Put(data) | Request::Part(data) => (Method::PUT, data, None, UPLOAD),
            Request::Start => (Method::POST, &[], None, UPLOAD),
            Request::Complete(xml) => (
                Method::POST,
                xml,
                Some(("content-type", "application/xml")),
                MERGE,
            ),
            Request::Get => (Method::GET, &[], None, DOWNLOAD),
            Request::Range(range) => (Method::GET, &[], Some(("range", range)), DOWNLOAD),
        };
        // Multipart parts are private to their upload ID. Only the final
        // object write (single PUT or Complete) may claim the public key.
        let condition = matches!(action, Request::Put(_) | Request::Complete(_))
            .then_some(("if-none-match", "*"));
        let mut settings = SigningSettings::default();
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        let identity = self.credentials.clone().into();
        let now = SystemTime::now();
        if now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::Clock)?
            .as_secs()
            >= 253_402_300_800
        {
            return Err(Error::Clock);
        }
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name("s3")
            .time(now)
            .settings(settings)
            .build()
            .map_err(|_| Error::Config)?
            .into();
        let unsigned = SignableRequest::new(
            method.as_str(),
            url.as_str(),
            extra.into_iter().chain(condition),
            SignableBody::Bytes(body),
        )
        .map_err(|_| Error::Config)?;
        let (signed, _) = sign(unsigned, &params)
            .map_err(|_| Error::Authentication)?
            .into_parts();
        if !signed.params().is_empty() {
            return Err(Error::Config);
        }
        let mut request = self
            .http
            .request(method, url)
            .timeout(timeout)
            .header(ACCEPT_ENCODING, "identity");
        for (name, value) in extra.into_iter().chain(condition) {
            request = request.header(name, value);
        }
        for (name, value) in signed.headers() {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::Config)?;
            let mut value = HeaderValue::from_str(value).map_err(|_| Error::Config)?;
            if name == AUTHORIZATION {
                value.set_sensitive(true);
            }
            request = request.header(name, value);
        }
        if !matches!(action, Request::Get | Request::Range(_)) {
            request = request.body(body.to_owned());
        }
        request.build().map_err(|_| Error::Config)
    }

    pub(super) fn send(&self, url: Url, action: Request<'_>) -> Result<Response> {
        let partial = matches!(action, Request::Range(_));
        self.execute(self.signed(url, action)?, partial)
    }

    fn execute(&self, request: Signed, partial: bool) -> Result<Response> {
        let creating = request.headers().contains_key("if-none-match");
        let reading = request.method() == Method::GET;
        let response = self.http.execute(request).map_err(|_| Error::Transport)?;
        let status = response.status();
        if creating && matches!(status.as_u16(), 409 | 412) {
            return Err(Error::RemoteConflict);
        }
        if matches!(status.as_u16(), 400 | 404) {
            return Err(super::object_error(response, reading)?);
        }
        check_status(
            response.status(),
            if partial {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            },
        )?;
        if header(&response, CONTENT_ENCODING)?.is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
            || !partial && header(&response, CONTENT_RANGE)?.is_some()
        {
            return Err(Error::Remote);
        }
        Ok(response)
    }
}

#[test]
fn per_operation_deadlines_and_a_stalled_tls_peer() {
    let (client, peer) = super::fixture::serve(vec![vec![]]);
    let url = client.object("test-server/blob").unwrap();
    for (action, seconds) in [
        (Request::Put(b"x"), 180),
        (Request::Part(b"x"), 180),
        (Request::Start, 180),
        (Request::Complete(b"<CompleteMultipartUpload/>"), 300),
        (Request::Get, 300),
        (Request::Range("bytes=0-1"), 300),
    ] {
        let request = client.signed(url.clone(), action).unwrap();
        assert_eq!(request.timeout(), Some(&Duration::from_secs(seconds)));
        assert!(request.headers()[AUTHORIZATION].is_sensitive());
    }
    let mut request = client.signed(url, Request::Get).unwrap();
    *request.timeout_mut() = Some(Duration::from_secs(1));
    assert_eq!(client.execute(request, false).err(), Some(Error::Transport));
    assert_eq!(peer.join().unwrap().len(), 1);
}

#[test]
fn storage_writes_sign_the_create_only_condition_for_objects_and_completion() {
    let (client, peer) = super::fixture::serve(vec![]);
    let url = client.object("test-server/backup").unwrap();
    for action in [Request::Put(b"a"), Request::Complete(b"<request/>")] {
        let req = client.signed(url.clone(), action).unwrap();
        assert_eq!(req.headers().get("if-none-match").unwrap(), "*");
        assert!(
            req.headers()[AUTHORIZATION]
                .to_str()
                .unwrap()
                .contains(";if-none-match;")
        );
    }
    assert_eq!(peer.join().unwrap().len(), 0);
}
