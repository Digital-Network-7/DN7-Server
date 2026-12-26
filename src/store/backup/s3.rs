//! Single-attempt, path-style S3 requests for the blocking backup worker.
//! The caller owns the durable multipart journal, retries and end-to-end
//! verification. No request here follows a redirect, deletes or aborts.
use super::{Error, Objects, Result};
use aws_credential_types::Credentials;
use reqwest::{
    StatusCode,
    blocking::{Client as Http, Response},
    header::{CONTENT_LENGTH, CONTENT_RANGE, ETAG, HeaderName},
};
use std::{fmt::Write, io::Read};
use tokio_rustls::rustls;
use url::{Position, Url};

#[cfg(test)]
pub(super) mod fixture;
#[cfg(test)]
mod tests;
mod wire;
mod xml;

const PART: usize = super::transfer::PART as usize;
const SMALL: usize = super::transfer::SINGLE as usize;
const PARTS: usize = super::transfer::MAX_PARTS as usize;
const REPLY: usize = 64 * 1024;

// Neither credentials nor request URLs are suitable for diagnostics.
pub(super) struct Client {
    origin: Url,
    region: String,
    bucket: String,
    credentials: Credentials,
    http: Http,
}

fn segment(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn origin(raw: &str) -> Result<Url> {
    // Check the original authority as well: URL parsers can strip tabs,
    // normalize dot segments and turn backslashes into path separators.
    let authority = raw.strip_prefix("https://").ok_or(Error::Config)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty()
        || authority.len() > 260
        || !authority.is_ascii()
        || authority.contains(['/', '\\', '%', '?', '#', '@'])
        || authority.bytes().any(|c| !c.is_ascii_graphic())
    {
        return Err(Error::Config);
    }
    let url = Url::parse(raw).map_err(|_| Error::Config)?;
    let canonical = &url[Position::BeforeHost..Position::AfterPort];
    if url.port() == Some(0)
        || !authority.eq_ignore_ascii_case(canonical)
            && !authority
                .strip_suffix(":443")
                .is_some_and(|host| url.port().is_none() && host.eq_ignore_ascii_case(canonical))
        || matches!(url.host(), Some(url::Host::Domain(host)) if host.len()>253 || !host.split('.').all(label))
    {
        return Err(Error::Config);
    }
    Ok(url)
}

/// Validate the target before it can claim a durable queue. This does not
/// read credentials, consult platform roots, resolve DNS or connect.
pub(super) fn target(endpoint: &str, region: &str, bucket: &str) -> Result<Url> {
    if !label(region)
        || !(3..=63).contains(&bucket.len())
        || !bucket.split('.').all(label)
        || bucket.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return Err(Error::Config);
    }
    origin(endpoint)
}

fn upload_id(value: &str) -> bool {
    (1..=1024).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn etag(value: &str) -> Result<&str> {
    // Strong opaque entity tag, including both quotes. It need not be MD5.
    if !(3..=256).contains(&value.len())
        || !value.starts_with('"')
        || !value.ends_with('"')
        || !value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|&c| c.is_ascii_graphic() && c != b'"')
    {
        return Err(Error::Remote);
    }
    Ok(value)
}

impl Client {
    pub(super) fn new(
        endpoint: &str,
        region: &str,
        bucket: &str,
        access: String,
        secret: String,
    ) -> Result<Self> {
        Self::build(endpoint, region, bucket, access, secret, || {
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            wire::http(Http::builder(), roots)
        })
    }

    fn build(
        endpoint: &str,
        region: &str,
        bucket: &str,
        access: String,
        secret: String,
        http: impl FnOnce() -> Result<Http>,
    ) -> Result<Self> {
        // Credentials takes ownership of both strings and zeroizes them on drop.
        let credentials = Credentials::new(access, secret, None, None, "backup");
        let origin = target(endpoint, region, bucket)?;
        if !segment(credentials.access_key_id())
            || credentials.access_key_id().len() > 128
            || !(1..=4096).contains(&credentials.secret_access_key().len())
            || !credentials
                .secret_access_key()
                .bytes()
                .all(|c| c.is_ascii_graphic())
        {
            return Err(Error::Config);
        }
        Ok(Self {
            origin,
            bucket: bucket.into(),
            region: region.into(),
            credentials,
            http: http()?,
        })
    }

    fn object(&self, key: &str) -> Result<Url> {
        if key.len() > 1024 || !key.split('/').all(segment) {
            return Err(Error::Config);
        }
        let mut url = self.origin.clone();
        url.set_path(&format!("/{}/{key}", self.bucket));
        Ok(url)
    }

    fn multipart(&self, key: &str, id: &str, number: Option<u16>) -> Result<Url> {
        if !upload_id(id) {
            return Err(Error::Remote);
        }
        let mut url = self.object(key)?;
        // Upload IDs are opaque. Use SigV4's unreserved set on the wire
        // too. Form encoding treats '*' and '~' differently.
        let mut query = match number {
            Some(part) => format!("partNumber={part}&uploadId="),
            None => "uploadId=".to_owned(),
        };
        for byte in id.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                query.push(char::from(byte));
            } else {
                write!(&mut query, "%{byte:02X}").map_err(|_| Error::Limit)?;
            }
        }
        url.set_query(Some(&query));
        Ok(url)
    }
}

fn check_status(actual: StatusCode, expected: StatusCode) -> Result<()> {
    if actual == expected {
        return Ok(());
    }
    Err(match actual.as_u16() {
        404 => Error::NotFound,
        401 | 403 => Error::Authentication,
        408 | 429 | 500 | 502 | 503 | 504 => Error::Transport,
        _ => Error::Remote,
    })
}

fn header(response: &Response, name: HeaderName) -> Result<Option<&str>> {
    let mut values = response.headers().get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(Error::Remote);
    }
    value
        .map(|v| v.to_str().map_err(|_| Error::Remote))
        .transpose()
}

fn read(response: Response, limit: usize) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(Error::Limit);
    }
    let mut data = Vec::new();
    response
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| Error::Transport)?;
    if data.len() > limit {
        return Err(Error::Limit);
    }
    Ok(data)
}

// A gateway's 404 is not proof that the provider forgot a multipart ID.
// Decode only bounded XML errors, retaining the same signed target.
fn object_error(response: Response, reading: bool) -> Result<Error> {
    let status = response.status();
    let target = response.url().clone();
    let (bucket, key) = target
        .path()
        .strip_prefix('/')
        .and_then(|s| s.split_once('/'))
        .ok_or(Error::Remote)?;
    let upload = target
        .query_pairs()
        .find_map(|(k, v)| (k == "uploadId").then_some(v));
    let raw = read(response, REPLY)?;
    // A missing key permits only a conditional create, never a checkpoint reset.
    if raw.is_empty() && reading && status == StatusCode::NOT_FOUND {
        return Ok(Error::NotFound);
    }
    let error = xml::failure(&raw, bucket, key, upload.as_deref());
    Ok(match error {
        Error::ObjectMissing if !reading || status != StatusCode::NOT_FOUND => Error::Remote,
        Error::UploadExpired if status != StatusCode::NOT_FOUND => Error::Remote,
        Error::InvalidPart if status != StatusCode::BAD_REQUEST => Error::Remote,
        other => other,
    })
}

fn uploaded(response: Response) -> Result<String> {
    let tag = etag(header(&response, ETAG)?.ok_or(Error::Remote)?)?.to_owned();
    if !read(response, REPLY)?.is_empty() {
        return Err(Error::Remote);
    }
    Ok(tag)
}

impl Objects for Client {
    fn put(&self, key: &str, body: &[u8]) -> Result<()> {
        if body.len() > SMALL {
            return Err(Error::Limit);
        }
        uploaded(self.send(self.object(key)?, wire::Request::Put(body))?).map(|_| ())
    }

    fn start(&self, key: &str) -> Result<String> {
        let mut url = self.object(key)?;
        url.set_query(Some("uploads="));
        let body = read(self.send(url, wire::Request::Start)?, REPLY)?;
        xml::initiated(&body, &self.bucket, key)
    }

    fn part(&self, key: &str, id: &str, number: u16, body: &[u8]) -> Result<String> {
        if body.is_empty() || body.len() > PART || !(1..=PARTS).contains(&usize::from(number)) {
            return Err(Error::Limit);
        }
        let url = self.multipart(key, id, Some(number))?;
        uploaded(self.send(url, wire::Request::Part(body))?)
    }

    fn complete(&self, key: &str, id: &str, etags: &[String]) -> Result<()> {
        let url = self.multipart(key, id, None)?;
        let request = xml::completion(etags)?;
        let response = read(
            self.send(url, wire::Request::Complete(request.as_bytes()))?,
            REPLY,
        )?;
        xml::completed(&response, &self.bucket, key, id)
    }

    fn get_small(&self, key: &str, limit: usize) -> Result<Vec<u8>> {
        if limit > SMALL {
            return Err(Error::Limit);
        }
        let response = self.send(self.object(key)?, wire::Request::Get)?;
        read(response, limit)
    }

    fn range(&self, key: &str, offset: u64, count: usize, total: u64) -> Result<Vec<u8>> {
        if !(1..=PART).contains(&count) || total > PART as u64 * PARTS as u64 {
            return Err(Error::Limit);
        }
        let end = offset
            .checked_add(count as u64)
            .filter(|end| *end <= total)
            .ok_or(Error::Limit)?
            - 1;
        let range = format!("{offset}-{end}");
        let response = self.send(
            self.object(key)?,
            wire::Request::Range(&format!("bytes={range}")),
        )?;
        if header(&response, CONTENT_RANGE)? != Some(&format!("bytes {range}/{total}"))
            || header(&response, CONTENT_LENGTH)? != Some(&count.to_string())
        {
            return Err(Error::Integrity);
        }
        let body = read(response, count)?;
        if body.len() != count {
            return Err(Error::Integrity);
        }
        Ok(body)
    }
}
