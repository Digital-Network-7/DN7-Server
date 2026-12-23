//! Validate the saved spelling. Egress checks at dial time are still required.

use crate::error::{Error, Result};
use axum::http::HeaderValue;
use std::net::IpAddr;
use url::Url;

pub(crate) fn origin(raw: &str) -> Option<HeaderValue> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.origin().ascii_serialization() != raw
        || url.host_str()?.contains('*')
        || url.port() == Some(0)
        || (url.scheme() != "https" && url.host_str()? != "localhost")
    {
        return None;
    }
    HeaderValue::from_str(raw).ok()
}

pub(crate) fn label(value: &str, min: usize, max: usize) -> Result<String> {
    let trimmed = value.trim();
    if !(min..=max).contains(&trimmed.chars().count())
        || value.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(Error::InvalidInput);
    }
    Ok(trimmed.to_string())
}

// Core V1 permits canonical IP literals and ASCII DNS names. Avoid URL
// parser reinterpretation of hostnames ending in a numeric IPv4 label.
pub(crate) fn host(value: &str) -> Result<String> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let last = value.rsplit('.').next().unwrap_or("");
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        || !valid_domain(value)
    {
        return Err(Error::InvalidInput);
    }
    Ok(value.to_ascii_lowercase())
}

fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && idna::domain_to_ascii_cow(value.as_bytes(), idna::AsciiDenyList::URL)
            .is_ok_and(|ascii| ascii.eq_ignore_ascii_case(value))
}

pub(crate) fn email(raw: &str) -> Result<String> {
    let address = raw.trim().to_ascii_lowercase();
    let (name, domain) = address.split_once('@').ok_or(Error::InvalidInput)?;
    if address.len() > 254
        || !(1..=64).contains(&name.len())
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b))
        || !domain.contains('.')
        || !valid_domain(domain)
    {
        return Err(Error::InvalidInput);
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_browser_origins_are_accepted() {
        for allowed in [
            "https://app.example.invalid",
            "https://localhost:5173",
            "http://localhost:5173",
        ] {
            assert!(origin(allowed).is_some());
        }
        for denied in [
            "https://app.example.invalid/",
            "https://app.example.invalid:443",
            "https://name@app.example.invalid",
            "https://*.example.invalid",
            "https://app.example.invalid:0",
            "https://app.example.invalid#fragment",
            "http://127.0.0.1:5173",
            "http://example.invalid",
            "null",
            "file:///tmp/test",
        ] {
            assert!(origin(denied).is_none());
        }
    }

    #[test]
    fn targets_preserve_dns_and_ip_semantics_without_url_parsing() {
        assert_eq!(
            host("Server.Example.Invalid").unwrap(),
            "server.example.invalid"
        );
        assert_eq!(host("2001:0db8::1").unwrap(), "2001:db8::1");
        assert_eq!(host("192.0.2.12").unwrap(), "192.0.2.12");
        assert!(host("xn--fsqu00a.example.invalid").is_ok());
        for bad in [
            "host:22",
            "[2001:db8::1]",
            "ssh://dev.example.invalid",
            "dev.example.invalid/path",
            "abc.0xff",
            "dev.example.invalid.",
            "127.1",
            "01.0.0.1",
            "host.0x",
            "host.0",
            "user@host",
            "*.invalid",
            "%65xample.invalid",
            "-host.invalid",
            "host-.invalid",
            "xn--a.invalid",
            "a..b",
            "fe80::1%en0",
            "\u{202e}unsafe.invalid",
        ] {
            assert!(host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn account_names_are_canonical_before_constraint_checks() {
        assert_eq!(
            email("  E+Label@EXAMPLE.invalid ").unwrap(),
            "e+label@example.invalid"
        );
        for bad in [
            "",
            "x",
            "a@b",
            "a..b@c.d",
            "a@b@@c",
            "@localhost.test",
            ".user@example.invalid",
            "user.@example.invalid",
            "a@a-.invalid",
            "a@.invalid",
        ] {
            assert!(email(bad).is_err());
        }
    }
}
