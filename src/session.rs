//! Independent access tokens and CSRF scopes for the user and operator APIs.
use crate::{
    State,
    error::{Error, Result},
    passwords::random,
    web::one,
};
use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, HeaderValue, Method, header, request::Parts},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest::{self, SHA256},
    hmac,
};
use zeroize::Zeroizing;

pub(crate) struct Token<const ADMIN: bool>(Zeroizing<[u8; 32]>);
pub(crate) type Session = Token<false>;

impl<const ADMIN: bool> Token<ADMIN> {
    const COOKIE: &str = if ADMIN {
        "__Host-dn7_admin"
    } else {
        "__Host-dn7_session"
    };
    const CSRF: &[u8] = if ADMIN {
        b"dn7-server/admin-csrf/v1"
    } else {
        b"dn7-server/browser-csrf/v1"
    };

    pub(crate) fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random()?)))
    }

    pub(crate) fn previous(headers: &HeaderMap) -> Result<Option<digest::Digest>> {
        // A fresh credential can replace a damaged HttpOnly cookie, but an
        // ambiguous duplicate is never safe to interpret.
        match Self::read(headers) {
            Ok(Some(session)) => Ok(Some(session.digest())),
            Ok(None) | Err(Error::Unauthorized) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn read(headers: &HeaderMap) -> Result<Option<Self>> {
        let mut found = None;
        for header in headers.get_all(header::COOKIE) {
            let cookies = header.to_str().map_err(|_| Error::InvalidInput)?;
            for cookie in cookies.split(';') {
                let Some((name, value)) = cookie.trim().split_once('=') else {
                    continue;
                };
                if name != Self::COOKIE {
                    continue;
                }
                if found.is_some() {
                    return Err(Error::InvalidInput);
                }
                found = Some(value);
            }
        }
        let Some(value) = found else { return Ok(None) };
        let mut token = Zeroizing::new([0_u8; 32]);
        if URL_SAFE_NO_PAD.decode_slice(value, token.as_mut()).ok() != Some(32) {
            return Err(Error::Unauthorized);
        }
        Ok(Some(Self(token)))
    }

    pub(crate) fn digest(&self) -> digest::Digest {
        digest::digest(&SHA256, self.0.as_ref())
    }

    fn csrf_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref())
    }

    pub(crate) fn csrf(&self) -> String {
        URL_SAFE_NO_PAD.encode(hmac::sign(&self.csrf_key(), Self::CSRF))
    }

    fn check_csrf(&self, headers: &HeaderMap) -> Result<()> {
        let token = one(headers, "x-csrf-token")?.ok_or(Error::CsrfInvalid)?;
        let mut bytes = [0_u8; 32];
        if URL_SAFE_NO_PAD
            .decode_slice(token.as_bytes(), &mut bytes)
            .ok()
            != Some(32)
        {
            return Err(Error::CsrfInvalid);
        }
        hmac::verify(&self.csrf_key(), Self::CSRF, &bytes).map_err(|_| Error::CsrfInvalid)
    }

    pub(crate) fn header(&self, ttl: i64) -> Result<HeaderValue> {
        let value = if ttl == 0 {
            String::new()
        } else {
            URL_SAFE_NO_PAD.encode(self.0.as_ref())
        };
        let raw = format!(
            "{}={value}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Strict",
            Self::COOKIE
        );
        let mut header = HeaderValue::from_str(&raw).map_err(|_| Error::Unavailable)?;
        header.set_sensitive(true);
        Ok(header)
    }
}

impl<const ADMIN: bool> FromRequestParts<State> for Token<ADMIN> {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, _: &State) -> Result<Self> {
        let session = Self::read(&parts.headers)?.ok_or(Error::Unauthorized)?;
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            session.check_csrf(&parts.headers)?;
        }
        Ok(session)
    }
}
