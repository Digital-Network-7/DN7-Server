//! Shared browser boundary. The service trusts no forwarding headers.

use crate::{
    StartupError, State,
    error::{Error, Result},
};
use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, MatchedPath, Path, Query, Request, State as App},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, de::DeserializeOwned};
use uuid::Uuid;

pub(crate) fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(Error::InvalidInput);
    }
    Ok(first)
}

pub(crate) const API_HOST: &str = "api.dn7.cn";
static APP_ORIGIN: HeaderValue = HeaderValue::from_static("https://app.dn7.cn");
const ALLOWED_HEADERS: &str =
    "Accept, Content-Type, If-Match, X-CSRF-Token, Idempotency-Key, X-Ticket-Generation";

#[derive(Clone)]
pub(crate) enum Browser {
    SameOrigin(HeaderValue),
    WebApp,
}

impl Browser {
    pub(crate) fn origin(&self) -> std::result::Result<&str, StartupError> {
        let origin = match self {
            Self::SameOrigin(origin) => origin,
            Self::WebApp => &APP_ORIGIN,
        };
        origin.to_str().map_err(|_| StartupError::InvalidOrigin)
    }
}

fn same_origin(origin: &HeaderValue, req: &Request) -> Result<()> {
    let headers = req.headers();
    if req
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|p| p.as_str().starts_with("/admin/"))
    {
        let authority = origin
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("https://"))
            .ok_or(Error::OriginDenied)?;
        if one(headers, "host")?.map(HeaderValue::as_bytes) != Some(authority.as_bytes()) {
            return Err(Error::OriginDenied);
        }
    }
    let supplied = one(headers, "origin")?;
    if supplied.is_some_and(|value| value != origin)
        || (supplied.is_none() && !matches!(*req.method(), Method::GET | Method::HEAD))
    {
        return Err(Error::OriginDenied);
    }
    if one(headers, "sec-fetch-site")?.is_some_and(|v| v != "same-origin" && v != "none") {
        return Err(Error::OriginDenied);
    }
    Ok(())
}

fn check_request(browser: &Browser, req: &Request) -> Result<()> {
    let path = req.extensions().get::<MatchedPath>().map(|p| p.as_str());
    let headers = req.headers();
    let mut read = req.method() == Method::GET;
    match browser {
        Browser::SameOrigin(origin) => same_origin(origin, req)?,
        Browser::WebApp => {
            if !path.is_some_and(|p| p.starts_with("/api/v1/")) {
                return Err(Error::NotFound);
            }
            if req.uri().authority().is_some()
                || one(headers, "host")?.is_none_or(|v| v != API_HOST)
                || one(headers, "origin")? != Some(&APP_ORIGIN)
                || one(headers, "sec-fetch-site")?.is_none_or(|v| v != "same-site")
            {
                return Err(Error::OriginDenied);
            }
            if req.method() == Method::OPTIONS {
                read = one(headers, "access-control-request-method")?.is_some_and(|v| v == "GET");
            } else if !matches!(
                *req.method(),
                Method::GET | Method::POST | Method::PUT | Method::DELETE
            ) {
                return Err(Error::MethodNotAllowed);
            }
        }
    }
    if req.uri().query().is_some()
        && (!read
            || !matches!(
                path,
                Some(
                    "/api/v1/devices"
                        | "/api/v1/identities"
                        | "/api/v1/snippets"
                        | "/api/v1/account/usage"
                        | "/api/v1/agent/devices"
                        | "/api/v1/agent/routes"
                        | "/api/v1/agent/monitoring/{agent_id}"
                        | "/api/v1/networks/{id}/requests"
                        | "/api/v1/account/logins"
                        | "/admin/v1/accounts"
                        | "/admin/v1/operators"
                        | "/admin/v1/audit"
                )
            ))
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn credentials(headers: &mut HeaderMap) {
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, APP_ORIGIN.clone());
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
}

fn requested_method(headers: &HeaderMap) -> Result<HeaderValue> {
    let method = one(headers, "access-control-request-method")?.ok_or(Error::OriginDenied)?;
    if !matches!(method.as_bytes(), b"GET" | b"POST" | b"PUT" | b"DELETE")
        || headers.contains_key("access-control-request-private-network")
    {
        return Err(Error::OriginDenied);
    }
    if let Some(names) = one(headers, "access-control-request-headers")? {
        let names = names.to_str().map_err(|_| Error::OriginDenied)?;
        if !names.split(',').all(|name| {
            ALLOWED_HEADERS
                .split(", ")
                .any(|v| v.eq_ignore_ascii_case(name.trim_ascii()))
        }) {
            return Err(Error::OriginDenied);
        }
    }
    Ok(method.clone())
}

/// Axum sets Allow on the method fallback after the route middleware has run.
/// Check it without ever dispatching the requested write or authenticating OPTIONS.
pub(crate) async fn preflight(req: Request, next: Next) -> Response {
    let options = req.method() == Method::OPTIONS;
    let requested = options.then(|| requested_method(req.headers()));
    let response = next.run(req).await;
    let Some(requested) = requested else {
        return response;
    };
    if response.status() != StatusCode::METHOD_NOT_ALLOWED {
        return response;
    }
    let allowed = response
        .headers()
        .get(header::ALLOW)
        .and_then(|v| v.to_str().ok());
    let method = match requested {
        Ok(method)
            if allowed.is_some_and(|list| list.split(',').any(|v| method == v.trim_ascii())) =>
        {
            method
        }
        _ => return hardened(Error::OriginDenied.into_response()),
    };
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    credentials(headers);
    headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, method);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(ALLOWED_HEADERS),
    );
    headers.insert(
        header::VARY,
        HeaderValue::from_static(
            "Origin, Sec-Fetch-Site, Access-Control-Request-Method, Access-Control-Request-Headers",
        ),
    );
    hardened(response)
}

pub(crate) async fn gate(App(browser): App<Browser>, req: Request, next: Next) -> Response {
    if let Err(e) = check_request(&browser, &req) {
        return hardened(e.into_response());
    }
    let actual = matches!(browser, Browser::WebApp) && req.method() != Method::OPTIONS;
    let mut response = next.run(req).await;
    if actual {
        let headers = response.headers_mut();
        credentials(headers);
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("ETag, Retry-After"),
        );
        headers.append(
            header::VARY,
            HeaderValue::from_static("Origin, Sec-Fetch-Site"),
        );
    }
    hardened(response)
}

fn hardened(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

pub(crate) struct Payload<T>(pub T);
impl<T: DeserializeOwned + Send> FromRequest<State> for Payload<T> {
    type Rejection = Error;
    async fn from_request(req: Request, state: &State) -> Result<Self> {
        one(req.headers(), "content-type")?;
        let Json(crate::json::Object(input)) =
            Json::<crate::json::Object<T>>::from_request(req, state)
                .await
                .map_err(|e| match e.status() {
                    StatusCode::PAYLOAD_TOO_LARGE => Error::PayloadTooLarge,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE => Error::UnsupportedMediaType,
                    _ => Error::InvalidInput,
                })?;
        Ok(Self(input))
    }
}

pub(crate) struct Id(pub String);
impl FromRequestParts<State> for Id {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, state: &State) -> Result<Self> {
        let Path(id) = Path::<String>::from_request_parts(parts, state)
            .await
            .map_err(|_| Error::InvalidInput)?;
        Ok(Self(canonical_id(&id)?))
    }
}

pub(crate) fn canonical_id(value: &str) -> Result<String> {
    let id = Uuid::try_parse(value).map_err(|_| Error::InvalidInput)?;
    if id.get_version() != Some(uuid::Version::Random)
        || id.get_variant() != uuid::Variant::RFC4122
        || id.to_string() != value
    {
        return Err(Error::InvalidInput);
    }
    Ok(id.to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: Option<String>,
}

pub(crate) struct After(pub String);
impl FromRequestParts<State> for After {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, state: &State) -> Result<Self> {
        let Query(cursor) = Query::<Cursor>::from_request_parts(parts, state)
            .await
            .map_err(|_| Error::InvalidInput)?;
        Ok(Self(
            cursor
                .after
                .as_deref()
                .map(canonical_id)
                .transpose()?
                .unwrap_or_default(),
        ))
    }
}

pub(crate) struct Revision(pub i64);
impl FromRequestParts<State> for Revision {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, _: &State) -> Result<Self> {
        let value = one(&parts.headers, "if-match")?
            .ok_or(Error::PreconditionRequired)?
            .to_str()
            .map_err(|_| Error::InvalidInput)?;
        let n = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .and_then(|v| v.parse::<i64>().ok())
            .ok_or(Error::InvalidInput)?;
        if !(1..=9_007_199_254_740_991).contains(&n) || value != format!("\"{n}\"") {
            return Err(Error::InvalidInput);
        }
        Ok(Self(n))
    }
}

/// Keep raw JSON for protocol codecs. Deserializing into a JSON value first
/// would discard duplicate fields and original numeric spellings.
pub(crate) async fn raw_json(request: Request, state: &State) -> Result<axum::body::Bytes> {
    if !one(request.headers(), "content-type")?
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(Error::UnsupportedMediaType);
    }
    axum::body::Bytes::from_request(request, state)
        .await
        .map_err(|e| match e.status() {
            StatusCode::PAYLOAD_TOO_LARGE => Error::PayloadTooLarge,
            _ => Error::InvalidInput,
        })
}
