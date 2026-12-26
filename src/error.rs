//! Error bodies intentionally omit supplied values, headers, SQL and OS errors.

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;

pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    InvalidInput,
    InvalidCredentials,
    CurrentPasswordInvalid,
    Unauthorized,
    Forbidden,
    OriginDenied,
    CsrfInvalid,
    NotFound,
    MethodNotAllowed,
    EmailTaken,
    RenameSpent,
    NameYearChanged,
    ReleaseRequired,
    VerificationInvalid,
    InboxLocked,
    NetworkRegion,
    NetworkLimit,
    NetworkName,
    IdentityInUse,
    SnippetLimit,
    InvalidIdentity,
    SessionDenied,
    TransferDenied,
    OperationConflict,
    RelayUnavailable,
    VersionConflict,
    PayloadTooLarge,
    UnsupportedMediaType,
    PreconditionRequired,
    RateLimited,
    BrowserClockBehind,
    /// Internal signal for background jobs before any transaction has begun.
    WriterBusy,
    Unavailable,
}

impl Error {
    fn code(self) -> (StatusCode, &'static str) {
        use Error::*;
        match self {
            InvalidInput => (StatusCode::BAD_REQUEST, "invalid_input"),
            InvalidCredentials => (StatusCode::UNAUTHORIZED, "invalid_credentials"),
            CurrentPasswordInvalid => (StatusCode::FORBIDDEN, "current_password_invalid"),
            Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            OriginDenied => (StatusCode::FORBIDDEN, "origin_denied"),
            CsrfInvalid => (StatusCode::FORBIDDEN, "csrf_invalid"),
            NotFound => (StatusCode::NOT_FOUND, "not_found"),
            MethodNotAllowed => (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
            RenameSpent => (StatusCode::CONFLICT, "rename_spent"),
            NameYearChanged => (StatusCode::PRECONDITION_FAILED, "name_year_changed"),
            ReleaseRequired => (StatusCode::CONFLICT, "release_required"),
            VerificationInvalid => (StatusCode::BAD_REQUEST, "verification_invalid"),
            NetworkRegion => (StatusCode::FORBIDDEN, "network_region"),
            NetworkLimit => (StatusCode::CONFLICT, "network_limit"),
            NetworkName => (StatusCode::CONFLICT, "network_name_taken"),
            InboxLocked => (StatusCode::FORBIDDEN, "inbox_locked"),
            EmailTaken => (StatusCode::CONFLICT, "email_taken"),
            SnippetLimit => (StatusCode::CONFLICT, "snippet_limit"),
            IdentityInUse => (StatusCode::CONFLICT, "identity_in_use"),
            SessionDenied => (StatusCode::FORBIDDEN, "session_denied"),
            TransferDenied => (StatusCode::FORBIDDEN, "transfer_denied"),
            OperationConflict => (StatusCode::CONFLICT, "operation_conflict"),
            RelayUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "relay_unavailable"),
            InvalidIdentity => (StatusCode::CONFLICT, "invalid_identity"),
            VersionConflict => (StatusCode::PRECONDITION_FAILED, "version_conflict"),
            PayloadTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
            UnsupportedMediaType => (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type"),
            PreconditionRequired => (StatusCode::PRECONDITION_REQUIRED, "precondition_required"),
            RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            Unavailable | BrowserClockBehind | WriterBusy => {
                (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
            }
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = self.code();
        let mut response = (status, Json(json!({"error":{"code":code}}))).into_response();
        if self == Self::RateLimited {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
        response
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}
