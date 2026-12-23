//! Same-origin browser requests. The raw V1 body goes straight to Core so
//! duplicate fields and malformed numeric tokens cannot disappear in a round trip.

use super::registry::{Caller, Operation};
use crate::{
    State,
    account::Session,
    error::{Error, Result},
    web::{Id, canonical_id, one},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{FromRequest, Request, State as App},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use dn7_protocol::{
    types::{SequenceNumber, SessionId},
    v1::http::{self, Issued},
};
use ring::digest::{self, SHA256};

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/sessions/capabilities", get(capabilities))
        .route("/api/v1/sessions", post(create))
        .route("/api/v1/sessions/status", post(status))
        .route("/api/v1/sessions/replace", post(replace))
        .route("/api/v1/sessions/{id}", delete(revoke))
}

fn required<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    one(headers, name)?
        .and_then(|h| h.to_str().ok())
        .ok_or(Error::InvalidInput)
}

impl FromRequest<State> for Operation {
    type Rejection = Error;
    async fn from_request(request: Request, state: &State) -> Result<Self> {
        let headers = request.headers();
        if !one(headers, "content-type")?
            .and_then(|h| h.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
            })
        {
            return Err(Error::UnsupportedMediaType);
        }
        let raw = canonical_id(required(headers, "idempotency-key")?)?;
        let key = digest::digest(&SHA256, raw.as_bytes());
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|e| match e.status() {
                StatusCode::PAYLOAD_TOO_LARGE => Error::PayloadTooLarge,
                _ => Error::InvalidInput,
            })?;
        let request = http::decode_request(&bytes).map_err(|_| Error::InvalidInput)?;
        Ok(Self { key, request })
    }
}

fn grant(status: StatusCode, issued: Issued) -> Result<Response> {
    let json = http::encode_issued(&issued).map_err(|_| Error::Unavailable)?;
    Ok((status, [(header::CONTENT_TYPE, "application/json")], json).into_response())
}

async fn capabilities(App(state): App<State>, session: Session) -> Result<Response> {
    let items = session
        .coordinated(&state, |tx, user, login, _, registry| {
            registry.capabilities(
                tx,
                &Caller {
                    owner: user.id,
                    login,
                },
            )
        })
        .await?;
    Ok(Json(serde_json::json!({"items":items})).into_response())
}

async fn create(App(state): App<State>, session: Session, op: Operation) -> Result<Response> {
    let issued = session
        .coordinated(&state, move |tx, user, login, wall, registry| {
            registry.create(
                tx,
                &Caller {
                    owner: user.id,
                    login,
                },
                op,
                wall,
            )
        })
        .await?;
    grant(StatusCode::CREATED, issued)
}

async fn status(App(state): App<State>, session: Session, op: Operation) -> Result<Response> {
    let status = session
        .coordinated(&state, move |tx, user, login, _, registry| {
            registry.status(
                tx,
                &Caller {
                    owner: user.id,
                    login,
                },
                &op,
            )
        })
        .await?;
    Ok(Json(status).into_response())
}

async fn replace(
    App(state): App<State>,
    session: Session,
    headers: HeaderMap,
    op: Operation,
) -> Result<Response> {
    let generation = required(&headers, "x-ticket-generation")?
        .parse::<SequenceNumber>()
        .map_err(|_| Error::InvalidInput)?;
    if generation.get() == 0 {
        return Err(Error::InvalidInput);
    }
    let issued = session
        .coordinated(&state, move |tx, user, login, wall, registry| {
            registry.replace(
                tx,
                &Caller {
                    owner: user.id,
                    login,
                },
                op,
                generation,
                wall,
            )
        })
        .await?;
    grant(StatusCode::OK, issued)
}

async fn revoke(
    App(state): App<State>,
    session: Session,
    Id(raw): Id,
    payload: Bytes,
) -> Result<StatusCode> {
    if !payload.is_empty() {
        return Err(Error::InvalidInput);
    }
    let id = raw.parse::<SessionId>().map_err(|_| Error::InvalidInput)?;
    session
        .coordinated(&state, move |tx, user, login, wall, registry| {
            registry.cancel(
                tx,
                &Caller {
                    owner: user.id,
                    login,
                },
                id,
                wall,
            )
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
