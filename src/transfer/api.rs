//! Only authenticated inventory owners can start, inspect or cancel a task.
//! Parse Core's original bytes before JSON normalization can lose duplicates.
use super::journal::{self, Caller, Intent};
use crate::{
    State,
    account::Session,
    error::{Error, Result},
    web::{self, Id},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{FromRequest, Request, State as App},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use dn7_protocol::transfer::v1::{self, TransferId};
use ring::digest::{self, SHA256};

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/transfers/capabilities", get(capabilities))
        .route("/api/v1/transfers", post(create))
        .route("/api/v1/transfers/status", post(status))
        .route("/api/v1/transfers/reconcile", post(reconcile))
        .route("/api/v1/transfers/{id}", get(inspect).delete(cancel))
}

impl FromRequest<State> for Intent {
    type Rejection = Error;
    async fn from_request(request: Request, state: &State) -> Result<Self> {
        let header = web::one(request.headers(), "idempotency-key")?
            .and_then(|x| x.to_str().ok())
            .ok_or(Error::InvalidInput)?;
        let key = web::canonical_id(header)?;
        let key = digest::digest(&SHA256, key.as_bytes());
        let raw = web::raw_json(request, state).await?;
        let request = v1::decode(&raw).map_err(|_| Error::InvalidInput)?;
        Ok(Self { key, request })
    }
}

async fn capabilities(App(state): App<State>, session: Session) -> Result<Response> {
    let items = session
        .coordinated(&state, |tx, user, _, _, registry| {
            if !registry.node.admitting()
                || !registry.metering.permits(
                    tx,
                    &registry.plans,
                    crate::metering::Service::Files,
                    &user.id,
                )?
            {
                return Ok(Vec::new());
            }
            registry.transfers.capabilities(tx, &user.id)
        })
        .await?;
    Ok(Json(serde_json::json!({"items":items})).into_response())
}
async fn create(App(state): App<State>, session: Session, op: Intent) -> Result<Response> {
    let issued = session
        .coordinated(&state, move |tx, user, login, wall, registry| {
            if !registry.node.admitting()
                || !registry.metering.permits(
                    tx,
                    &registry.plans,
                    crate::metering::Service::Files,
                    &user.id,
                )?
            {
                return Err(Error::RelayUnavailable);
            }
            registry.transfers.create(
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
    let json = v1::encode(&issued).map_err(|_| Error::Unavailable)?;
    Ok((
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/json")],
        json,
    )
        .into_response())
}
async fn status(App(state): App<State>, session: Session, op: Intent) -> Result<Json<v1::Status>> {
    session
        .coordinated(&state, move |tx, user, login, _, _| {
            journal::resolve(
                tx,
                &Caller {
                    owner: user.id,
                    login,
                },
                &op,
            )
        })
        .await
        .map(Json)
}

async fn reconcile(
    App(state): App<State>,
    session: Session,
    op: Intent,
) -> Result<Json<serde_json::Value>> {
    let result = session
        .coordinated(&state, move |tx, user, login, _, _| {
            journal::reconcile(
                tx,
                &Caller {
                    owner: user.id,
                    login,
                },
                &op,
            )
        })
        .await?;
    Ok(Json(match result {
        Some(status) => serde_json::json!({"created":true,"status":status}),
        None => serde_json::json!({"created":false}),
    }))
}

async fn inspect(
    App(state): App<State>,
    session: Session,
    Id(raw): Id,
) -> Result<Json<v1::Status>> {
    let id = raw.parse::<TransferId>().map_err(|_| Error::InvalidInput)?;
    session
        .coordinated(&state, move |tx, user, _, _, _| {
            journal::read(tx, &user.id, id)
        })
        .await
        .map(Json)
}
async fn cancel(
    App(state): App<State>,
    session: Session,
    Id(raw): Id,
    payload: Bytes,
) -> Result<Json<v1::Status>> {
    if !payload.is_empty() {
        return Err(Error::InvalidInput);
    }
    let id = raw.parse::<TransferId>().map_err(|_| Error::InvalidInput)?;
    session
        .coordinated(&state, move |tx, user, _, wall, registry| {
            registry.transfers.cancel(tx, &user.id, id, wall)
        })
        .await
        .map(Json)
}
