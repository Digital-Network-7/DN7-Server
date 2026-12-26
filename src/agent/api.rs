//! The signed-in browser is the only owner channel. Agent credentials cannot
//! access this API and browser credentials never enter the Agent sockets.
use crate::{
    State,
    account::Session,
    error::{Error, Result},
    web,
};
use axum::{
    Json, Router,
    extract::{FromRequest, Request, State as App},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use dn7_protocol::agent::v1::{Body, Direction, FailureCode, Message, decode, encode};

const PREVIEW: &str = "/api/v1/agent/pairing/preview";
const CONFIRM: &str = "/api/v1/agent/pairing/confirm";
const REVOKE: &str = "/api/v1/agent/revoke";

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .merge(super::monitor::routes())
        .route("/api/v1/agent/devices", get(devices))
        .route("/api/v1/agent/routes", get(standby))
        .route(PREVIEW, post(owner))
        .route(CONFIRM, post(owner))
        .route(REVOKE, post(owner))
}

async fn devices(App(state): App<State>, session: Session) -> Result<Response> {
    let (enabled, items) = session
        .coordinated(&state, |tx, user, _, _, registry| {
            Ok((
                registry.agents.enabled(),
                registry.agents.devices(tx, &user.id)?,
            ))
        })
        .await?;
    Ok(Json(serde_json::json!({"enabled":enabled,"items":items})).into_response())
}

async fn standby(App(state): App<State>, session: Session) -> Result<Response> {
    let items = session
        .coordinated(&state, |tx, user, _, _, registry| {
            let bindings = super::storage::devices(tx, &user.id)?;
            let mut items = Vec::with_capacity(bindings.len());
            for (binding, _) in bindings {
                let ready = registry.routes.ready(binding, &mut registry.agents);
                items.push(serde_json::json!({
                    "device_id": binding.device_id,
                    "agent_id": binding.agent_id,
                    "ready": ready
                }));
            }
            Ok(items)
        })
        .await?;
    Ok(Json(serde_json::json!({"items": items})).into_response())
}

struct Operation(Message);

impl FromRequest<State> for Operation {
    type Rejection = Error;
    async fn from_request(request: Request, state: &State) -> Result<Self> {
        let path = request.uri().path().to_owned();
        let bytes = web::raw_json(request, state).await?;
        let message = decode(Direction::OwnerRequest, &bytes).map_err(|_| Error::InvalidInput)?;
        if !matches!(
            (path.as_str(), &message.body),
            (PREVIEW, Body::PairingPreview(_))
                | (CONFIRM, Body::PairingConfirm(_))
                | (REVOKE, Body::Revoke(_))
        ) {
            return Err(Error::InvalidInput);
        }
        Ok(Self(message))
    }
}

async fn owner(
    App(state): App<State>,
    session: Session,
    Operation(request): Operation,
) -> Result<Response> {
    let request_id = request.request_id;
    let (status, json) = session
        .coordinated(&state, move |tx, user, hash, now, registry| {
            let body = registry
                .agents
                .owner(tx, &user.id, hash.as_ref(), now, request.body)?;
            let status = if let Body::OwnerError(error) = &body {
                match error.code {
                    FailureCode::Invalid => StatusCode::BAD_REQUEST,
                    FailureCode::Denied => StatusCode::FORBIDDEN,
                    FailureCode::Conflict => StatusCode::CONFLICT,
                    FailureCode::Busy => StatusCode::TOO_MANY_REQUESTS,
                }
            } else {
                StatusCode::OK
            };
            let json = encode(Direction::OwnerReply, &Message { request_id, body })
                .map_err(|_| Error::Unavailable)?;
            Ok((status, json))
        })
        .await?;
    Ok((status, [(header::CONTENT_TYPE, "application/json")], json).into_response())
}
