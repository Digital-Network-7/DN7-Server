//! The signed-in browser is the only owner channel. Agent credentials cannot
//! access this API and browser credentials never enter the Agent sockets.
use super::{Registry, storage};
use crate::{
    State,
    account::Session,
    error::{Error, Result},
    web,
};
use axum::{
    Json, Router,
    extract::{FromRequest, RawQuery, Request, State as App},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use dn7_protocol::agent::v1::{Body, Direction, FailureCode, Message, decode, encode};
use dn7_protocol::types::DeviceId;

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

enum Selection {
    After(String),
    From(String),
    Online,
}

impl Selection {
    fn parse(raw: Option<String>) -> Result<Self> {
        match raw.as_deref() {
            None => Ok(Self::After(String::new())),
            Some("online=1") => Ok(Self::Online),
            Some(value) => match value.split_once('=') {
                Some(("after", id)) => Ok(Self::After(web::canonical_id(id)?)),
                Some(("from", id)) => Ok(Self::From(web::canonical_id(id)?)),
                _ => Err(Error::InvalidInput),
            },
        }
    }

    fn list(
        &self,
        tx: &rusqlite::Transaction<'_>,
        owner: &str,
        agents: &mut Registry,
    ) -> Result<storage::Page> {
        match self {
            Self::After(id) => storage::devices(tx, owner, id, false),
            Self::From(id) => storage::devices(tx, owner, id, true),
            Self::Online => storage::online(tx, owner, &agents.online_bindings()),
        }
    }
}

// A response that fits on one page keeps the exact original shape.
#[derive(serde::Serialize)]
struct List<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<DeviceId>,
}

async fn devices(
    App(state): App<State>,
    session: Session,
    RawQuery(raw): RawQuery,
) -> Result<Response> {
    let selection = Selection::parse(raw)?;
    let data = session
        .coordinated(&state, move |tx, user, _, _, registry| {
            let agents = &mut registry.agents;
            let page = selection.list(tx, &user.id, agents)?;
            Ok(List {
                enabled: Some(agents.enabled()),
                items: page
                    .items
                    .into_iter()
                    .map(|item| agents.device(item))
                    .filter(|device| !matches!(selection, Selection::Online) || device.online)
                    .collect(),
                next_cursor: page.next,
            })
        })
        .await?;
    Ok(Json(data).into_response())
}

async fn standby(
    App(state): App<State>,
    session: Session,
    RawQuery(raw): RawQuery,
) -> Result<Response> {
    let selection = Selection::parse(raw)?;
    let data = session
        .coordinated(&state, move |tx, user, _, _, registry| {
            let page = selection.list(tx, &user.id, &mut registry.agents)?;
            let mut items = Vec::with_capacity(page.items.len());
            for (binding, _) in page.items {
                let ready = registry.routes.ready(binding, &mut registry.agents);
                items.push(serde_json::json!({
                    "device_id":binding.device_id, "agent_id":binding.agent_id, "ready":ready
                }));
            }
            Ok(List {
                enabled: None,
                items,
                next_cursor: page.next,
            })
        })
        .await?;
    Ok(Json(data).into_response())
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
