use super::*;
use crate::{
    State,
    account::{Session, time},
    agent::Registry,
    web::{Id, Payload, Revision},
};
use axum::{
    Json, Router,
    extract::{Query, State as App, rejection::QueryRejection},
    routing::get,
};
use dn7_protocol::agent::v1::Binding;
use serde::Deserialize;
use serde_json::{Value, json};

pub(in crate::agent) fn routes() -> Router<State> {
    Router::new().route("/api/v1/agent/monitoring/{agent_id}", get(read).put(update))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Window {
    #[serde(default)]
    period: history::Period,
    before: Option<String>,
}
impl Window {
    fn cursor(&self) -> Result<Option<i64>> {
        self.before
            .as_ref()
            .map(|s| {
                s.parse::<i64>()
                    .ok()
                    .filter(|n| *n > 0 && n.to_string() == *s)
                    .ok_or(Error::InvalidInput)
            })
            .transpose()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    enabled: bool,
    cpu_percent: u8,
    memory_percent: u8,
    disk_percent: u8,
    confirm: bool,
}

fn authorize(tx: &Transaction<'_>, uid: &str, id: &str) -> Result<Binding> {
    let device: String = tx
        .query_row(
            "SELECT device_id FROM agent_bindings
        WHERE agent_id=? AND owner_id=? AND revoked_at IS NULL",
            params![id, uid],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(Binding {
        device_id: device.parse().map_err(|_| Error::Unavailable)?,
        agent_id: id.parse().map_err(|_| Error::Unavailable)?,
    })
}

fn snapshot(
    tx: &Transaction<'_>,
    agents: &mut Registry,
    binding: Binding,
    now: i64,
    window: Window,
) -> Result<Json<Value>> {
    let id = binding.agent_id.to_string();
    let current = settings(tx, &id)?;
    let capability = agents.reporting(binding);
    let policy = current.map(|v| v.policy).unwrap_or_default();
    let revision = current.map_or(1, |v| v.revision);
    if current.is_some_and(|s| s.evaluated_at > now) {
        return Err(Error::BrowserClockBehind);
    }
    Ok(Json(json!({
        "agent_id":binding.agent_id,"device_id":binding.device_id,
        "observed_at":now,"revision":revision,"policy":policy,
        "online":capability.is_some(),"capable":capability.unwrap_or(false),
        "last_heartbeat_at":current.and_then(|s|s.last_heartbeat),
        "last_sample_at":current.and_then(|s|s.last_sample),
        "history":history::read(tx,&id,now,window.period)?,
        "alerts":alerts::list(tx,&id,now,window.cursor()?)?,
    })))
}

async fn read(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    query: std::result::Result<Query<Window>, QueryRejection>,
) -> Result<Json<Value>> {
    let Query(window) = query.map_err(|_| Error::InvalidInput)?;
    window.cursor()?;
    session
        .coordinated(&state, move |tx, user, _, now, registry| {
            let binding = authorize(tx, &user.id, &id)?;
            time::issue(tx, now)?;
            snapshot(tx, &mut registry.agents, binding, now, window)
        })
        .await
}

async fn update(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    Revision(revision): Revision,
    Payload(input): Payload<Change>,
) -> Result<Json<Value>> {
    let window = Window::default();
    if !input.confirm {
        return Err(Error::InvalidInput);
    }
    session
        .coordinated(&state, move |tx, user, _, now, registry| {
            let binding = authorize(tx, &user.id, &id)?;
            time::issue(tx, now)?;
            let current = settings(tx, &id)?;
            if current.map_or(1, |s| s.revision) != revision {
                return Err(Error::VersionConflict);
            }
            if input.enabled
                && !current.is_some_and(|s| s.policy.enabled)
                && registry.agents.reporting(binding) != Some(true)
            {
                return Err(Error::OperationConflict);
            }
            let policy = Policy {
                enabled: input.enabled,
                cpu_percent: input.cpu_percent,
                memory_percent: input.memory_percent,
                disk_percent: input.disk_percent,
            };
            configure(tx, &id, revision, policy, now)?;
            snapshot(tx, &mut registry.agents, binding, now, window)
        })
        .await
}
