//! Separately authorized operator actions. Never expose operational controls
//! on the account router. All quantities are explicit provider byte bounds.
use super::{
    audit::{Action, Event, Reason},
    auth::Admin,
};
use crate::{
    State,
    capacity::{Change, Command, Request, Snapshot, publish},
    error::{Error, Result},
    web::{self, Payload, Revision},
};
use axum::{Json, extract::State as App, http::HeaderMap};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reading {
    #[serde(deserialize_with = "crate::json::object")]
    snapshot: Snapshot,
    reason: Reason,
    confirm: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Mode {
    mode: Command,
    reason: Reason,
    confirm: bool,
}

pub(super) async fn read(App(state): App<State>, admin: Admin) -> Result<Json<Value>> {
    admin
        .authorize_projected(
            &state,
            Event::new(Action::BudgetRead),
            |tx, registry, _, _, _| registry.budget.status(tx),
            publish,
        )
        .await
        .map(Json)
}

pub(super) async fn snapshot(
    App(state): App<State>,
    admin: Admin,
    expected: Revision,
    headers: HeaderMap,
    Payload(reading): Payload<Reading>,
) -> Result<Json<Value>> {
    apply(
        state,
        admin,
        expected,
        headers,
        Change::Snapshot(reading.snapshot),
        reading.confirm,
        reading.reason,
    )
    .await
}

pub(super) async fn mode(
    App(state): App<State>,
    admin: Admin,
    expected: Revision,
    headers: HeaderMap,
    Payload(input): Payload<Mode>,
) -> Result<Json<Value>> {
    apply(
        state,
        admin,
        expected,
        headers,
        Change::Mode(input.mode),
        input.confirm,
        input.reason,
    )
    .await
}

async fn apply(
    state: State,
    admin: Admin,
    Revision(expected): Revision,
    headers: HeaderMap,
    change: Change,
    confirm: bool,
    reason: Reason,
) -> Result<Json<Value>> {
    let raw = web::one(&headers, "idempotency-key")?
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::InvalidInput)?;
    let key = crate::transport::fingerprint(web::canonical_id(raw)?.as_bytes());
    let action = match change {
        Change::Snapshot(_) => Action::BudgetSnapshot,
        Change::Mode(Command::Resume) => Action::BudgetResume,
        Change::Mode(Command::Stop) => Action::BudgetStop,
        Change::Mode(Command::Drain) => Action::BudgetDrain,
    };
    admin
        .authorize_projected(
            &state,
            Event::new(action).reason(reason),
            move |tx, registry, _, actor, audit| {
                if !confirm {
                    return Err(Error::InvalidInput);
                }
                let outcome = registry.budget.update(
                    tx,
                    Request {
                        actor: actor.id,
                        expected,
                        key,
                        reason: reason.name(),
                        change,
                    },
                )?;
                if outcome.replay {
                    audit.action = Action::BudgetReplay;
                }
                audit.update(Some(outcome.before), outcome.after);
                Ok(outcome.status)
            },
            publish,
        )
        .await
        .map(Json)
}
