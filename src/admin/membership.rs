//! An explicit administrative entitlement is independent of payments.
//! Every retry authenticates the operator and matches the complete operation.
use super::{
    audit::{Action, Event, Reason},
    auth::Admin,
};
use crate::{
    State,
    error::{Error, Result},
    membership::{self, Membership, Plan},
    web::{self, Id, Payload, Revision},
};
use axum::{Json, extract::State as App, http::HeaderMap};
use ring::digest::{self, Digest, SHA256};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    command: String,
    plan: String,
    ends_at: Option<i64>,
    reason: Reason,
    confirm: bool,
}

fn key(headers: &HeaderMap) -> Result<Digest> {
    let raw = web::one(headers, "idempotency-key")?
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::InvalidInput)?;
    let canonical = web::canonical_id(raw)?;
    Ok(digest::digest(&SHA256, canonical.as_bytes()))
}

pub(super) async fn current(
    App(state): App<State>,
    admin: Admin,
    Id(owner): Id,
) -> Result<Json<Membership>> {
    let event = Event::new(Action::MembershipRead).subject(&owner);
    admin
        .authorize(&state, event, move |tx, _, _, _, _| {
            Membership::current(tx, &owner).map(Json)
        })
        .await
}

pub(super) async fn change(
    App(state): App<State>,
    admin: Admin,
    Id(owner): Id,
    Revision(expected): Revision,
    headers: HeaderMap,
    Payload(input): Payload<Change>,
) -> Result<Json<Membership>> {
    let operation = key(&headers)?;
    let event = Event::new(Action::MembershipChange)
        .subject(&owner)
        .reason(input.reason);
    admin
        .authorize(&state, event, move |tx, _, now, actor, audit| {
            let command = Decision {
                operation,
                input,
                owner,
                expected,
                actor: actor.id,
            };
            command.apply(tx, now, audit).map(Json)
        })
        .await
}

struct Decision {
    operation: Digest,
    input: Change,
    owner: String,
    expected: i64,
    actor: String,
}

impl Decision {
    fn previous(&self, tx: &Transaction<'_>) -> Result<Option<Membership>> {
        let prior = tx
            .query_row(
                "SELECT plan,revision,starts_at,ends_at,
             actor_id=?1 AND account_id=?2 AND expected_revision=?3 AND command=?4
               AND reason=?5 AND plan=?6 AND ends_at IS ?7
             FROM membership_changes WHERE operation_hash=?8",
                params![
                    self.actor,
                    self.owner,
                    self.expected,
                    self.input.command,
                    self.input.reason.name(),
                    self.input.plan,
                    self.input.ends_at,
                    self.operation.as_ref()
                ],
                |row| Ok((Membership::from_row(row)?, row.get::<_, bool>(4)?)),
            )
            .optional()?;
        match prior {
            None => Ok(None),
            Some((result, true)) => Ok(Some(result)),
            Some((_, false)) => Err(Error::OperationConflict),
        }
    }

    fn apply(&self, tx: &Transaction<'_>, now: i64, audit: &mut Event) -> Result<Membership> {
        if !self.input.confirm {
            return Err(Error::InvalidInput);
        }
        if let Some(current) = self.previous(tx)? {
            audit.action = Action::MembershipReplay;
            return Ok(current);
        }
        if membership::high_water(tx)? > now {
            return Err(Error::OperationConflict);
        }
        let old = Membership::current(tx, &self.owner)?;
        if old.revision != self.expected {
            return Err(Error::VersionConflict);
        }
        if tx.query_row(
            "SELECT suspended FROM accounts WHERE id=?",
            [&self.owner],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::OperationConflict);
        }
        let plan = Plan::read(&self.input.plan)?;
        match self.input.command.as_str() {
            "grant" if old.plan == Plan::Free && plan != Plan::Free => {}
            "replace" if old.plan != Plan::Free && plan != Plan::Free && plan != old.plan => {}
            "end" if old.plan != Plan::Free && plan == Plan::Free => {}
            "grant" | "replace" | "end" => return Err(Error::OperationConflict),
            _ => return Err(Error::InvalidInput),
        }
        let ends_at = self.input.ends_at;
        // At most one calendar year. A leap-day start clips to February 28.
        let latest: i64 = tx.query_row(
            "SELECT unixepoch(?,'unixepoch','+1 year','floor')",
            [now],
            |r| r.get(0),
        )?;
        match (plan, ends_at) {
            (Plan::Free, None) => {}
            (Plan::Pro | Plan::Ultra, Some(end)) if now < end && end <= latest => {}
            _ => return Err(Error::InvalidInput),
        }
        // Reserve the last representable revision for automatic expiry.
        if old.revision >= 9_007_199_254_740_990 {
            return Err(Error::OperationConflict);
        }
        let applied = Membership {
            plan,
            revision: old.revision + 1,
            starts_at: now,
            ends_at,
        };
        if tx.execute("UPDATE accounts SET plan=?,membership_started_at=?,membership_ends_at=?,membership_revision=?
            WHERE id=? AND membership_revision=? AND suspended=0",
            params![plan.name(),now,ends_at,applied.revision,self.owner,self.expected])?!=1{
            return Err(Error::VersionConflict)
        }
        tx.execute("INSERT INTO membership_changes(
            operation_hash,actor_id,account_id,expected_revision,command,reason,previous_plan,previous_start,previous_end,
            plan,starts_at,ends_at,revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![self.operation.as_ref(),self.actor,self.owner,self.expected,self.input.command,self.input.reason.name(),
                old.plan.name(),old.starts_at,old.ends_at,plan.name(),now,ends_at,applied.revision])?;
        audit.update(Some(old.plan.name()), plan.name());
        Ok(applied)
    }
}
