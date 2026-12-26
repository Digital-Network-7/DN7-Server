//! Operator views read aggregate or masked fields only. No query exposes
//! host metadata, credentials, client traffic or terminal contents.
use super::{
    Operator, Role,
    audit::{Action, Event, Reason},
    auth::Admin,
};
use crate::{
    State,
    error::{Error, Result},
    web::{After, Id, Payload, Revision, one},
};
use axum::{
    Json,
    extract::{Query, State as App},
    http::{HeaderMap, StatusCode},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PAGE: usize = 40;

#[derive(Serialize)]
pub(super) struct Page<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
}

fn page<T>(mut items: Vec<T>, id: impl FnOnce(&T) -> String) -> Page<T> {
    let next_cursor = if items.len() > PAGE {
        items.truncate(PAGE);
        items.last().map(id)
    } else {
        None
    };
    Page { items, next_cursor }
}

pub(super) async fn overview(
    App(state): App<State>,
    admin: Admin,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    // The original operator client rejects any additional fields.
    let opted_in = |name: &str| match one(&headers, name)? {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(_) => Err(Error::InvalidInput),
    };
    let services = opted_in("x-dn7-overview-services")?;
    let health = opted_in("x-dn7-overview-health")?;
    let result = admin
        .authorize(&state, Event::new(Action::Overview), move |tx, registry, now, _, _| {
            let (active, suspended): (i64, i64) = tx.query_row(
                "SELECT COUNT(*) FILTER(WHERE suspended=0),COUNT(*) FILTER(WHERE suspended=1)
          FROM accounts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let bound: i64 = tx.query_row("SELECT COUNT(*) FROM agent_bindings WHERE revoked_at IS NULL", [], |r| r.get(0))?;
            let (ready, pending, closing): (i64, i64, i64) = tx.query_row(
                "SELECT COUNT(*) FILTER(WHERE phase='ready'),
               COUNT(*) FILTER(WHERE phase IN ('issued','attaching','connecting')),
               COUNT(*) FILTER(WHERE phase='closing') FROM terminal_intents WHERE completed_at IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let (configured, terminal) = registry.terminals.connection_status();
            let connected = terminal.is_some();
            let control = registry.agents.enabled();
            let mut view = json!({
              "updated_at":now,
              "accounts":{"active":active,"suspended":suspended},
              "relay":{"configured":configured,"connected":connected,"ready":ready,"pending":pending,"closing":closing},
              "agents":{"configured":control,"bound":bound,"online":registry.agents.online_count()}
            });
            if services {
                let (configured, file) = registry.transfers.connection_status();
                view["file_relay"] = json!({"configured":configured, "connected":file.is_some()});
                if health {
                    let phase = |active| if active { "active" } else { "paused" };
                    view["health"] = json!({
                        "agent_history": phase(!registry.agents.monitor.paused()),
                        "metering_dates": registry.metering.dates_active().map_or("disabled", phase),
                        "terminal_admission": terminal.map(|a| a.signal()),
                        "file_admission": file.map(|a| a.signal()),
                    });
                }
                view["agents"]["pairing_available"] = json!(control && registry.agents.pairing_available(tx)?);
            }
            Ok(view)
        })
        .await?;
    Ok(Json(result))
}

#[derive(Serialize)]
pub(super) struct Account {
    id: String,
    masked_email: String,
    plan: String,
    suspended: bool,
    version: i64,
}

fn mask(email: &str) -> String {
    let Some((name, domain)) = email.split_once('@') else {
        return "•••".to_owned();
    };
    let initial = |text: &str| {
        text.chars()
            .next()
            .filter(|_| text.len() > 1)
            .unwrap_or('•')
    };
    format!("{}•••@{}•••", initial(name), initial(domain))
}

pub(super) async fn accounts(
    App(state): App<State>,
    admin: Admin,
    After(after): After,
) -> Result<Json<Page<Account>>> {
    let result = admin
        .authorize(&state, Event::new(Action::Accounts), move |tx, _, _, _, _| {
            let mut query = tx.prepare("SELECT id,email,plan,suspended,management_version FROM accounts WHERE id>? ORDER BY id LIMIT ?")?;
            let items = query
                .query_map(params![after, PAGE + 1], |r| {
                    Ok(Account {
                        id: r.get(0)?,
                        masked_email: mask(&r.get::<_, String>(1)?),
                        plan: r.get(2)?,
                        suspended: r.get(3)?,
                        version: r.get(4)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(page(items, |r| r.id.clone()))
        })
        .await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountUpdate {
    suspended: bool,
    reason: Reason,
    confirm: bool,
}

pub(super) async fn account_state(
    App(state): App<State>,
    admin: Admin,
    Id(id): Id,
    Revision(expected): Revision,
    Payload(change): Payload<AccountUpdate>,
) -> Result<StatusCode> {
    let event = Event::new(Action::AccountState)
        .subject(&id)
        .reason(change.reason);
    admin
        .authorize(&state, event, move |tx, registry, now, _, audit| {
            if !change.confirm {
                return Err(Error::InvalidInput);
            }
            let (before, version): (bool, i64) = tx
                .query_row(
                    "SELECT suspended,management_version FROM accounts WHERE id=?",
                    [&id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or(Error::NotFound)?;
            if expected != version {
                return Err(Error::VersionConflict);
            }
            if before == change.suspended {
                return Err(Error::OperationConflict);
            }
            if tx.execute(
                "UPDATE accounts SET suspended=?,management_version=management_version+1
        WHERE id=? AND management_version=?",
                params![change.suspended, id, expected],
            )? != 1
            {
                return Err(Error::VersionConflict);
            }
            if change.suspended {
                tx.execute("DELETE FROM browser_sessions WHERE owner_id=?", [&id])?;
                registry.agents.retire_owner(tx, &id, now)?;
                // The Store rechecks all terminal grants before this transaction commits.
            }
            let label = |suspended| if suspended { "suspended" } else { "active" };
            audit.update(Some(label(before)), label(change.suspended));
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

pub(super) async fn operators(
    App(state): App<State>,
    admin: Admin,
    After(after): After,
) -> Result<Json<Page<Operator>>> {
    let result = admin
        .authorize(&state, Event::new(Action::Operators), move |tx, _, _, _, _| {
            let mut query = tx.prepare("SELECT id,username,role,enabled,version FROM admin_operators WHERE id>? ORDER BY id LIMIT ?")?;
            let items = query.query_map(params![after, PAGE + 1], Operator::read)?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(page(items, |r| r.id.clone()))
        })
        .await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccessUpdate {
    role: Role,
    enabled: bool,
    reason: Reason,
    confirm: bool,
}

fn access(role: Role, enabled: bool) -> String {
    format!(
        "{}.{}",
        role.name(),
        if enabled { "active" } else { "disabled" }
    )
}

pub(super) async fn operator_access(
    App(state): App<State>,
    admin: Admin,
    Id(id): Id,
    Revision(expected): Revision,
    Payload(change): Payload<AccessUpdate>,
) -> Result<StatusCode> {
    let event = Event::new(Action::OperatorAccess)
        .subject(&id)
        .reason(change.reason);
    admin
        .authorize(&state, event, move |tx, _, _, actor, audit| {
            if !change.confirm {
                return Err(Error::InvalidInput);
            }
            if actor.id == id {
                return Err(Error::Forbidden);
            }
            let before = tx
                .query_row("SELECT id,username,role,enabled,version FROM admin_operators WHERE id=?", [&id], Operator::read)
                .optional()?
                .ok_or(Error::NotFound)?;
            if expected != before.version {
                return Err(Error::VersionConflict);
            }
            if before.role == change.role && before.enabled == change.enabled {
                return Err(Error::OperationConflict);
            }
            if tx.execute(
                "UPDATE admin_operators SET role=?,enabled=?,version=version+1 WHERE id=? AND version=?",
                params![change.role.name(), change.enabled, id, expected],
            )? != 1
            {
                return Err(Error::VersionConflict);
            }
            let active: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM admin_operators WHERE enabled=1 AND role='administrator')", [], |r| r.get(0))?;
            if !active {
                return Err(Error::OperationConflict);
            }
            tx.execute("DELETE FROM admin_sessions WHERE operator_id=?", [&id])?;
            audit.update(Some(&access(before.role, before.enabled)), &access(change.role, change.enabled));
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cursor {
    before: Option<String>,
}

#[derive(Serialize)]
pub(super) struct AuditEntry {
    sequence: String,
    occurred_at: i64,
    actor_id: Option<String>,
    action: String,
    outcome: String,
    subject_id: Option<String>,
    reason: Option<String>,
    previous: Option<String>,
    current: Option<String>,
}

pub(super) async fn events(
    App(state): App<State>,
    admin: Admin,
    query: std::result::Result<Query<Cursor>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Page<AuditEntry>>> {
    let Query(cursor) = query.map_err(|_| Error::InvalidInput)?;
    let before = if let Some(raw) = cursor.before {
        let n = raw.parse::<i64>().map_err(|_| Error::InvalidInput)?;
        if n < 1 || raw != n.to_string() {
            return Err(Error::InvalidInput);
        }
        n
    } else {
        i64::MAX
    };
    let result = admin
        .authorize(&state, Event::new(Action::Audit), move |tx, _, _, _, _| {
            let mut query = tx.prepare(
                "SELECT sequence,occurred_at,actor_id,action,outcome,subject_id,reason,previous,current
        FROM admin_events WHERE sequence<? ORDER BY sequence DESC LIMIT ?",
            )?;
            let items = query
                .query_map(params![before, PAGE + 1], |r| {
                    Ok(AuditEntry {
                        sequence: r.get::<_, i64>(0)?.to_string(),
                        occurred_at: r.get(1)?,
                        actor_id: r.get(2)?,
                        action: r.get(3)?,
                        outcome: r.get(4)?,
                        subject_id: r.get(5)?,
                        reason: r.get(6)?,
                        previous: r.get(7)?,
                        current: r.get(8)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(page(items, |r| r.sequence.clone()))
        })
        .await?;
    Ok(Json(result))
}

/// A separate aggregate view keeps the original strict dashboard wire stable.
/// Never return owner IDs, labels, member counts, addresses or peer material.
pub(super) async fn network_overview(App(state): App<State>, admin: Admin) -> Result<Json<Value>> {
    admin
        .authorize(&state, Event::new(Action::Overview), |tx, _, now, _, _| {
            let region = |region: &str| {
                tx.query_row(
                    "SELECT count(*) FILTER(WHERE disabled=0 AND state='eligible'),
                        count(*) FILTER(WHERE disabled=0 AND state='frozen_limit'),
                        count(*) FILTER(WHERE disabled=0 AND state='frozen_region'),
                        count(*) FILTER(WHERE disabled=1)
                   FROM private_networks WHERE deleted_at IS NULL AND region=?",
                    [region],
                    |r| {
                        Ok(json!({
                            "eligible": r.get::<_,i64>(0)?,
                            "frozen_limit": r.get::<_,i64>(1)?,
                            "frozen_region": r.get::<_,i64>(2)?,
                            "disabled": r.get::<_,i64>(3)?,
                        }))
                    },
                )
            };
            // A deleted network can still have a pending withdrawal. A confirmed
            // tombstone is no longer operationally relevant.
            let deliveries = tx.query_row(
                "SELECT count(*) FILTER(WHERE d.acknowledged=d.revision AND n.deleted_at IS NULL),
                    count(*) FILTER(WHERE d.acknowledged<d.revision AND d.attempts=0),
                    count(*) FILTER(WHERE d.acknowledged<d.revision AND d.attempts>0)
               FROM network_deliveries d JOIN private_networks n ON n.id=d.network_id",
                [],
                |r| {
                    Ok(json!({
                        "acknowledged": r.get::<_,i64>(0)?,
                        "pending": r.get::<_,i64>(1)?,
                        "retrying": r.get::<_,i64>(2)?,
                    }))
                },
            )?;
            Ok(Json(json!({
                "updated_at": now,
                "mainland": region("mainland")?,
                "overseas": region("overseas")?,
                "deliveries":deliveries,
                "forwarding":false,
            })))
        })
        .await
}

pub(super) async fn placement_overview(
    App(state): App<State>,
    admin: Admin,
) -> Result<Json<Value>> {
    admin
        .authorize(
            &state,
            Event::new(Action::Overview),
            |tx, registry, now, _, _| {
                registry
                    .routes
                    .report(tx, &mut registry.agents, now)
                    .map(Json)
            },
        )
        .await
}
