//! Owner intent is scoped to one installation, never inherited by a
//! replacement. This API deliberately cannot grant membership or send traffic.
use super::{Error, Item, Result, Status, api::current, items};
use crate::{
    State,
    account::{Session, time},
    agent,
    web::{After, Id, Payload, Revision},
};
use axum::{Json, extract::State as App};
use dn7_protocol::{
    agent::v1::{AgentId, Binding},
    types::{DeviceId, RelayId},
};
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};

const PAGE: usize = 64;

/// Follow an authenticated route change only within the same partition.
/// NULL retains owner intent while withdrawing every old carrier decision.
pub(crate) fn rebind(tx: &Transaction<'_>, id: AgentId, carrier: Option<RelayId>) -> Result<()> {
    tx.execute(
        "UPDATE network_requests AS r SET relay_id=(
            SELECT p.relay_id FROM route_partitions p
            JOIN private_networks n ON p.region=n.region
            WHERE p.relay_id=?1 AND n.id=r.network_id AND n.deleted_at IS NULL
        ) WHERE agent_id=?2 AND relay_id IS NOT ?1",
        params![carrier.map(|c| c.to_string()), id.to_string()],
    )?;
    Ok(())
}

fn owned(tx: &Transaction<'_>, uid: &str, network: &str) -> Result<Item> {
    items(tx, uid)?
        .into_iter()
        .find(|n| n.id.to_string() == network)
        .ok_or(Error::NotFound)
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Delivery {
    Unassigned,
    Pending,
    Acknowledged,
}

#[derive(Serialize)]
struct Entry {
    device_id: String,
    agent_id: String,
    device_name: String,
    requested_at: i64,
    delivery: Delivery,
}
#[derive(Serialize)]
pub(super) struct Page {
    network_id: String,
    revision: i64,
    forwarding: bool,
    items: Vec<Entry>,
    next: Option<String>,
}

fn page(tx: &Transaction<'_>, uid: &str, id: String, after: &str) -> Result<Page> {
    owned(tx, uid, &id)?;
    let mut query = tx.prepare_cached(
        "SELECT a.device_id, r.agent_id, r.created_at, r.relay_id IS NOT NULL,
            coalesce(d.acknowledged=d.revision,0), a.device_name
         FROM network_requests r JOIN agent_bindings a ON a.agent_id=r.agent_id
         LEFT JOIN network_deliveries d ON d.network_id=r.network_id AND d.relay_id=r.relay_id
         WHERE r.network_id=?1 AND a.owner_id=?2 AND a.revoked_at IS NULL AND r.agent_id>?3
         ORDER BY r.agent_id LIMIT ?4",
    )?;
    let mut entries = query
        .query_map(params![id, uid, after, PAGE + 1], |row| {
            let delivery = match (row.get::<_, bool>(3)?, row.get::<_, bool>(4)?) {
                (false, _) => Delivery::Unassigned,
                (true, true) => Delivery::Acknowledged,
                (true, false) => Delivery::Pending,
            };
            Ok(Entry {
                device_id: row.get(0)?,
                agent_id: row.get(1)?,
                requested_at: row.get(2)?,
                device_name: row.get(5)?,
                delivery,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = entries.len() > PAGE;
    entries.truncate(PAGE);
    Ok(Page {
        network_id: id,
        revision: current(tx, uid)?,
        forwarding: false,
        next: more.then(|| entries[PAGE - 1].agent_id.clone()),
        items: entries,
    })
}

pub(super) async fn list(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    After(after): After,
) -> Result<Json<Page>> {
    session
        .coordinated(&state, move |tx, user, _, now, _| {
            time::issue(tx, now)?;
            page(tx, &user.id, id, &after).map(Json)
        })
        .await
}

#[derive(Serialize)]
pub(super) struct Candidates {
    network_id: String,
    revision: i64,
    forwarding: bool,
    items: Vec<Binding>,
}

// Start with the bounded live owner set. Each lookup seeks a primary key
// independently of how many offline installations the owner requested.
fn unrequested(tx: &Transaction<'_>, id: &str, controls: Vec<Binding>) -> Result<Vec<Binding>> {
    let mut q =
        tx.prepare_cached("SELECT 1 FROM network_requests WHERE network_id=? AND agent_id=?")?;
    let mut eligible = Vec::new();
    for b in controls {
        if !q.exists(params![id, b.agent_id.to_string()])? {
            eligible.push(b);
        }
    }
    eligible.sort_by_cached_key(|b| b.agent_id.to_string());
    Ok(eligible)
}

pub(super) async fn candidates(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
) -> Result<Json<Candidates>> {
    session
        .coordinated(&state, move |tx, user, _, now, registry| {
            time::issue(tx, now)?;
            let uid = &user.id;
            let network = owned(tx, uid, &id)?;
            let revision = current(tx, uid)?;
            // Availability helps the picker only. The write repeats ownership,
            // version, partition, route and membership checks at commit.
            let items = if network.state == Status::Eligible && !network.disabled {
                unrequested(tx, &id, registry.agents.owned_online(tx, uid)?)?
            } else {
                Vec::new()
            };
            Ok(Json(Candidates {
                network_id: id,
                revision,
                items,
                forwarding: false,
            }))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    device_id: DeviceId,
    agent_id: AgentId,
    requested: bool,
    confirm: bool,
}
#[derive(Serialize)]
pub(super) struct Updated {
    network_id: String,
    revision: i64,
    device_id: DeviceId,
    agent_id: AgentId,
    requested: bool,
    forwarding: bool,
}

pub(super) async fn set(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    Revision(version): Revision,
    Payload(input): Payload<Change>,
) -> Result<Json<Updated>> {
    if !input.confirm {
        return Err(Error::InvalidInput);
    }
    session
        .coordinated(&state, move |tx, user, _, now, registry| {
            time::issue(tx, now)?;
            let uid = &user.id;
            let network = owned(tx, uid, &id)?;
            let binding = Binding {
                device_id: input.device_id,
                agent_id: input.agent_id,
            };
            let account = uid.parse().map_err(|_| Error::Unavailable)?;
            if !agent::owns(tx, account, binding)? {
                return Err(Error::NotFound);
            }
            if current(tx, uid)? != version {
                return Err(Error::VersionConflict);
            }
            let installation = binding.agent_id.to_string();
            let exists = tx
                .prepare_cached("SELECT 1 FROM network_requests WHERE network_id=? AND agent_id=?")?
                .exists(params![id, installation])?;
            if input.requested && !exists {
                if network.disabled || network.state != Status::Eligible {
                    return Err(Error::OperationConflict);
                }
                let carrier = registry.routes.review_carrier(
                    tx,
                    binding,
                    &mut registry.agents,
                    network.region,
                )?;
                tx.execute(
                    "INSERT INTO network_requests(network_id,agent_id,relay_id,created_at)
                     VALUES(?,?,?,?)",
                    params![id, installation, carrier.to_string(), now],
                )?;
            } else if !input.requested && exists {
                tx.execute(
                    "DELETE FROM network_requests WHERE network_id=? AND agent_id=?",
                    params![id, installation],
                )?;
            }
            Ok(Json(Updated {
                network_id: id,
                revision: current(tx, uid)?,
                device_id: binding.device_id,
                agent_id: binding.agent_id,
                requested: input.requested,
                forwarding: false,
            }))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use uuid::Uuid;

    #[test]
    fn requests_are_owner_scoped_and_paginate_beyond_a_single_device_page() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::store::test_schema(&db);
        let tx = db.transaction().unwrap();
        let network = Uuid::new_v4().to_string();
        let relay = Uuid::new_v4().to_string();
        tx.execute_batch(
            "INSERT INTO accounts(id,email,password_hash,created_at)
          VALUES('one','one@example.invalid','x',1),('two','two@example.invalid','x',1);
          INSERT INTO network_profiles(owner_id) VALUES('one');",
        )
        .unwrap();
        tx.execute("INSERT INTO private_networks(id,owner_id,name,name_key,region,created_at,state,revision)
            VALUES(?1,'one','Lab','lab','mainland',1,'eligible',1)",[&network]).unwrap();
        tx.execute(
            "INSERT INTO route_partitions VALUES(?,'mainland')",
            [&relay],
        )
        .unwrap();
        let mut ids = Vec::new();
        for i in 0..(2 * PAGE + 2) {
            let id = Uuid::new_v4().to_string();
            let owner = if i == 0 { "two" } else { "one" };
            tx.execute(
                "INSERT INTO agent_bindings VALUES(?1,?2,?3,?4,'Local',1,NULL)",
                params![i.to_string(), owner, Uuid::new_v4().to_string(), id],
            )
            .unwrap();
            let inserted = tx.execute(
                "INSERT INTO network_requests VALUES(?1,?2,?3,1)",
                params![network, id, relay],
            );
            if i == 0 {
                assert!(inserted.is_err());
                continue;
            }
            assert_eq!(inserted.unwrap(), 1);
            ids.push(id);
        }
        assert!(matches!(
            page(&tx, "two", network.clone(), ""),
            Err(Error::NotFound)
        ));
        ids.sort();
        let binding = |agent_id: &str| Binding {
            device_id: Uuid::new_v4().to_string().parse().unwrap(),
            agent_id: agent_id.parse().unwrap(),
        };
        let a = binding(&Uuid::new_v4().to_string());
        let b = binding(&Uuid::new_v4().to_string());
        let mut expected = vec![a, b];
        expected.sort_by_key(|v| v.agent_id.to_string());
        assert_eq!(
            unrequested(
                &tx,
                &network,
                vec![
                    binding(&ids[128]),
                    b,
                    binding(&ids[64]),
                    binding(&ids[0]),
                    a
                ]
            )
            .unwrap(),
            expected
        );
        let mut cursor = String::new();
        for batch in ids.chunks(PAGE) {
            let got = page(&tx, "one", network.clone(), &cursor).unwrap();
            assert!(!got.forwarding);
            assert_eq!(got.revision, ids.len() as i64 + 1);
            assert_eq!(
                got.items
                    .iter()
                    .map(|i| i.agent_id.clone())
                    .collect::<Vec<_>>(),
                batch
            );
            if batch.len() == PAGE {
                cursor = got.next.unwrap();
                assert_eq!(&cursor, batch.last().unwrap());
            } else {
                assert!(got.next.is_none())
            }
        }
    }
}
