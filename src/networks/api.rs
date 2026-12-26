use super::*;
use crate::{
    State,
    account::{Session, time},
    validation,
    web::{Id, Payload, Revision},
};
use axum::{
    Json, Router,
    extract::State as App,
    routing::{delete, get, put},
};
use serde::Deserialize;
use uuid::Uuid;

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/networks", get(list).post(create))
        .route("/api/v1/networks/order", put(order))
        .route("/api/v1/networks/{id}", delete(remove))
        .route(
            "/api/v1/networks/{id}/requests",
            get(requests::list).put(requests::set),
        )
}

#[derive(Serialize)]
struct Snapshot {
    revision: i64,
    plan: Tier,
    limit: usize,
    remaining: usize,
    ends_at: Option<i64>,
    notice_days: Option<u8>,
    observed_at: i64,
    items: Vec<Item>,
    // Always false until independent member trust and same-region transit are installed.
    forwarding: bool,
}

pub(super) fn current(tx: &Transaction<'_>, uid: &str) -> Result<i64> {
    tx.execute(
        "INSERT INTO network_profiles(owner_id) VALUES(?) ON CONFLICT DO NOTHING",
        [uid],
    )?;
    Ok(tx.query_row(
        "SELECT revision FROM network_profiles WHERE owner_id=?",
        [uid],
        |r| r.get(0),
    )?)
}
fn snapshot(tx: &Transaction<'_>, uid: &str, now: i64) -> Result<Snapshot> {
    let revision = current(tx, uid)?;
    let membership = Membership::current(tx, uid)?;
    let plan = membership.plan.entitlement();
    let mut items = items(tx, uid)?;
    let active = items.iter().filter(|i| i.state == Status::Eligible).count();
    // Milestone receipts remain durable even if the wall clock steps back.
    // Only display an issued notice whose window fits this snapshot's time.
    let notice_days = if forecast(&mut items, membership)?
        && let Some(end) = membership.ends_at
        && let Some(nearest) = networks::notice(now as u64, end as u64)
    {
        tx.query_row(
            "SELECT min(days) FROM network_notices WHERE owner_id=? AND membership_revision=?
               AND issued_at<=? AND days>=?",
            params![uid, membership.revision, now, nearest],
            |r| r.get::<_, Option<u8>>(0),
        )?
    } else {
        None
    };
    Ok(Snapshot {
        revision,
        plan,
        limit: plan.limit(),
        remaining: plan.limit().checked_sub(active).ok_or(Error::Unavailable)?,
        ends_at: membership.ends_at,
        notice_days,
        observed_at: now,
        items,
        forwarding: false,
    })
}
async fn list(App(state): App<State>, session: Session) -> Result<Json<Snapshot>> {
    session
        .coordinated(&state, |tx, user, _, now, _| {
            time::issue(tx, now)?;
            snapshot(tx, &user.id, now).map(Json)
        })
        .await
}

async fn change<F>(
    state: &State,
    session: Session,
    version: i64,
    apply: F,
) -> Result<Json<Snapshot>>
where
    F: FnOnce(&Transaction<'_>, &str, i64) -> Result<()> + Send + 'static,
{
    session
        .coordinated(state, move |tx, user, _, now, _| {
            time::issue(tx, now)?;
            if current(tx, &user.id)? != version {
                return Err(Error::VersionConflict);
            }
            apply(tx, &user.id, now)?;
            reconcile(tx, &user.id, now)?;
            snapshot(tx, &user.id, now).map(Json)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    name: String,
    region: Region,
}
async fn create(
    App(state): App<State>,
    session: Session,
    Revision(version): Revision,
    Payload(input): Payload<New>,
) -> Result<Json<Snapshot>> {
    let name = validation::label(&input.name, 1, 48)?;
    let key = name.to_lowercase();
    change(&state, session, version, move |tx, uid, now| {
        let plan = Membership::current(tx, uid)?.plan.entitlement();
        if !plan.permits(input.region) {
            return Err(Error::NetworkRegion);
        }
        let list = items(tx, uid)?;
        let used = list.iter().filter(|n| n.state == Status::Eligible).count();
        if used >= plan.limit() {
            return Err(Error::NetworkLimit);
        }
        if list.iter().any(|item| item.name.to_lowercase() == key) {
            return Err(Error::NetworkName);
        }
        let id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO private_networks(id,owner_id,name,name_key,region,created_at,state,revision)
             VALUES(?,?,?,?,?,?,'eligible',1)",
            params![id, uid, name, key, region_name(input.region), now],
        )?;
        Ok(())
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    network_ids: Vec<NetworkId>,
}
fn set_order(tx: &Transaction<'_>, uid: &str, order: &[NetworkId]) -> Result<()> {
    tx.execute(
        "UPDATE private_networks SET keep_rank=NULL
    WHERE owner_id=? AND deleted_at IS NULL AND keep_rank IS NOT NULL",
        [uid],
    )?;
    for (index, id) in order.iter().enumerate() {
        if tx.execute(
            "UPDATE private_networks SET keep_rank=? WHERE id=?
        AND owner_id=? AND keep_rank IS NULL AND deleted_at IS NULL",
            params![index + 1, id.to_string(), uid],
        )? != 1
        {
            return Err(Error::InvalidInput);
        }
    }
    Ok(())
}

async fn order(
    App(state): App<State>,
    session: Session,
    Revision(version): Revision,
    Payload(input): Payload<Preference>,
) -> Result<Json<Snapshot>> {
    change(&state, session, version, move |tx, uid, _| {
        set_order(tx, uid, &input.network_ids)
    })
    .await
}
async fn remove(
    App(state): App<State>,
    session: Session,
    Revision(version): Revision,
    Id(id): Id,
) -> Result<Json<Snapshot>> {
    change(&state, session, version, move |tx, uid, now| {
        if tx.execute(
            "UPDATE private_networks
        SET state='deleted',revision=revision+1,deleted_at=?,keep_rank=NULL
        WHERE id=? AND owner_id=? AND deleted_at IS NULL",
            params![now, id, uid],
        )? != 1
        {
            return Err(Error::NotFound);
        }
        let mut keep = items(tx, uid)?
            .into_iter()
            .filter_map(|n| n.keep_rank.map(|k| (k, n.id)))
            .collect::<Vec<_>>();
        keep.sort_unstable_by_key(|e| e.0);
        set_order(tx, uid, &keep.into_iter().map(|v| v.1).collect::<Vec<_>>())
    })
    .await
}

#[test]
fn clock_rollback_hides_premature_notices_but_preserves_delivery_history() {
    use super::tests::{END, setup};
    let mut db = setup();
    for (i, days) in [7, 3, 1].into_iter().enumerate() {
        let at = END - days * DAY as i64;
        let tx = db.transaction().unwrap();
        // The maintenance tick can issue a reminder while no browser is signed in.
        tick(&tx, at).unwrap();
        tx.commit().unwrap();
        for (now, expected) in [
            (at - 120, [None, Some(7), Some(3)][i]),
            (at, Some(days as u8)),
        ] {
            let tx = db.transaction().unwrap();
            tick(&tx, now).unwrap();
            time::issue(&tx, now).unwrap();
            let data = snapshot(&tx, "u", now).unwrap();
            assert_eq!(data.observed_at, now);
            assert_eq!(data.notice_days, expected);
            assert_eq!(data.items.len(), 1);
            assert_eq!(
                tx.query_row("SELECT count(*) FROM network_notices", [], |r| r
                    .get::<_, usize>(0))
                    .unwrap(),
                i + 1
            );
            // Do not advance the browser clock across iterations.
            tx.rollback().unwrap();
        }
    }
}
