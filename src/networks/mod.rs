//! Private network control plane. Configuration and subscription decisions
//! do not create member keys, transit capabilities or forwarding authority.
mod api;
#[cfg(test)]
mod tests;
pub(crate) use api::routes;

use crate::{
    error::{Error, Result},
    membership::{self, Membership, Plan},
};
use dn7_policy::{
    DAY,
    networks::{self, Network, NetworkId, Region, Status, Tier},
};
use rusqlite::{Row, Transaction, params};
use serde::Serialize;

pub(crate) fn tier(plan: Plan) -> Tier {
    match plan {
        Plan::Free => Tier::Free,
        Plan::Pro => Tier::Pro,
        Plan::Ultra => Tier::Ultra,
    }
}
fn region_name(r: Region) -> &'static str {
    match r {
        Region::Mainland => "mainland",
        Region::Overseas => "overseas",
    }
}
fn status_name(s: Status) -> &'static str {
    match s {
        Status::Eligible => "eligible",
        Status::FrozenRegion => "frozen_region",
        Status::FrozenLimit => "frozen_limit",
    }
}

#[derive(Serialize)]
struct Item {
    id: NetworkId,
    name: String,
    region: Region,
    created_at: i64,
    revision: i64,
    keep_rank: Option<usize>,
    state: Status,
    on_expiry: Option<Status>,
    #[serde(skip)]
    created: u64,
    #[serde(skip)]
    disabled: bool,
}
impl Item {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        let id: String = row.get(0)?;
        let region: String = row.get(2)?;
        let state: String = row.get(6)?;
        Ok(Self {
            id: id.parse().map_err(|_| rusqlite::Error::InvalidQuery)?,
            name: row.get(1)?,
            region: match region.as_str() {
                "mainland" => Region::Mainland,
                "overseas" => Region::Overseas,
                _ => return Err(rusqlite::Error::InvalidQuery),
            },
            created_at: row.get(3)?,
            revision: row.get(4)?,
            keep_rank: row.get(5)?,
            state: match state.as_str() {
                "eligible" => Status::Eligible,
                "frozen_region" => Status::FrozenRegion,
                "frozen_limit" => Status::FrozenLimit,
                _ => return Err(rusqlite::Error::InvalidQuery),
            },
            created: row.get(7)?,
            disabled: row.get(8)?,
            on_expiry: None,
        })
    }
}
fn items(tx: &Transaction<'_>, uid: &str) -> Result<Vec<Item>> {
    let mut stmt = tx.prepare_cached(
        "SELECT id,name,region,created_at,revision,keep_rank,state,serial,disabled
     FROM private_networks WHERE owner_id=? AND deleted_at IS NULL ORDER BY serial",
    )?;
    Ok(stmt
        .query_map([uid], Item::read)?
        .collect::<rusqlite::Result<_>>()?)
}
fn states(list: &[Item], plan: Tier) -> Result<Vec<Status>> {
    let networks = list
        .iter()
        .map(|item| Network {
            id: item.id,
            region: item.region,
            created: item.created,
        })
        .collect::<Vec<_>>();
    let mut ranked = list
        .iter()
        .filter_map(|item| item.keep_rank.map(|rank| (rank, item.id)))
        .collect::<Vec<_>>();
    ranked.sort_unstable_by_key(|entry| entry.0);
    let preference = ranked.into_iter().map(|entry| entry.1).collect::<Vec<_>>();
    networks::decide(plan, &networks, &preference).map_err(|_| Error::Unavailable)
}
fn forecast(list: &mut [Item], membership: Membership) -> Result<bool> {
    if membership.ends_at.is_none() {
        return Ok(false);
    }
    let mut impacted = false;
    let projected = states(list, Tier::Free)?;
    for (item, future) in list.iter_mut().zip(projected) {
        item.on_expiry = Some(future);
        impacted |= item.state == Status::Eligible && future != Status::Eligible;
    }
    Ok(impacted)
}
fn notices(
    tx: &Transaction<'_>,
    uid: &str,
    now: i64,
    member: Membership,
    list: &mut [Item],
) -> Result<()> {
    let mut next = None;
    if let Some(end) = member.ends_at
        && forecast(list, member)?
    {
        if let Some(days) = networks::notice(now as u64, end as u64) {
            tx.execute(
                "INSERT INTO network_notices(owner_id,membership_revision,days,issued_at)
            VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
                params![uid, member.revision, days, now],
            )?;
        }
        next = [7, 3, 1]
            .into_iter()
            .map(|d| end - d * (DAY as i64))
            .find(|v| *v > now);
    }
    tx.execute(
        "UPDATE network_profiles SET next_notice=?1 WHERE owner_id=?2 AND next_notice IS NOT ?1",
        params![next, uid],
    )?;
    Ok(())
}

// A change in membership invalidates stale client views even when it keeps
// the same eligible set. Only a change to a network touches its carriers.
fn reconcile(tx: &Transaction<'_>, uid: &str, now: i64) -> Result<()> {
    let member = Membership::current(tx, uid)?;
    let disabled = tx.query_row("SELECT suspended FROM accounts WHERE id=?", [uid], |r| {
        r.get::<_, bool>(0)
    })?;
    let mut list = items(tx, uid)?;
    let next = states(&list, tier(member.plan))?;
    for (item, state) in list.iter_mut().zip(next) {
        if state != item.state || item.disabled != disabled {
            let changed = tx.execute(
                "UPDATE private_networks SET state=?,disabled=?,revision=revision+1
       WHERE id=? AND owner_id=? AND revision=? AND deleted_at IS NULL",
                params![
                    status_name(state),
                    disabled,
                    item.id.to_string(),
                    uid,
                    item.revision
                ],
            )?;
            if changed != 1 {
                return Err(Error::Unavailable);
            }
            item.state = state;
        }
    }
    if tx.execute(
        "UPDATE network_profiles SET revision=revision+1 WHERE owner_id=?",
        [uid],
    )? != 1
    {
        return Err(Error::Unavailable);
    }
    notices(tx, uid, now, member, &mut list)?;
    tx.execute("DELETE FROM network_changes WHERE owner_id=?", [uid])?;
    Ok(())
}

pub(crate) fn apply_changes(tx: &Transaction<'_>, now: i64) -> Result<()> {
    let mut stmt = tx.prepare_cached("SELECT owner_id FROM network_changes ORDER BY owner_id")?;
    let pending = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for uid in pending {
        reconcile(tx, &uid, now.max(membership::high_water(tx)?))?
    }
    Ok(())
}

/// Triggered on the normal writer timer even with no signed-in browser.
/// The same writer commits expiry, authorization withdrawal and delivery state.
pub(crate) fn tick(tx: &Transaction<'_>, now: i64) -> Result<()> {
    let now = now.max(membership::high_water(tx)?);
    if tx
        .prepare_cached("SELECT 1 FROM accounts WHERE membership_ends_at<=? LIMIT 1")?
        .exists([now])?
    {
        membership::observe(tx, now)?;
    }
    apply_changes(tx, now)?;
    let mut stmt = tx.prepare_cached(
        "SELECT owner_id FROM network_profiles WHERE next_notice<=?
     ORDER BY next_notice,owner_id LIMIT 64",
    )?;
    let due = stmt
        .query_map([now], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for uid in due {
        let member = Membership::current(tx, &uid)?;
        notices(tx, &uid, now, member, &mut items(tx, &uid)?)?;
    }
    Ok(())
}
