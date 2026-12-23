//! The SQLite owner allocates the next epoch and commits each change before
//! releasing a response. Old credentials can never be recovered from disk.
use crate::error::{Error, Result};
use dn7_protocol::{
    route::v1::Route,
    types::{RequestId, SequenceNumber},
};
use rusqlite::{OptionalExtension, Transaction, params};

pub(super) fn recover(tx: &Transaction<'_>) -> Result<()> {
    tx.execute(
        "UPDATE agent_routes SET phase='stopped' WHERE phase<>'stopped'",
        [],
    )?;
    Ok(())
}

pub(super) fn next(tx: &Transaction<'_>, slot: RequestId) -> Result<Option<SequenceNumber>> {
    let current: Option<String> = tx
        .query_row(
            "SELECT route_epoch FROM agent_routes WHERE installation_id=?",
            [slot.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    let last = match current {
        None => 0,
        Some(value) => value.parse::<u64>().map_err(|_| Error::Unavailable)?,
    };
    Ok(last.checked_add(1).map(SequenceNumber::new))
}

pub(super) fn assign(tx: &Transaction<'_>, slot: RequestId, route: Route) -> Result<()> {
    let count = tx.execute(
        "INSERT INTO agent_routes (installation_id,route_id,route_epoch,phase)
        VALUES (?,?,?,'assigned') ON CONFLICT(installation_id) DO UPDATE SET
        route_id=excluded.route_id,route_epoch=excluded.route_epoch,phase='assigned'
        WHERE agent_routes.phase='stopped' AND agent_routes.route_epoch=?",
        params![
            slot.to_string(),
            route.route_id.to_string(),
            route.route_epoch.get().to_string(),
            (route.route_epoch.get() - 1).to_string()
        ],
    )?;
    checked(count)
}

pub(super) fn advance(tx: &Transaction<'_>, route: Route, old: &str, new: &str) -> Result<()> {
    let count = tx.execute(
        "UPDATE agent_routes SET phase=? WHERE route_id=? AND route_epoch=?
        AND phase=?",
        params![
            new,
            route.route_id.to_string(),
            route.route_epoch.get().to_string(),
            old
        ],
    )?;
    checked(count)
}

fn checked(count: usize) -> Result<()> {
    if count == 1 {
        Ok(())
    } else {
        Err(Error::Unavailable)
    }
}
