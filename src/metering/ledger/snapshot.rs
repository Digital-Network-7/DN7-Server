//! Reconcile public account totals with live or frozen reservations, without
//! scanning the settled task history or exposing business identifiers.
use super::{Failure, Month, Phase, Totals, decode, usage};
use crate::error::{Error, Result};
use dn7_protocol::metering::v1::Allocation;
use rusqlite::{Transaction, params};

pub(crate) struct Snapshot {
    pub month: Month,
    pub frozen: u64,
}

pub(crate) fn snapshot(tx: &Transaction<'_>, owner: &str, period: i64) -> Result<Option<Snapshot>> {
    let Some(month) = usage(tx, owner, period)? else {
        return Ok(None);
    };
    let evidence: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM traffic_allocations
        WHERE owner_id=? AND period=? AND withdrawn_ms IS NULL)",
        )?
        .query_row(params![owner, period], |r| r.get(0))?;
    if !evidence {
        return if month == Month::default() {
            Ok(None)
        } else {
            Err(Error::Unavailable)
        };
    }
    let mut statement=tx.prepare_cached("SELECT allocation_id,control_id,phase,permission,totals,expires_ms
        FROM traffic_allocations WHERE owner_id=? AND period=? AND withdrawn_ms IS NULL AND phase<>'settled'")?;
    let mut rows = statement.query(params![owner, period])?;
    let mut reserved = 0u64;
    let mut frozen = 0u64;
    while let Some(row) = rows.next()? {
        let allocation: Allocation = decode(&row.get::<_, String>(3)?)?;
        allocation.validate().map_err(|_| Failure::Storage)?;
        let totals: Totals = decode(&row.get::<_, String>(4)?)?;
        if row.get::<_, String>(0)? != allocation.scope.allocation_id.to_string()
            || row.get::<_, String>(1)? != allocation.scope.control_id.to_string()
        {
            return Err(Error::Unavailable);
        }
        totals.verify(&allocation, period, row.get(5)?)?;
        let outstanding = allocation
            .high_bytes
            .get()
            .checked_sub(totals.known.high)
            .ok_or(Error::Unavailable)?;
        let frozen_part = match Phase::read(&row.get::<_, String>(2)?)? {
            Phase::Active => totals.unknown.high,
            Phase::Orphaned | Phase::Conflict | Phase::Draining => outstanding,
            Phase::Settled => return Err(Error::Unavailable),
        };
        reserved = reserved
            .checked_add(outstanding)
            .ok_or(Error::Unavailable)?;
        frozen = frozen.checked_add(frozen_part).ok_or(Error::Unavailable)?;
    }
    if reserved != month.reserved || frozen > reserved {
        return Err(Error::Unavailable);
    }
    Ok(Some(Snapshot { month, frozen }))
}
