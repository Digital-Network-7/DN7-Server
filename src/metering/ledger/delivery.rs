//! Proof held only by the serialized connection loop for a fresh INSERT.
//! Consuming it is safe exclusively before polling a socket write. A dropped
//! proof never refunds anything. A retry never holds a second proof.
use super::{Failure, Ledger, Phase, Result, Scope};
use rusqlite::{Transaction, params};

pub(in crate::metering) struct Pending {
    row: i64,
    scope: Scope,
}
impl Pending {
    pub(super) fn new(row: i64, scope: Scope) -> Self {
        Self { row, scope }
    }

    pub(in crate::metering) fn withdraw(
        self,
        tx: &Transaction<'_>,
        ms: i64,
    ) -> Result<Option<Scope>> {
        let book = Ledger::at(tx, self.scope.control(), ms)?;
        let share = book.load(self.scope)?;
        if !matches!(
            share.phase,
            Phase::Active | Phase::Draining | Phase::Orphaned
        ) {
            return Err(Failure::Storage);
        }
        if tx.execute(
            "UPDATE traffic_tasks SET withdrawn_ms=? WHERE id=? AND allocation_id=?
            AND withdrawn_ms IS NULL AND last_report IS NULL AND complete=0",
            params![ms, self.row, share.id()],
        )? != 1
        {
            return Err(Failure::Storage);
        }
        let others: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM traffic_tasks
             WHERE allocation_id=? AND withdrawn_ms IS NULL)",
            [share.id()],
            |r| r.get(0),
        )?;
        if others {
            return Ok(None);
        }
        // A share with no possibly delivered task never acquired a burst or
        // performed an operation. Preserve a distinct local withdrawal trace.
        if share.totals.known != Default::default() || share.totals.unknown != Default::default() {
            return Err(Failure::Storage);
        }
        let mut month = share.month(tx)?;
        month.reserved = month
            .reserved
            .checked_sub(share.allocation.high_bytes.get())
            .ok_or(Failure::Storage)?;
        if tx.execute(
            "UPDATE traffic_allocations SET phase='orphaned',withdrawn_ms=?,rate_until_ms=?
            WHERE allocation_id=? AND withdrawn_ms IS NULL",
            params![ms, ms, share.id()],
        )? != 1
        {
            return Err(Failure::Storage);
        }
        month.save(tx, share.owner, share.period)?;
        Ok(Some(self.scope))
    }
}
