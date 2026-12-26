//! A metering control identity can be allocated once. The volatile link
//! and its durable identity are created in the same owner transaction.
use super::{Control, Denial, Failure, Ledger, Result};
use rusqlite::{OptionalExtension, Transaction, params};

pub(in crate::metering) fn register(tx: &Transaction<'_>, control: Control) -> Result<()> {
    tx.execute(
        "INSERT INTO meter_generations(control_id,relay_id,instance_id,closed) VALUES(?,?,?,0)",
        params![
            control.control_id.to_string(),
            control.relay_id.to_string(),
            control.instance_id.to_string()
        ],
    )?;
    Ok(())
}

fn live(tx: &Transaction<'_>, control: Control) -> Result<Option<bool>> {
    let row = tx.prepare_cached(
        "SELECT closed,relay_id IS ? AND instance_id IS ? FROM meter_generations WHERE control_id=?",
    )?.query_row(
        params![control.relay_id.to_string(),control.instance_id.to_string(),control.control_id.to_string()],
        |r| Ok((r.get::<_,bool>(0)?,r.get::<_,bool>(1)?)),
    ).optional()?;
    match row {
        Some((true, _)) => Ok(Some(false)),
        Some((false, true)) => Ok(Some(true)),
        Some((false, false)) => Err(Denial::Forbidden.into()),
        None => Ok(None),
    }
}

// The direct ledger entry point can observe a new control before its first
// allocation. A known, closed ID must never go through this path again.
pub(super) fn observe(tx: &Transaction<'_>, control: Control) -> Result<bool> {
    if let Some(active) = live(tx, control)? {
        return Ok(active);
    }
    register(tx, control)?;
    Ok(true)
}

impl Ledger<'_> {
    // Check the durable state at the operation, even for a Ledger obtained
    // earlier in the transaction. Local never-polled withdrawal is separate.
    pub(super) fn require_open(&self) -> Result<()> {
        match live(self.tx, self.control)? {
            Some(true) => Ok(()),
            Some(false) => Err(Denial::Expired.into()),
            None => Err(Failure::Storage),
        }
    }
}

pub(super) fn close(tx: &Transaction<'_>, control: Control, wall: i64) -> Result<()> {
    if observe(tx, control)? {
        let (at, elapsed) = super::observation(tx, wall)?;
        if tx.execute(
            "UPDATE meter_generations SET closed=1,closed_wall=?,closed_elapsed=?
             WHERE control_id=? AND closed=0",
            params![at, elapsed, control.control_id.to_string()],
        )? != 1
        {
            return Err(Failure::Storage);
        }
    }
    Ok(())
}
