//! Remember the earliest scheduled retirement with no configured listener.
//! Only startup, recovery and reaching that deadline need a database scan.
#[cfg(test)]
mod tests;

use super::{Error, Policy, RelayId, Result};
use rusqlite::{Transaction, params};
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy)]
struct Deadline {
    utc: u64,
    wall: Duration,
    at: Instant,
}

impl Deadline {
    // Preserve the original monotonic limit through a UTC rollback, even
    // across several retirements or a reset within this process.
    fn through(self, wall: Duration, at: Instant) -> Duration {
        wall.max(
            self.wall
                .saturating_add(at.saturating_duration_since(self.at)),
        )
    }
}

#[derive(Default)]
pub(super) struct Removed {
    next: Option<Deadline>,
    // Some(None) means the transaction sealed the last scheduled ID.
    pending: Option<Option<Deadline>>,
}

impl Removed {
    pub(super) fn due(&self) -> bool {
        // A pending change from an aborted transaction must be recomputed
        // from durable rows before the next commit.
        self.pending.is_some()
            || self.next.is_some_and(|next| {
                let at = Instant::now();
                let wall = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                next.through(wall, at).as_secs() >= next.utc
            })
    }

    pub(super) fn refresh(
        &mut self,
        tx: &Transaction<'_>,
        policies: &HashMap<RelayId, Policy>,
    ) -> Result<()> {
        let at = Instant::now();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?;
        let configured = serde_json::to_string(&policies.keys().collect::<Vec<_>>())
            .map_err(|_| Error::Unavailable)?;
        self.refresh_at(tx, &configured, wall, at)
    }

    fn refresh_at(
        &mut self,
        tx: &Transaction<'_>,
        configured: &str,
        wall: Duration,
        at: Instant,
    ) -> Result<()> {
        let through = self.next.map_or(wall, |next| next.through(wall, at));
        // The existing retirement trigger unassigns the old carrier,
        // preserves intent and supersedes pending deliveries atomically.
        tx.execute(
            "UPDATE route_retirements SET retired=1 WHERE retired=0 AND expires_at<=?1
             AND relay_id NOT IN (SELECT value FROM json_each(?2))",
            params![through.as_secs(), configured],
        )?;
        let utc: Option<u64> = tx.query_row(
            "SELECT min(expires_at) FROM route_retirements WHERE retired=0
             AND relay_id NOT IN (SELECT value FROM json_each(?1))",
            [configured],
            |row| row.get(0),
        )?;
        self.pending = Some(utc.map(|utc| Deadline {
            utc,
            wall: through,
            at,
        }));
        Ok(())
    }

    pub(super) fn committed(&mut self) {
        if let Some(next) = self.pending.take() {
            self.next = next;
        }
    }
}
