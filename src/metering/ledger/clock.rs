//! Independent evidence of elapsed time. No authorization or cleanup decision
//! depends on this clock. Only a live process can witness a short interval.
use crate::{
    error::{Error, Result},
    store::clock::Reading,
};
use rusqlite::{Transaction, params};
use std::time::Duration;

const CHECKPOINT: Duration = Duration::from_secs(60);
const MAX_EPOCH: Duration = Duration::from_secs(86_400);

pub(super) fn day(wall: i64) -> i64 {
    wall / 86_400 * 86_400
}

pub(super) fn observation(
    tx: &Transaction<'_>,
    wall: i64,
) -> super::Result<(Option<i64>, Option<i64>)> {
    let (trusted, last, elapsed) = tx
        .prepare_cached(
            "SELECT trusted,last_wall,elapsed FROM meter_retention_clock WHERE singleton=1",
        )?
        .query_row([], |r| {
            Ok((
                r.get::<_, bool>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
    Ok(
        if trusted && wall >= last && wall.abs_diff(last) <= CHECKPOINT.as_secs() {
            (Some(wall), Some(elapsed))
        } else {
            (None, None)
        },
    )
}

pub(super) fn seal(tx: &Transaction<'_>) -> Result<()> {
    tx.execute(
        "UPDATE meter_archive_source SET sealed_through=(SELECT max(event_id) FROM meter_archive_events)
         WHERE singleton=1 AND sealed_through<(SELECT max(event_id) FROM meter_archive_events)",[]
    )?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(in crate::metering) struct Clock {
    anchor: Reading,
    previous: Reading,
    last_wall: i64,
    high: i64,
    trusted: bool,
    warming: bool,
    interrupted: bool,
    pending: Duration,
    epoch: Reading,
}

impl Clock {
    pub(in crate::metering) fn start(tx: &Transaction<'_>, now: Reading) -> Result<Self> {
        let (last, prior, legacy) = tx.query_row(
            "SELECT last_wall,trusted,legacy_task>0 OR legacy_control>0
             FROM meter_retention_clock CROSS JOIN meter_archive_source",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            },
        )?;
        // No downtime credit. A long or displaced restart requires a new
        // minute of consistent samples before UTC can be used for summaries.
        let trusted = (last == 0 && !legacy)
            || (prior && now.wall >= last && now.wall.abs_diff(last) <= CHECKPOINT.as_secs());
        let wall = if trusted { now.wall } else { last };
        tx.execute(
            "UPDATE meter_retention_clock SET last_wall=?,trusted=? WHERE singleton=1",
            params![wall, trusted],
        )?;
        Ok(Self {
            anchor: now,
            previous: now,
            last_wall: wall,
            high: wall,
            trusted,
            warming: !trusted,
            interrupted: false,
            pending: Duration::ZERO,
            epoch: now,
        })
    }

    // A failed operation must not restart the UTC reference or give age
    // credit for an uncommitted or otherwise unobserved interval.
    pub(in crate::metering) fn interrupt(&mut self) {
        self.pending = Duration::ZERO;
        self.interrupted = true;
    }

    pub(in crate::metering) fn paused(&self) -> bool {
        !self.trusted
    }

    pub(in crate::metering) fn tick(&mut self, tx: &Transaction<'_>, now: Reading) -> Result<()> {
        let interval = now.verified_since(self.previous, CHECKPOINT);
        let uptime = now.mono.checked_duration_since(self.anchor.mono);
        let agrees = uptime.is_some_and(|span| {
            self.anchor
                .wall
                .saturating_add(span.as_secs() as i64)
                .abs_diff(now.wall)
                <= 2
        });
        if now.mono >= self.previous.mono {
            self.previous = now;
            if self.warming && (!agrees || interval.is_none()) {
                self.anchor = now;
            }
        }
        let trusted = interval.is_some()
            && agrees
            && now.wall >= self.high
            && (!self.warming
                || now.mono.saturating_duration_since(self.anchor.mono) >= CHECKPOINT);
        if trusted {
            self.warming = false;
            self.high = now.wall;
            if self.trusted && !self.interrupted {
                self.pending += interval.ok_or(Error::Unavailable)?;
            }
            if uptime.is_some_and(|span| span >= Duration::from_secs(3600)) {
                self.anchor = now;
            }
        } else {
            // A gap can only lose uncheckpointed time. Never infer its age.
            self.pending = Duration::ZERO;
        }

        // Close a prefix in constant space even when no Relay is connected.
        // A bad wall clock may prevent dating a group, never sealing it.
        if (trusted && day(now.wall) != day(self.epoch.wall))
            || now.mono.saturating_duration_since(self.epoch.mono) >= MAX_EPOCH
        {
            seal(tx)?;
            self.epoch = now;
        }
        if self.trusted != trusted
            || self.pending >= CHECKPOINT
            || (trusted && now.wall.abs_diff(self.last_wall) >= CHECKPOINT.as_secs())
        {
            let seconds = i64::try_from(self.pending.as_secs()).map_err(|_| Error::Unavailable)?;
            self.pending -= Duration::from_secs(seconds as u64);
            if trusted {
                self.last_wall = now.wall;
            }
            tx.execute(
                "UPDATE meter_retention_clock SET elapsed=elapsed+?,last_wall=?,trusted=?
                WHERE singleton=1",
                params![seconds, self.last_wall, trusted],
            )?;
        }
        self.trusted = trusted;
        self.interrupted = false;
        Ok(())
    }
}
