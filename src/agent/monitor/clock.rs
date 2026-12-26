//! Monitoring is independent of browser expiry, membership and billing.
//! Reject a displaced UTC clock before it can stamp a sample or an alert.
//! Retention also requires accumulated, locally witnessed time across boots.
use super::*;
use crate::store::clock::Reading;
use std::time::{Duration, Instant};

const CHECKPOINT: i64 = 60;
const MAX_GAP: Duration = Duration::from_secs(CHECKPOINT as u64);

#[derive(Default)]
pub(crate) struct Clock {
    anchor: Option<Reading>,
    previous: Option<Reading>,
    restart: Option<i64>,
    pending: Duration,
    current: Option<i64>,
    high: i64,
    backlog: bool,
}

impl Clock {
    pub(crate) fn start(&mut self, tx: &Transaction<'_>, wall: i64, mono: Instant) -> Result<()> {
        let prior: i64 = tx.query_row(
            "SELECT max(last_wall,coalesce((SELECT max(evaluated_at) FROM agent_monitors),0))
             FROM agent_retention_clock WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let first = Reading { wall, mono };
        self.anchor = Some(first);
        self.previous = Some(first);
        self.pending = Duration::ZERO;
        self.backlog = false;
        self.high = wall;
        // A long legitimate shutdown is indistinguishable from a bad clock
        // on startup. Require a short, stable run before recording again.
        self.restart = (prior > 0 && prior.abs_diff(wall) > GRACE as u64).then_some(prior);
        self.current = self.restart.is_none().then_some(wall);
        Ok(())
    }

    pub(super) fn current(&self) -> Option<i64> {
        self.current
    }

    pub(crate) fn paused(&self) -> bool {
        self.current.is_none()
    }

    fn observe(&mut self, now: Reading) -> bool {
        let Some(anchor) = self.anchor else {
            return false;
        };
        // A regressed reading cannot be the start of a new interval. Keep
        // the latest observation so a repeated interval cannot be credited.
        if self.previous.is_some_and(|prior| now.mono < prior.mono) {
            return false;
        }
        let interval = self
            .previous
            .replace(now)
            .and_then(|last| now.verified_since(last, MAX_GAP));
        let Some(uptime) = now.mono.checked_duration_since(anchor.mono) else {
            return false;
        };
        let expected = anchor.wall.saturating_add(uptime.as_secs() as i64);
        // Keep a longer reference as well as checking adjacent readings.
        // Repeated polling must not turn a sustained jump into a trusted clock.
        let agrees = now.wall.abs_diff(expected) <= 2;
        if let Some(prior) = self.restart {
            if now.wall.abs_diff(prior) > GRACE as u64 {
                if !agrees {
                    self.anchor = Some(now);
                    return false;
                }
                if uptime.as_secs() < MIN_SPACING as u64 {
                    return false;
                }
            }
            self.anchor = Some(now);
            self.restart = None;
            return true;
        }
        if !agrees || now.wall < self.high {
            return false;
        }
        if uptime >= Duration::from_secs(3600) {
            self.anchor = Some(now);
        }
        if let (Some(_), Some(span)) = (self.current, interval) {
            self.pending += span;
        }
        true
    }

    pub(crate) fn tick(&mut self, tx: &Transaction<'_>, wall: i64, mono: Instant) -> Result<()> {
        let valid = self.observe(Reading { wall, mono });
        self.current = valid.then_some(wall);
        if !valid {
            return Ok(());
        }
        self.high = wall;
        // No periodic writes for a database that never enabled monitoring.
        let checkpoint = self.pending >= MAX_GAP;
        if checkpoint {
            let seconds = self.pending.as_secs() as i64;
            self.pending -= Duration::from_secs(seconds as u64);
            tx.prepare_cached(
                "UPDATE agent_retention_clock SET elapsed=elapsed+?,last_wall=?
                 WHERE singleton=1 AND EXISTS(SELECT 1 FROM agent_monitors)",
            )?
            .execute(params![seconds, wall])?;
        }
        alerts::tick(tx, wall)?;
        // Timestamps on rows can precede their insertion by less than one
        // checkpoint. Include that margin and retain the original UTC bound.
        // Retry full batches on following maintenance cycles. A protected
        // backlog need not be scanned again on every unrelated request.
        if checkpoint || self.backlog {
            self.backlog = prune(tx, wall, RETENTION + CHECKPOINT)?;
        }
        Ok(())
    }
}
