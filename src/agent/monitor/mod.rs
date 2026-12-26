//! Owner-authorized history for a paired installation. No SSH access, path,
//! command, endpoint, provider meter or membership data enters this module.
mod alerts;
mod api;
mod clock;
mod history;
mod record;
#[cfg(test)]
mod tests;

use crate::error::{Error, Result};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

pub(super) use api::routes;
pub(crate) use clock::Clock;
pub(super) use record::Recorder;
const DAY: i64 = 86_400;
const RETENTION: i64 = 7 * DAY;
const GRACE: i64 = 90;
const MIN_SPACING: i64 = 20;
const MAX_SPACING: i64 = 60;

#[derive(Clone, Copy, Serialize, Eq, PartialEq)]
struct Policy {
    enabled: bool,
    cpu_percent: u8,
    memory_percent: u8,
    disk_percent: u8,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            cpu_percent: 90,
            memory_percent: 90,
            disk_percent: 90,
        }
    }
}

#[derive(Clone, Copy)]
struct Settings {
    revision: i64,
    policy: Policy,
    evaluated_at: i64,
    last_heartbeat: Option<i64>,
    last_sample: Option<i64>,
    sample_due: Option<i64>,
    heartbeat_due: Option<i64>,
}

fn settings(tx: &Transaction<'_>, id: &str) -> Result<Option<Settings>> {
    let mut query = tx.prepare_cached(
        "SELECT revision,enabled,cpu_percent,memory_percent,disk_percent,evaluated_at,
                last_heartbeat,last_sample,sample_due,heartbeat_due
         FROM agent_monitors WHERE agent_id=?",
    )?;
    Ok(query
        .query_row([id], |r| {
            Ok(Settings {
                revision: r.get(0)?,
                policy: Policy {
                    enabled: r.get(1)?,
                    cpu_percent: r.get(2)?,
                    memory_percent: r.get(3)?,
                    disk_percent: r.get(4)?,
                },
                evaluated_at: r.get(5)?,
                last_heartbeat: r.get(6)?,
                last_sample: r.get(7)?,
                sample_due: r.get(8)?,
                heartbeat_due: r.get(9)?,
            })
        })
        .optional()?)
}

// Limit the candidate set using the existing UTC indexes before filtering
// by verified age. A large backlog must not cause an unbounded scan or write.
fn prune(tx: &Transaction<'_>, now: i64, age: i64) -> Result<bool> {
    let before = now - RETENTION;
    let samples = tx
        .prepare_cached(
            "DELETE FROM agent_observations WHERE rowid IN
        (SELECT rowid FROM agent_observations WHERE observed_at<? ORDER BY observed_at LIMIT 512)
        AND retained_since<(SELECT elapsed-? FROM agent_retention_clock WHERE singleton=1)",
        )?
        .execute([before, age])?;
    let alerts = tx
        .prepare_cached(
            "DELETE FROM agent_alerts WHERE rowid IN
        (SELECT rowid FROM agent_alerts WHERE ended_at<? ORDER BY ended_at LIMIT 256)
        AND retained_since<(SELECT elapsed-? FROM agent_retention_clock WHERE singleton=1)",
        )?
        .execute([before, age])?;
    Ok(samples == 512 || alerts == 256)
}

fn configure(
    tx: &Transaction<'_>,
    id: &str,
    revision: i64,
    policy: Policy,
    now: i64,
) -> Result<()> {
    if [
        policy.cpu_percent,
        policy.memory_percent,
        policy.disk_percent,
    ]
    .iter()
    .any(|p| !(1..=100).contains(p))
    {
        return Err(Error::InvalidInput);
    }
    let existing = settings(tx, id)?;
    if revision != existing.map_or(1, |s| s.revision) || revision >= 9_007_199_254_740_991 {
        return Err(Error::VersionConflict);
    }
    if existing.is_some_and(|s| now < s.evaluated_at) {
        return Err(Error::BrowserClockBehind);
    }
    let prior = existing.is_some_and(|s| s.policy.enabled);
    if existing.map(|s| s.policy).unwrap_or_default() == policy {
        return Ok(());
    }
    if !prior && !policy.enabled {
        // Repeating the same stop is idempotent. A different threshold
        // needs an explicit enable or an edit on an active monitor.
        return Err(Error::OperationConflict);
    }
    let due = policy.enabled.then_some(now + GRACE);
    let count = tx.execute(
        "INSERT INTO agent_monitors(agent_id,revision,enabled,cpu_percent,memory_percent,disk_percent,
        evaluated_at,heartbeat_due,sample_due) VALUES(?,?,?,?,?,?,?,?,?)
        ON CONFLICT(agent_id) DO UPDATE SET revision=excluded.revision,enabled=excluded.enabled,
            cpu_percent=excluded.cpu_percent,memory_percent=excluded.memory_percent,
            disk_percent=excluded.disk_percent,
            evaluated_at=excluded.evaluated_at,
            heartbeat_due=CASE WHEN agent_monitors.enabled AND excluded.enabled
                THEN agent_monitors.heartbeat_due ELSE excluded.heartbeat_due END,
            sample_due=CASE WHEN agent_monitors.enabled AND excluded.enabled
                THEN agent_monitors.sample_due ELSE excluded.sample_due END
        WHERE agent_monitors.revision=?",
        params![
            id, revision+1, policy.enabled, policy.cpu_percent, policy.memory_percent,
            policy.disk_percent, now, due, due, revision
        ],
    )?;
    if count != 1 {
        return Err(Error::VersionConflict);
    }
    if prior {
        let outcome = if policy.enabled {
            "rules_changed"
        } else {
            "disabled"
        };
        tx.execute(
            "UPDATE agent_alerts SET ended_at=max(started_at,?),outcome=?
            WHERE agent_id=? AND ended_at IS NULL
            AND (?=0 OR kind IN ('cpu','memory','disk'))",
            params![now, outcome, id, policy.enabled],
        )?;
    }
    Ok(())
}
