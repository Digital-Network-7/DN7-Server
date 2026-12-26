//! Latest-only delivery. All queries are scoped to a provisioned TLS identity.
use super::{Error, Result, region_name};
use dn7_protocol::network::v1::{Action, Carrier, Change};
use rusqlite::{OptionalExtension, Transaction, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    State(Change),
    Wait(u64),
    Current,
}

/// Probe only registered listeners. At most one indexed lookup per active
/// carrier, even when an unrelated offline node has a large backlog.
pub(super) fn due(tx: &Transaction<'_>, now: i64, id: &str) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "SELECT 1 FROM network_deliveries WHERE relay_id=?1 AND acknowledged<revision
         AND (retry_at<=?2 OR retry_at>?2+4) LIMIT 1",
        )?
        .exists(params![id, now])?)
}

fn head(tx: &Transaction<'_>, target: Carrier, id: &str) -> Result<Option<Change>> {
    let relay = target.relay_id.to_string();
    let row = tx
        .query_row(
            "SELECT n.revision,d.revision,n.region,n.state,n.disabled,
            EXISTS(SELECT 1 FROM network_requests r
                   WHERE r.network_id=n.id AND r.relay_id=d.relay_id)
         FROM network_deliveries d JOIN private_networks n ON n.id=d.network_id
         WHERE d.network_id=?1 AND d.relay_id=?2",
            params![id, relay],
            |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, bool>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((revision, desired, region, state, disabled, assigned)) = row else {
        return Ok(None);
    };
    if revision != desired || region != region_name(target.region) {
        return Err(Error::Forbidden);
    }
    let action = match state.as_str() {
        "deleted" => Action::Withdraw,
        _ if !assigned => Action::Withdraw,
        "eligible" if !disabled => Action::Recheck,
        "eligible" | "frozen_region" | "frozen_limit" => Action::Freeze,
        _ => return Err(Error::Unavailable),
    };
    Ok(Some(Change {
        network_id: id.parse().map_err(|_| Error::Unavailable)?,
        revision,
        action,
    }))
}

/// On reconnect replay all retained heads using an exclusive keyset cursor.
/// Then drain new or superseding work before announcing a synchronization barrier.
pub(super) fn next(
    tx: &Transaction<'_>,
    now: i64,
    target: Carrier,
    after: Option<&str>,
) -> Result<Step> {
    let relay = target.relay_id.to_string();
    let pick = |r: &rusqlite::Row<'_>| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    };
    let row = match after {
        Some(cursor) => tx
            .query_row(
                "SELECT network_id,attempts,retry_at FROM network_deliveries
             WHERE relay_id=?1 AND network_id>?2 ORDER BY network_id LIMIT 1",
                params![relay, cursor],
                pick,
            )
            .optional()?,
        None => tx
            .query_row(
                "SELECT network_id,attempts,retry_at FROM network_deliveries
             WHERE relay_id=?1 AND acknowledged<revision ORDER BY retry_at,network_id LIMIT 1",
                [&relay],
                pick,
            )
            .optional()?,
    };
    let Some((id, attempts, retry)) = row else {
        return Ok(Step::Current);
    };
    // A backward wall-clock correction must not strand the queue.
    let delay = retry.saturating_sub(now);
    if (1..=4).contains(&delay) {
        return Ok(Step::Wait(delay as u64));
    }
    let change = head(tx, target, &id)?.ok_or(Error::Unavailable)?;
    let backoff = 1_i64 << attempts.min(2);
    if tx.execute(
        "UPDATE network_deliveries SET attempts=min(attempts+1,2147483647), retry_at=?1
         WHERE network_id=?2 AND relay_id=?3 AND revision=?4",
        params![now + backoff, id, relay, change.revision],
    )? != 1
    {
        return Err(Error::Unavailable);
    }
    Ok(Step::State(change))
}

/// Only called after matching the full echoed frame, including the fresh
/// request ID, on the same socket. A concurrent transition wins the race.
pub(super) fn record(tx: &Transaction<'_>, target: Carrier, expected: Change) -> Result<bool> {
    let id = expected.network_id.to_string();
    if head(tx, target, &id)? != Some(expected) {
        return Ok(false);
    }
    let sql = if expected.action == Action::Withdraw {
        "DELETE FROM network_deliveries WHERE network_id=?1 AND relay_id=?2 AND revision=?3"
    } else {
        "UPDATE network_deliveries SET acknowledged=revision,attempts=0,retry_at=0
         WHERE network_id=?1 AND relay_id=?2 AND revision=?3"
    };
    Ok(tx.execute(
        sql,
        params![id, target.relay_id.to_string(), expected.revision],
    )? == 1)
}
