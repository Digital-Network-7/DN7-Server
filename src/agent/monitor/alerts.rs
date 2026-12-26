//! Presence deadlines and resource thresholds have different recovery rules.
use super::*;
use serde_json::{Value, json};

fn raise(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    now: i64,
    limit: Option<u8>,
    bp: Option<u16>,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO agent_alerts(agent_id,serial,kind,started_at,threshold_percent,observed_bp)
        SELECT agent_id,next_alert,?2,?3,?4,?5 FROM agent_monitors
        WHERE agent_id=?1 AND NOT EXISTS(
            SELECT 1 FROM agent_alerts WHERE agent_id=?1 AND kind=?2 AND ended_at IS NULL)",
    )?
    .execute(params![id, kind, now, limit, bp])?;
    Ok(())
}

pub(super) fn finish(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    now: i64,
    outcome: &str,
) -> Result<()> {
    tx.prepare_cached(
        "UPDATE agent_alerts SET ended_at=?,outcome=?
        WHERE agent_id=? AND kind=? AND ended_at IS NULL AND started_at<=?",
    )?
    .execute(params![now, outcome, id, kind, now])?;
    Ok(())
}

/// Require three consecutive high samples to open an episode and two
/// consecutive healthy samples to resolve it. Missing values break a run.
pub(super) fn resource(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    now: i64,
    percent: u8,
    levels: [Option<u16>; 3],
) -> Result<()> {
    let bp = u16::from(percent) * 100;
    if levels.iter().all(|v| v.is_some_and(|n| n >= bp)) {
        raise(tx, id, kind, now, Some(percent), levels[0])?;
    } else if levels[..2].iter().all(|v| v.is_some_and(|n| n < bp)) {
        finish(tx, id, kind, now, "recovered")?;
    }
    Ok(())
}

pub(super) fn tick(tx: &Transaction<'_>, now: i64) -> Result<()> {
    let mut query = tx.prepare_cached(
        "SELECT agent_id,heartbeat_due,sample_due FROM agent_monitors
        WHERE heartbeat_due<=?1 OR sample_due<=?1",
    )?;
    let due = query
        .query_map([now], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, heartbeat, sample) in due {
        if let Some(stale) =
            sample.filter(|at| *at <= now && heartbeat.is_none_or(|offline| *at < offline))
        {
            raise(tx, &id, "no_data", stale, None, None)?;
        }
        if let Some(at) = heartbeat.filter(|v| *v <= now) {
            finish(tx, &id, "no_data", at, "offline")?;
            raise(tx, &id, "offline", at, None, None)?;
            tx.execute(
                "UPDATE agent_monitors SET evaluated_at=?,heartbeat_due=NULL,sample_due=NULL WHERE agent_id=?",
                params![now,id],
            )?;
        } else {
            tx.execute(
                "UPDATE agent_monitors SET evaluated_at=?,sample_due=NULL WHERE agent_id=?",
                params![now, id],
            )?;
        }
    }
    Ok(())
}

fn episode(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_,i64>(0)?.to_string(),
        "kind": r.get::<_,String>(1)?,
        "started_at": r.get::<_,i64>(2)?,
        "ended_at": r.get::<_,Option<i64>>(3)?,
        "outcome": r.get::<_,Option<String>>(4)?,
        "threshold_percent": r.get::<_,Option<u8>>(5)?,
        "observed_bp": r.get::<_,Option<u16>>(6)?,
    }))
}

pub(super) fn list(tx: &Transaction<'_>, id: &str, now: i64, before: Option<i64>) -> Result<Value> {
    const PAGE: usize = 20;
    let active = tx
        .prepare_cached(
            "SELECT serial,kind,started_at,ended_at,outcome,threshold_percent,observed_bp
        FROM agent_alerts WHERE agent_id=? AND ended_at IS NULL ORDER BY serial DESC",
        )?
        .query_map([id], episode)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut recent = tx.prepare_cached(
        "SELECT serial,kind,started_at,ended_at,outcome,threshold_percent,observed_bp
        FROM agent_alerts WHERE agent_id=? AND ended_at>=? AND serial<? ORDER BY serial DESC LIMIT ?",
    )?.query_map(params![id, now-RETENTION,before.unwrap_or(i64::MAX),PAGE+1],episode)?
      .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = recent.len() > PAGE;
    recent.truncate(PAGE);
    let next = more.then(|| recent[PAGE - 1]["id"].clone());
    Ok(json!({"active":active,"recent":recent,"next":next}))
}
