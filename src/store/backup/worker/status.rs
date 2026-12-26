//! The status command may run while an upload owns the writer lock. It
//! never initializes storage, reads remote credentials or contacts S3.
use super::*;
use orion::aead::{self, SecretKey};
use rusqlite::OpenFlags;
use std::time::Duration;

#[cfg(test)]
mod tests;

struct Stream {
    data: Value,
    overdue: bool,
    overdue_remote: bool,
    attention: bool,
}

#[derive(serde::Serialize)]
struct Pending {
    batch: Batch,
    phase: &'static str,
    stored_bytes: u64,
    records: u64,
    repair_attempts: u64,
    repair_blocked: bool,
    first_missing_ms: Option<i64>,
}

fn batch(row: &rusqlite::Row<'_>, cfg: &Config, kind: Kind) -> rusqlite::Result<Batch> {
    Ok(Batch {
        id: Uuid::from_bytes(row.get(0)?),
        dataset: cfg.dataset,
        environment: cfg.environment,
        kind,
        created_ms: row.get(1)?,
    })
}

fn pending(db: &Connection, cfg: &Config, kind: Kind, seq: i64) -> Result<Pending> {
    let (batch, phase, stored_bytes, records) = db.query_row(
        "SELECT id,created_ms,phase,stored_bytes,records FROM jobs WHERE seq=? AND kind=?",
        params![seq, kind as i64],
        |r| Ok((batch(r, cfg, kind)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    // Status is read-only, including before the first writer has upgraded
    // an existing queue. Reporting a durable block does not depend on a
    // separate health update making it to disk.
    let state = if db
        .prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='transfer_recovery'")?
        .exists([])?
    {
        db.query_row(
            "SELECT retries,blocked,missing_ms FROM transfer_recovery WHERE job=?",
            [batch.id.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
    } else {
        None
    };
    let (repair_attempts, repair_blocked, first_missing_ms) = state.unwrap_or((0, false, None));
    Ok(Pending {
        repair_attempts,
        repair_blocked,
        first_missing_ms,
        batch,
        phase: match phase {
            catalog::LOCAL => "local",
            catalog::PARTS => "parts",
            catalog::COMPLETING => "completing",
            catalog::UPLOADED => "uploaded",
            _ => return Err(Error::Integrity),
        },
        stored_bytes,
        records,
    })
}

fn stream(
    db: &Connection,
    cfg: &Config,
    kind: Kind,
    window: Option<i64>,
    now: Option<i64>,
) -> Result<Stream> {
    // Pick the same FIFO head as the sender in the existing aggregate pass.
    // A wall-clock minimum could describe a completely different job.
    let (building, waiting, bytes, last_local, last_verified, pieces, records, head) = db
        .query_row(
            "SELECT count(*) FILTER (WHERE phase=0),count(*) FILTER (WHERE phase BETWEEN 1 AND 4),
        coalesce(sum(stored_bytes) FILTER (WHERE phase BETWEEN 1 AND 4),0),
        max(created_ms) FILTER (WHERE phase>0),max(verified_ms),
        count(*) FILTER(WHERE phase=5),coalesce(sum(records) FILTER(WHERE phase=5),0),
        min(seq) FILTER (WHERE phase BETWEEN 1 AND 4)
        FROM jobs WHERE kind=?",
            [kind as i64],
            |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, u64>(5)?,
                    r.get::<_, u64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )?;
    let oldest = head.map(|seq| pending(db, cfg, kind, seq)).transpose()?;
    // Use verified_order backwards and break equal verification times by
    // sequence. A new local snapshot can be much fresher than this one.
    let verified_created = last_verified
        .map(|ms| {
            db.query_row(
                "SELECT created_ms FROM jobs WHERE kind=? AND phase=5 AND verified_ms=?
                 ORDER BY seq DESC LIMIT 1",
                params![kind as i64, ms],
                |row| row.get::<_, i64>(0),
            )
        })
        .transpose()?;
    let mut recent = Vec::new();
    let mut jobs = db.prepare(
        "SELECT id,created_ms,stored_bytes,records,verified_ms,phase FROM jobs
         WHERE kind=? AND phase>0 ORDER BY seq DESC LIMIT 10",
    )?;
    let mut rows = jobs.query([kind as i64])?;
    while let Some(r) = rows.next()? {
        let batch = batch(r, cfg, kind)?;
        recent.push(json!({
            "batch":batch,"stored_bytes":r.get::<_,u64>(2)?,"records":r.get::<_,u64>(3)?,
            "verified_ms":r.get::<_,Option<i64>>(4)?,"remote_verified":r.get::<_,i64>(5)?==catalog::VERIFIED
        }));
    }
    let remote = cfg.remote().is_ok();
    let stale = |ms, limit| now.is_none_or(|at| at < ms || at.saturating_sub(ms) > limit);
    let first = oldest.as_ref().map(|item| item.batch.created_ms);
    let blocked = oldest.as_ref().is_some_and(|h| h.repair_blocked);
    let backlog = waiting > 10;
    let pending_overdue = remote && first.is_some_and(|ms| stale(ms, DAY));
    // A drained daily ledger may have no batches at all. Before the first
    // scheduled run there is no persisted provisioning time to compare.
    let (observed, limit) = match kind {
        Kind::Full => (
            last_local,
            cfg.full_interval_days.map(|d| (i64::from(d) + 1) * DAY),
        ),
        Kind::Metering => (window, cfg.daily_archive.then_some(2 * DAY)),
    };
    // Before the first drain a partial export establishes progress, but a
    // recent piece must never mask a previously missed drain.
    let overdue = observed
        .or(last_local)
        .zip(limit)
        .is_some_and(|(ms, age)| stale(ms, age));
    let schedule = match (limit, observed, overdue) {
        (None, _, _) => "disabled",
        (_, _, true) => "overdue",
        (_, None, _) => "unobserved",
        _ => "current",
    };
    let overdue_remote = remote
        && kind == Kind::Full
        && verified_created
            .or(first)
            .zip(limit)
            .is_some_and(|(ms, age)| stale(ms, age));
    Ok(Stream {
        data: json!({"building":building,"awaiting_remote":waiting,"waiting_bytes":bytes,
            "last_local_ms":last_local,"last_verified_ms":last_verified,"verified_batches":pieces,
            "verified_records":records,"recent":recent,"oldest_pending":oldest,
            "last_verified_created_ms":verified_created,"backlog_over_10":backlog,
            "pending_overdue":pending_overdue,"schedule_state":schedule}),
        overdue,
        overdue_remote,
        attention: overdue || overdue_remote || pending_overdue || (remote && (backlog || blocked)),
    })
}

/// Use a single read snapshot for both status and disaster recovery metadata.
pub(super) fn inspect<T>(
    cfg: &Config,
    key: &SecretKey,
    read: impl FnOnce(&Connection, Option<i64>, bool) -> Result<T>,
) -> Result<T> {
    let path = cfg.state.join("queue.sqlite3");
    private::open(&path)?;
    for name in [
        "queue.sqlite3-wal",
        "queue.sqlite3-shm",
        "queue.sqlite3-journal",
    ] {
        let item = cfg.state.join(name);
        match item.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Ok(info) if private::valid(&info) => (),
            _ => return Err(Error::Access),
        }
    }
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_millis(250))?;
    db.execute_batch("PRAGMA query_only=ON;PRAGMA trusted_schema=OFF;")?;
    let tx = db.transaction()?;
    if tx.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? != 0x444e3742 {
        return Err(Error::Schema);
    }
    let (marker, window, target) = tx.query_row(
        "SELECT marker,archived_window,target FROM scope WHERE singleton=1",
        [],
        |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<[u8; 32]>>(2)?,
            ))
        },
    )?;
    let expected = serde_json::to_vec(&("dn7-backup-v1", cfg.environment, cfg.dataset))
        .map_err(|_| Error::Config)?;
    if aead::open(key, &marker)? != expected {
        return Err(Error::Config);
    }
    if let Ok(s) = cfg.remote() {
        let configured = s.target()?;
        if target.is_some_and(|value| configured != value) {
            return Err(Error::Config);
        }
    }
    read(&tx, window, target.is_some())
}

pub(super) fn report(cfg: &Config, key: &SecretKey) -> Result<Value> {
    inspect(cfg, key, |tx, window, bound| {
        report_snapshot(cfg, tx, window, bound)
    })
}

fn report_snapshot(
    cfg: &Config,
    tx: &Connection,
    window: Option<i64>,
    bound: bool,
) -> Result<Value> {
    let mut health = serde_json::Map::new();
    let mut warning = false;
    for task in ["full", "metering", "send_full", "send_metering"] {
        let row = tx
            .query_row(
                "SELECT checked_ms,success_ms,last_error,failures FROM health WHERE task=?",
                [task],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, u64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((at, success, code, retries)) = row else {
            continue;
        };
        let category = code
            .map(|s| serde_json::from_str::<Error>(&s).map_err(|_| Error::Integrity))
            .transpose()?;
        warning |= category.is_some();
        health.insert(
            task.into(),
            json!({"last_check_ms":at,"last_success_ms":success,
            "last_error":category,"consecutive_failures":retries}),
        );
    }
    let remaining = private::available(&cfg.state)?;
    let floor = cfg.limits().floor;
    let low = remaining <= floor;
    let now = super::super::now_ms().ok();
    let full = stream(tx, cfg, Kind::Full, window, now)?;
    let metering = stream(tx, cfg, Kind::Metering, window, now)?;
    let active = cfg.remote().is_ok();
    Ok(
        json!({"dataset":cfg.dataset,"environment":cfg.environment,"remote_enabled":active,"target_bound":bound,
        "health":health,"attention":warning || low || full.attention || metering.attention,
        "overdue_full":full.overdue,"overdue_remote_full":full.overdue_remote,
        "overdue_metering":metering.overdue,
        "available_bytes":remaining,"reserve_bytes":floor,"disk_low":low,
        "automatic_deletion":false,"last_drained_window_ms":window,
        "full":full.data,"metering":metering.data}),
    )
}
