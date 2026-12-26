//! The status command may run while an upload owns the writer lock. It
//! never initializes storage, reads remote credentials or contacts S3.
use super::*;
use orion::aead::{self, SecretKey};
use rusqlite::OpenFlags;
use std::time::Duration;

fn stream(db: &Connection, cfg: &Config, kind: Kind) -> Result<Value> {
    let (building, waiting, bytes, last_local, last_verified, pieces, records): (
        u64,
        u64,
        u64,
        Option<i64>,
        Option<i64>,
        u64,
        u64,
    ) = db.query_row(
        "SELECT count(*) FILTER (WHERE phase=0),count(*) FILTER (WHERE phase BETWEEN 1 AND 4),
        coalesce(sum(stored_bytes) FILTER (WHERE phase BETWEEN 1 AND 4),0),
        max(created_ms) FILTER (WHERE phase>0),max(verified_ms),
        count(*) FILTER(WHERE phase=5),coalesce(sum(records) FILTER(WHERE phase=5),0)
        FROM jobs WHERE kind=?",
        [kind as i64],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    )?;
    let mut recent = Vec::new();
    let mut jobs=db.prepare(
        "SELECT id,created_ms,stored_bytes,records,verified_ms,phase FROM jobs WHERE kind=? AND phase>0 ORDER BY seq DESC LIMIT 10")?;
    let mut rows = jobs.query([kind as i64])?;
    while let Some(r) = rows.next()? {
        let id = Uuid::from_bytes(r.get(0)?);
        let batch = Batch {
            id,
            dataset: cfg.dataset,
            environment: cfg.environment,
            kind,
            created_ms: r.get(1)?,
        };
        recent.push(json!({
            "batch":batch,"stored_bytes":r.get::<_,u64>(2)?,"records":r.get::<_,u64>(3)?,
            "verified_ms":r.get::<_,Option<i64>>(4)?,"remote_verified":r.get::<_,i64>(5)?==catalog::VERIFIED
        }));
    }
    Ok(
        json!({"building":building,"awaiting_remote":waiting,"waiting_bytes":bytes,
        "last_local_ms":last_local,"last_verified_ms":last_verified,"verified_batches":pieces,
        "verified_records":records,"recent":recent}),
    )
}

pub(super) fn report(cfg: &Config, key: &SecretKey) -> Result<Value> {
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
    let full = stream(&tx, cfg, Kind::Full)?;
    let metering = stream(&tx, cfg, Kind::Metering)?;
    let active = cfg.remote().is_ok();
    let stale = cfg.full_interval_days.is_some_and(|d| {
        let limit = DAY * (i64::from(d) + 1);
        full["last_local_ms"].as_i64().is_none_or(|ms| {
            super::super::now_ms().map_or(true, |now| now < ms || now - ms > limit)
        })
    });
    Ok(
        json!({"dataset":cfg.dataset,"environment":cfg.environment,"remote_enabled":active,"target_bound":target.is_some(),
        "health":health,"attention":warning || low || stale,"overdue_full":stale,
        "available_bytes":remaining,"reserve_bytes":floor,"disk_low":low,
        "automatic_deletion":false,"last_drained_window_ms":window,
        "full":full,"metering":metering}),
    )
}
