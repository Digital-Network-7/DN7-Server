//! Online SQLite snapshots and independent restore checks.

use super::{
    Error, Inventory, Result,
    private::{self, Scratch},
};
use crate::store::{APPLICATION_ID, MIGRATIONS, verify_schema};
use ring::digest::{SHA256, digest};
use rusqlite::{
    Connection, OpenFlags, Transaction,
    backup::{Backup, StepResult},
};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

const DB: &str = "control.sqlite3";
const WAL: &str = "control.sqlite3-wal";
const MAX_READ: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub max_bytes: u64,
    pub floor: u64,
    pub wal_growth: u64,
}

fn sidecar(dir: &Path, name: &str) -> Result<u64> {
    let path = dir.join(name);
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
        Ok(info) if private::valid(&info) => Ok(info.len()),
        Ok(_) => Err(Error::Access),
    }
}

pub(super) fn source(dir: &Path) -> Result<Connection> {
    private::directory(dir)?;
    if sidecar(dir, DB)? == 0 {
        return Err(Error::NotFound);
    }
    for name in [WAL, "control.sqlite3-shm", "control.sqlite3-journal"] {
        sidecar(dir, name)?;
    }
    let db = read_db(&dir.join(DB))?;
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode != "wal" {
        return Err(Error::Schema);
    }
    Ok(db)
}

fn read_db(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_millis(100))?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA foreign_keys=ON;PRAGMA query_only=ON;PRAGMA cache_size=-4096;")?;
    Ok(db)
}

pub(super) fn wal_size(dir: &Path) -> Result<u64> {
    sidecar(dir, WAL)
}

fn database_id(db: &Connection) -> Result<uuid::Uuid> {
    let bytes = db.query_row(
        "SELECT source_id FROM meter_archive_source WHERE singleton=1",
        [],
        |r| r.get::<_, [u8; 16]>(0),
    )?;
    let id = uuid::Uuid::from_bytes(bytes);
    if id.is_nil() {
        return Err(Error::Integrity);
    }
    Ok(id)
}
pub(super) fn identity(dir: &Path) -> Result<uuid::Uuid> {
    let mut db = source(dir)?;
    let tx = db.transaction()?;
    if history(&tx)? != MIGRATIONS.len() {
        return Err(Error::Schema);
    }
    database_id(&tx)
}

pub(super) fn history(tx: &Transaction<'_>) -> Result<usize> {
    if tx.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? != APPLICATION_ID {
        return Err(Error::Schema);
    }
    let applied = tx.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| {
        r.get::<_, usize>(0)
    })?;
    if !(13..=MIGRATIONS.len()).contains(&applied) {
        return Err(Error::Schema);
    }
    let mut checksums = tx.prepare("SELECT checksum FROM schema_migrations WHERE version=?")?;
    for (i, sql) in MIGRATIONS.iter().take(applied).enumerate() {
        let seen: Vec<u8> = checksums.query_row([i + 1], |r| r.get(0))?;
        if seen != digest(&SHA256, sql.as_bytes()).as_ref() {
            return Err(Error::Schema);
        }
    }
    Ok(applied)
}

/// This full scan only touches a closed private copy, never a live WAL.
pub(super) fn verify(path: &Path) -> Result<Inventory> {
    verify_for(path, None)
}

pub(super) fn verify_for(path: &Path, expected: Option<uuid::Uuid>) -> Result<Inventory> {
    let mut db = read_db(path)?;
    let tx = db.transaction()?;
    let applied = history(&tx)?;
    if let Some(id) = expected
        && (applied < 28 || database_id(&tx)? != id)
    {
        return Err(Error::Integrity);
    }
    verify_schema(&tx, applied).map_err(|_| Error::Schema)?;
    if tx.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))? != "ok" {
        return Err(Error::Integrity);
    }
    let mut names = tx.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*'",
    )?;
    let mut records = 0u64;
    for name in names.query_map([], |r| r.get::<_, String>(0))? {
        // Only identifiers in the already matched local migration catalog.
        let name = name?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Error::Schema);
        }
        let rows = tx.query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |r| {
            r.get::<_, u64>(0)
        })?;
        records = records.checked_add(rows).ok_or(Error::Limit)?;
    }
    Ok(Inventory {
        schema: applied,
        records,
        first_ms: None,
        last_ms: None,
        range: None,
    })
}

pub(super) fn full(dir: &Path, spool: &Path, limits: Limits) -> Result<(Scratch, Inventory)> {
    capture(dir, spool, limits, || Ok(()))
}

fn capture(
    dir: &Path,
    spool: &Path,
    limits: Limits,
    mut after_step: impl FnMut() -> Result<()>,
) -> Result<(Scratch, Inventory)> {
    let scratch = Scratch::new(spool)?;
    {
        let mut db = source(dir)?;
        let started = Instant::now();
        let wal = sidecar(dir, WAL)?;
        // Pin one read snapshot. Concurrent commits remain in WAL, so a
        // steady writer cannot force the copy to restart indefinitely.
        let tx = db.transaction()?;
        if history(&tx)? != MIGRATIONS.len() {
            return Err(Error::Schema);
        }
        let pages = tx.query_row("PRAGMA page_count", [], |r| r.get::<_, u64>(0))?;
        let size = tx.query_row("PRAGMA page_size", [], |r| r.get::<_, u64>(0))?;
        let bytes = pages.checked_mul(size).ok_or(Error::Limit)?;
        if bytes == 0 || bytes > limits.max_bytes {
            return Err(Error::Limit);
        }
        private::reserve(spool, bytes, limits.floor)?;
        private::reserve(dir, 0, limits.floor)?;
        let mut target = Connection::open_with_flags(
            scratch.path(),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        target.execute_batch(
            "PRAGMA trusted_schema=OFF;PRAGMA cache_size=-4096;PRAGMA synchronous=FULL;",
        )?;
        {
            let copy = Backup::new(&tx, &mut target)?;
            // About 1 MiB per step, with a brief yield between steps.
            let step = i32::try_from((1024 * 1024 / size).max(1)).map_err(|_| Error::Limit)?;
            loop {
                if started.elapsed() >= MAX_READ
                    || sidecar(dir, WAL)?.saturating_sub(wal) > limits.wal_growth
                {
                    return Err(Error::Busy);
                }
                private::reserve(dir, 0, limits.floor)?;
                private::reserve(spool, 0, limits.floor)?;
                match copy.step(step)? {
                    StepResult::Done => break,
                    StepResult::More => after_step()?,
                    StepResult::Busy | StepResult::Locked => return Err(Error::Busy),
                    _ => return Err(Error::Storage),
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
        tx.commit()?;
        drop(db);
        // Restore must be possible from this file alone.
        let mode: String = target.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
        if mode != "delete" {
            return Err(Error::Storage);
        }
        target.close().map_err(|(_, e)| Error::from(e))?;
    }
    scratch.file().sync_all()?;
    let inventory = verify(scratch.path())?;
    Ok((scratch, inventory))
}

#[cfg(test)]
mod tests;
