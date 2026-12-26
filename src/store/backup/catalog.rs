//! Private, resumable transfer journal.

#[cfg(test)]
mod tests;

use super::{Batch, Error, Kind, Manifest, Result, config::Config, private};
use orion::aead::{self, SecretKey};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    fs::File,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(super) const NEW: i64 = 0;
pub(super) const LOCAL: i64 = 1;
pub(super) const PARTS: i64 = 2;
pub(super) const COMPLETING: i64 = 3;
pub(super) const UPLOADED: i64 = 4;
pub(super) const VERIFIED: i64 = 5;
const SCHEMA: &str = include_str!("catalog.sql");
const UPGRADES: &[&str] = &[include_str!("catalog/recovery.sql")];
const APPLICATION_ID: i64 = 0x444e3742;

pub(super) struct Catalog<'a> {
    pub config: &'a Config,
    pub key: &'a SecretKey,
    pub db: Connection,
    _lock: File,
}

#[derive(Clone, Copy)]
pub(super) struct Job {
    pub batch: Batch,
    pub phase: i64,
}

impl Batch {
    pub(super) fn blob(self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.blob", self.id))
    }
    pub(super) fn proof(self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.manifest", self.id))
    }
}

fn lock(dir: &Path) -> Result<File> {
    private::directory(dir)?;
    let path = dir.join("worker.lock");
    let file = if path.try_exists()? {
        private::open(&path)?
    } else {
        private::write_new(&path)?
    };
    let acquired = file.try_lock();
    #[cfg(test)]
    if let Err(reason) = &acquired {
        match reason {
            std::fs::TryLockError::WouldBlock => eprintln!("worker lock already held"),
            std::fs::TryLockError::Error(error) => {
                eprintln!("worker lock failed: {:?}", error.kind())
            }
        }
    }
    acquired.map_err(|_| Error::Busy)?;
    Ok(file)
}

fn bound(db: &Connection, key: &SecretKey, marker: &[u8]) -> Result<bool> {
    let challenge = db
        .query_row(
            "SELECT marker FROM scope WHERE singleton=1 AND length(marker) BETWEEN 40 AND 512",
            [],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    let Some(bytes) = challenge else {
        return Ok(false);
    };
    if aead::open(key, &bytes)? != marker {
        return Err(Error::Config);
    }
    Ok(true)
}

// SQLite can consume an orphan journal or WAL on the first ordinary read.
// With the worker lock held, check only the stable marker of the main file
// before allowing recovery. Never take a cursor from this uncommitted view.
fn before_recovery(path: &Path, key: &SecretKey, marker: &[u8]) -> Result<()> {
    let mut uri = url::Url::from_file_path(path).map_err(|_| Error::Access)?;
    uri.set_query(Some("immutable=1"));
    let db = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA query_only=ON;")?;
    if db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? != APPLICATION_ID
        || !bound(&db, key, marker)?
    {
        return Err(Error::Integrity);
    }
    Ok(())
}

fn check_initialization(db: &Connection, dir: &Path) -> Result<()> {
    private::check_unbound(dir)?;
    if db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 0 {
        return Err(Error::Schema);
    }
    Ok(())
}

fn journal(dir: &Path, key: &SecretKey, marker: &[u8]) -> Result<(Connection, usize)> {
    let path = dir.join("queue.sqlite3");
    if !path.try_exists()? {
        private::check_unbound(dir)?;
        private::write_new(&path)?.sync_all()?;
    }
    let mut sidecars = false;
    for name in [
        "queue.sqlite3",
        "queue.sqlite3-journal",
        "queue.sqlite3-shm",
        "queue.sqlite3-wal",
    ] {
        let entry = dir.join(name);
        match entry.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Ok(info) if private::valid(&info) => sidecars |= entry != path,
            _ => return Err(Error::Access),
        }
    }
    if sidecars {
        before_recovery(&path, key, marker)?;
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA foreign_keys=ON;PRAGMA synchronous=FULL;")?;
    let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let tables: i64 = db.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
    if app == 0 && tables == 0 {
        check_initialization(&db, dir)?;
        // A blank SQLite file has at most its schema page. More pages
        // indicate prior use even if all tables were dropped.
        if db.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))? > 1 {
            return Err(Error::Schema);
        }
        db.execute_batch(SCHEMA)?;
        private::sync_dir(dir)?;
    }
    let expected = Connection::open_in_memory()?;
    expected.execute_batch(SCHEMA)?;
    // Only an exact known prefix can advance. A malformed journal never
    // receives a migration, even if it has the right application ID.
    let actual = crate::store::catalog(&db).map_err(|_| Error::Schema)?;
    let mut version = 0;
    while actual != crate::store::catalog(&expected).map_err(|_| Error::Schema)? {
        expected.execute_batch(UPGRADES.get(version).ok_or(Error::Schema)?)?;
        version += 1;
    }
    if db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? != APPLICATION_ID
        || db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
        || db.prepare("PRAGMA foreign_key_check")?.exists([])?
    {
        return Err(Error::Schema);
    }
    Ok((db, version))
}

impl<'a> Catalog<'a> {
    pub(super) fn open(config: &'a Config, key: &'a SecretKey) -> Result<Self> {
        let configured = config.remote().ok().map(|s| s.target()).transpose()?;
        let guard = lock(&config.state)?;
        let marker = serde_json::to_vec(&("dn7-backup-v1", config.environment, config.dataset))
            .map_err(|_| Error::Config)?;
        let (mut db, version) = journal(&config.state, key, &marker)?;
        let tx = db.transaction()?;
        let established = bound(&tx, key, &marker)?;
        if !established {
            if version != 0 {
                return Err(Error::Integrity);
            }
            check_initialization(&tx, &config.state)?;
            if tx
                .prepare("SELECT 1 FROM jobs UNION ALL SELECT 1 FROM health LIMIT 1")?
                .exists([])?
            {
                return Err(Error::Integrity);
            }
            tx.execute(
                "INSERT INTO scope(singleton,marker) VALUES (1,?)",
                [aead::seal(key, &marker)?],
            )?;
        }
        // Credential rotation is allowed. A change of target must not carry
        // multipart IDs or prior verification claims into a new bucket.
        if let Some(target) = configured
            && tx.execute(
                "UPDATE scope SET target=? WHERE singleton=1 AND (target IS NULL OR target=?)",
                params![target, target],
            )? != 1
        {
            return Err(Error::Config);
        }
        for upgrade in &UPGRADES[version..] {
            tx.execute_batch(upgrade)?;
        }
        tx.commit()?;
        if established {
            private::sweep(&config.state)?;
        }
        Ok(Self {
            config,
            key,
            db,
            _lock: guard,
        })
    }

    pub(super) fn begin(&self, kind: Kind, created_ms: i64) -> Result<Job> {
        let batch = Batch {
            environment: self.config.environment,
            dataset: self.config.dataset,
            id: Uuid::new_v4(),
            kind,
            created_ms,
        };
        self.db.execute(
            "INSERT INTO jobs(id,kind,created_ms) VALUES(?,?,?)",
            params![batch.id.as_bytes(), kind as i64, created_ms],
        )?;
        Ok(Job { batch, phase: NEW })
    }

    pub(super) fn pending(&self, kind: Option<Kind>, building: bool) -> Result<Option<Job>> {
        let mut stmt = self.db.prepare(
            "SELECT id,kind,created_ms,phase FROM jobs WHERE (kind=?1 OR ?1 IS NULL)
             AND (phase=0)=?2 AND phase<5 ORDER BY seq LIMIT 1",
        )?;
        let mut rows = stmt.query(params![kind.map(|k| k as i64), building])?;
        let Some(r) = rows.next()? else {
            return Ok(None);
        };
        let id = Uuid::from_bytes(r.get(0)?);
        let kind = match r.get::<_, i64>(1)? {
            v if v == Kind::Full as i64 => Kind::Full,
            v if v == Kind::Metering as i64 => Kind::Metering,
            _ => return Err(Error::Integrity),
        };
        let batch = Batch {
            dataset: self.config.dataset,
            environment: self.config.environment,
            id,
            kind,
            created_ms: r.get(2)?,
        };
        Ok(Some(Job {
            batch,
            phase: r.get(3)?,
        }))
    }

    pub(super) fn proof(&self, batch: Batch) -> Result<(Manifest, Vec<u8>)> {
        let bytes = private::read(
            &batch.proof(&self.config.state),
            super::envelope::MAX_MANIFEST as u64,
        )?;
        let manifest = Manifest::parse(self.key, &bytes, batch, self.config.limits().max_bytes)?;
        Ok((manifest, bytes.to_vec()))
    }

    pub(super) fn ready(&self, job: Job, m: &Manifest) -> Result<()> {
        super::archive::check_predecessor(self, m)?;
        if m.batch != job.batch
            || job.phase != NEW
            || self.db.execute(
                "UPDATE jobs SET phase=1,stored_bytes=?1,digest=?2,records=?4 WHERE id=?3 AND phase=0",
                params![m.stored_bytes, m.stored_sha256, job.batch.id.as_bytes(),m.inventory.records],
            )? != 1
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    pub(super) fn mark(&self, id: Uuid, from: i64, to: i64) -> Result<()> {
        if self.db.execute(
            "UPDATE jobs SET phase=? WHERE id=? AND phase=?",
            params![to, id.as_bytes(), from],
        )? != 1
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    pub(super) fn verified(&self, b: Batch, now: i64) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        if tx.execute(
            "UPDATE jobs SET phase=5,verified_ms=?1,upload=NULL
             WHERE id=?2 AND kind=?3 AND created_ms=?4 AND phase=4 AND seq=(
                SELECT min(seq) FROM jobs WHERE kind=?3 AND phase BETWEEN 1 AND 4
             )",
            params![now, b.id.as_bytes(), b.kind as i64, b.created_ms],
        )? != 1
        {
            return Err(Error::Integrity);
        }
        tx.execute("DELETE FROM parts WHERE job=?", [b.id.as_bytes()])?;
        tx.execute(
            "DELETE FROM transfer_recovery WHERE job=?",
            [b.id.as_bytes()],
        )?;
        // A crash must not leave a verified queue head reporting its old failure.
        super::worker::health(&tx, super::worker::remote_label(b.kind), now, None)?;
        tx.commit()?;
        Ok(())
    }
}
