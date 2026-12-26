//! Remote object workflow.
mod recovery;
pub(super) use recovery::permit;

use super::{
    Batch, Error, Inventory, Kind, Manifest, Objects, Result,
    catalog::{self, Catalog, Job},
    config::Config,
    envelope,
    private::{self, Scratch},
    snapshot,
};
use orion::aead::{self, SecretKey};
use rusqlite::params;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    thread,
    time::Duration,
};
use uuid::Uuid;

pub(super) const PART: u64 = 8 * 1024 * 1024;
pub(super) const SINGLE: u64 = 2 * PART;
pub(super) const MAX_PARTS: u64 = 10000;

fn retry<T>(mut request: impl FnMut() -> Result<T>) -> Result<T> {
    for number in 0..3 {
        match request() {
            Err(Error::Transport) if number < 2 => {
                if !cfg!(test) {
                    let jitter = u64::from(Uuid::new_v4().as_bytes()[0]);
                    thread::sleep(Duration::from_millis((250 + jitter) << number))
                }
            }
            result => return result,
        }
    }
    Err(Error::Transport)
}

fn verify(path: &Path, m: &Manifest) -> Result<()> {
    let inventory = match m.batch.kind {
        Kind::Full => snapshot::verify_for(path, Some(m.batch.dataset))?,
        Kind::Metering => super::archive::verify(path, m)?,
    };
    if inventory != m.inventory {
        return Err(Error::Integrity);
    }
    Ok(())
}

pub(super) fn restore(
    config: &Config,
    key: &SecretKey,
    m: &Manifest,
    blob: &Path,
    dir: &Path,
) -> Result<Scratch> {
    let file = private::open(blob)?;
    if file.metadata()?.len() != m.stored_bytes {
        return Err(Error::Integrity);
    }
    private::reserve(dir, m.plain_bytes, config.limits().floor)?;
    let recovered = Scratch::new(dir)?;
    envelope::open(key, m, file, recovered.file())?;
    recovered.file().sync_all()?;
    verify(recovered.path(), m)?;
    Ok(recovered)
}

/// Sealed data is synced before the manifest. A crash before the last
/// SQLite transaction can only leave a recoverable, uncommitted pair.
pub(super) fn stage(
    c: &Catalog<'_>,
    job: Job,
    snapshot: Scratch,
    inventory: Inventory,
) -> Result<Manifest> {
    let dir = &c.config.state;
    let limits = c.config.limits();
    let batch = job.batch;
    let size = snapshot.file().metadata()?.len();
    if !(1..=limits.max_bytes).contains(&size) {
        return Err(Error::Limit);
    }
    private::reserve(dir, envelope::stored_limit(size)?, limits.floor)?;
    let blob = Scratch::new(dir)?;
    let manifest = envelope::seal(
        c.key,
        batch,
        inventory,
        private::open(snapshot.path())?,
        blob.file(),
        size,
    )?;
    drop(snapshot);
    let proof = manifest.serialize(c.key)?;
    if Manifest::parse(c.key, &proof, batch, limits.max_bytes)? != manifest {
        return Err(Error::Integrity);
    }
    restore(c.config, c.key, &manifest, blob.path(), dir)?;
    blob.publish(&batch.blob(dir))?;
    Scratch::new(dir)?.save(&proof, &batch.proof(dir))?;
    c.ready(job, &manifest)?;
    Ok(manifest)
}

/// Recover a local publication after power loss. A payload without its
/// manifest was never eligible for transfer. A complete but inconsistent
/// pair always stops processing for inspection.
pub(super) fn recover(c: &Catalog<'_>, job: Job) -> Result<bool> {
    if job.phase != catalog::NEW {
        return Err(Error::Integrity);
    }
    let dir = &c.config.state;
    let batch = job.batch;
    if batch.proof(dir).try_exists()? {
        let (m, _) = c.proof(batch)?;
        restore(c.config, c.key, &m, &batch.blob(dir), dir)?;
        c.ready(job, &m)?;
        return Ok(true);
    }
    let blob = batch.blob(dir);
    if blob.try_exists()? {
        private::open(&blob)?;
        std::fs::remove_file(blob)?;
        private::sync_dir(dir)?;
    }
    // Discard an uncommitted reservation, not its generation time. A
    // recreated snapshot gets a fresh ID and its actual capture time.
    if c.db.execute(
        "DELETE FROM jobs WHERE id=? AND phase=0",
        [batch.id.as_bytes()],
    )? != 1
    {
        return Err(Error::Integrity);
    }
    Ok(false)
}

fn wrap(key: &SecretKey, id: Uuid, n: u16, value: &str) -> Result<Vec<u8>> {
    if value.is_empty() || value.len() > 1024 {
        return Err(Error::Remote);
    }
    let data = serde_json::to_vec(&(id, n, value)).map_err(|_| Error::Integrity)?;
    Ok(aead::seal(key, &data)?)
}

fn unwrap(key: &SecretKey, id: Uuid, n: u16, value: &[u8]) -> Result<String> {
    let (batch, no, text): (Uuid, u16, String) =
        serde_json::from_slice(&aead::open(key, value)?).map_err(|_| Error::Integrity)?;
    if (batch, no) != (id, n) {
        return Err(Error::Integrity);
    }
    Ok(text)
}

/// Only a confirmed upload ID can enter PARTS. Reissuing the same part
/// number and bytes after losing an acknowledgement is idempotent.
fn multipart(
    c: &Catalog<'_>,
    remote: &dyn Objects,
    key: &str,
    job: &mut Job,
    blob: &mut File,
    len: u64,
) -> Result<()> {
    let count = len.div_ceil(PART);
    if count > MAX_PARTS {
        return Err(Error::Limit);
    }
    let id = job.batch.id;
    if job.phase == catalog::LOCAL {
        // Never retry a non-idempotent initiation in the same operation.
        let token = remote.start(key)?;
        let sealed = wrap(c.key, id, 0, &token)?;
        if c.db.execute(
            "UPDATE jobs SET phase=2,upload=? WHERE id=? AND phase=1",
            params![sealed, id.as_bytes()],
        )? != 1
        {
            return Err(Error::Integrity);
        }
        job.phase = catalog::PARTS;
    }
    let stored: Vec<u8> = c.db.query_row(
        "SELECT upload FROM jobs WHERE id=? AND phase IN (2,3)",
        [id.as_bytes()],
        |r| r.get(0),
    )?;
    let token = unwrap(c.key, id, 0, &stored)?;
    let mut etags = vec![];
    let mut query =
        c.db.prepare("SELECT number,etag FROM parts WHERE job=? ORDER BY number")?;
    for item in query.query_map([id.as_bytes()], |r| {
        Ok((r.get::<_, u16>(0)?, r.get::<_, Vec<u8>>(1)?))
    })? {
        let (n, value) = item?;
        if n as usize != etags.len() + 1 || u64::from(n) > count {
            return Err(Error::Integrity);
        }
        etags.push(unwrap(c.key, id, n, &value)?);
    }
    if job.phase == catalog::PARTS {
        let offset = etags.len() as u64 * PART;
        blob.seek(SeekFrom::Start(offset))?;
        while (etags.len() as u64) < count {
            let n = etags.len() as u16 + 1;
            let left = len - etags.len() as u64 * PART;
            let mut body = vec![0; left.min(PART) as usize];
            blob.read_exact(&mut body)?;
            let tag = retry(|| remote.part(key, &token, n, &body))?;
            c.db.execute(
                "INSERT INTO parts(job,number,etag) VALUES (?,?,?)",
                params![id.as_bytes(), n, wrap(c.key, id, n, &tag)?],
            )?;
            etags.push(tag);
        }
        c.mark(id, catalog::PARTS, catalog::COMPLETING)?;
        job.phase = catalog::COMPLETING;
    }
    if etags.len() as u64 != count {
        return Err(Error::Integrity);
    }
    // A lost completion response must be reconciled by a read before
    // attempting another complete request, never by the ETag.
    remote.complete(key, &token, &etags)
}

pub(super) fn fetch(
    config: &Config,
    remote: &dyn Objects,
    key: &str,
    m: &Manifest,
) -> Result<Scratch> {
    let dir = &config.state;
    private::reserve(dir, m.stored_bytes, config.limits().floor)?;
    let blob = Scratch::new(dir)?;
    let mut offset = 0;
    while offset < m.stored_bytes {
        let count = PART.min(m.stored_bytes - offset) as usize;
        let block = match retry(|| remote.range(key, offset, count, m.stored_bytes)) {
            Err(Error::ObjectMissing) if offset > 0 => return Err(Error::Incomplete),
            other => other?,
        };
        if block.len() != count {
            return Err(Error::Integrity);
        }
        blob.file().write_all(&block)?;
        offset += count as u64;
        private::reserve(dir, 0, config.limits().floor)?;
    }
    blob.file().sync_all()?;
    Ok(blob)
}

fn check_remote(c: &Catalog<'_>, remote: &dyn Objects, key: &str, m: &Manifest) -> Result<()> {
    let body = fetch(c.config, remote, key, m)?;
    restore(c.config, c.key, m, body.path(), &c.config.state)?;
    Ok(())
}

fn checked_blob(path: &Path, m: &Manifest) -> Result<File> {
    use ring::digest::{Context, SHA256};
    let mut blob = private::open(path)?;
    if blob.metadata()?.len() != m.stored_bytes {
        return Err(Error::Integrity);
    }
    let mut hash = Context::new(&SHA256);
    let mut scratch = vec![0; 128 * 1024];
    let mut left = m.stored_bytes;
    while left > 0 {
        let count = left.min(scratch.len() as u64) as usize;
        blob.read_exact(&mut scratch[..count])?;
        hash.update(&scratch[..count]);
        left -= count as u64;
    }
    if hash.finish().as_ref() != m.stored_sha256 {
        return Err(Error::Integrity);
    }
    blob.rewind()?;
    Ok(blob)
}

fn upload(
    c: &Catalog<'_>,
    remote: &dyn Objects,
    job: &mut Job,
    key: &str,
    m: &Manifest,
) -> Result<bool> {
    // Check the object BEFORE touching the local blob. A lost merge reply
    // and subsequent disk loss can coexist. The sealed local manifest and
    // the queue digest still have to agree.
    if job.phase == catalog::COMPLETING {
        match check_remote(c, remote, key, m) {
            Ok(()) => return Ok(true),
            Err(Error::ObjectMissing) => (),
            Err(e) => return Err(e),
        }
    }
    let mut blob = checked_blob(&m.batch.blob(&c.config.state), m)?;
    let result = if m.stored_bytes < SINGLE {
        if job.phase != catalog::LOCAL {
            return Err(Error::Integrity);
        }
        let mut buf = vec![0; m.stored_bytes as usize];
        blob.read_exact(&mut buf)?;
        retry(|| remote.put(key, &buf))
    } else {
        if !matches!(
            job.phase,
            catalog::LOCAL | catalog::PARTS | catalog::COMPLETING
        ) {
            return Err(Error::Integrity);
        }
        multipart(c, remote, key, job, &mut blob, m.stored_bytes)
    };
    let error = match result {
        Ok(()) => return Ok(false),
        Err(e) => e,
    };
    let reconcile = matches!(
        error,
        Error::RemoteConflict | Error::UploadExpired | Error::InvalidPart
    ) || (error == Error::Transport && job.phase == catalog::COMPLETING);
    if !reconcile {
        return Err(error);
    }
    match check_remote(c, remote, key, m) {
        Ok(()) => Ok(true),
        Err(Error::ObjectMissing) => match error {
            Error::UploadExpired => {
                recovery::missing(c, remote, m, *job, recovery::Loss::Upload)?;
                Err(Error::Incomplete)
            }
            Error::InvalidPart if job.phase == catalog::COMPLETING => {
                recovery::missing(c, remote, m, *job, recovery::Loss::Parts)?;
                Err(Error::Incomplete)
            }
            Error::Transport => Err(Error::Incomplete),
            other => Err(other),
        },
        Err(other) => Err(other),
    }
}

pub(super) fn send(c: &Catalog<'_>, remote: &dyn Objects, mut job: Job) -> Result<()> {
    let location = c.config.remote()?;
    let base = job.batch.key(location)?;
    let blob = format!("{base}.blob");
    let proof = format!("{base}.manifest");
    let (m, bytes) = c.proof(job.batch)?;
    if !c
        .db
        .prepare("SELECT 1 FROM jobs WHERE id=? AND digest=? AND stored_bytes=? AND phase=?")?
        .exists(params![
            job.batch.id.as_bytes(),
            m.stored_sha256,
            m.stored_bytes,
            job.phase
        ])?
    {
        return Err(Error::Integrity);
    }
    // A lost completion has already paid for a full independent readback.
    // A persisted UPLOADED marker alone never skips this check.
    let checked = if job.phase == catalog::UPLOADED {
        false
    } else {
        let checked = if recovery::blocked(c, job.batch.id)? {
            // A late completion can still settle without another write.
            match check_remote(c, remote, &blob, &m) {
                Ok(()) => true,
                Err(Error::ObjectMissing) => return Err(Error::RepairRequired),
                Err(e) => return Err(e),
            }
        } else {
            upload(c, remote, &mut job, &blob, &m)?
        };
        c.mark(job.batch.id, job.phase, catalog::UPLOADED)?;
        job.phase = catalog::UPLOADED;
        checked
    };
    if !checked {
        match check_remote(c, remote, &blob, &m) {
            Err(Error::ObjectMissing) => {
                recovery::missing(c, remote, &m, job, recovery::Loss::Object)?;
                return Err(Error::Incomplete);
            }
            other => other?,
        }
    }
    // If publication later stalls, a subsequent disappearance must be
    // established afresh. Never combine observations across a verified read.
    c.db.execute(
        "UPDATE transfer_recovery SET missing_ms=NULL WHERE job=? AND missing_ms IS NOT NULL",
        [job.batch.id.as_bytes()],
    )?;
    let read = || remote.get_small(&proof, envelope::MAX_MANIFEST);
    let published = match retry(read) {
        Err(Error::NotFound | Error::ObjectMissing) => match retry(|| remote.put(&proof, &bytes)) {
            Ok(()) | Err(Error::RemoteConflict) => retry(read)?,
            Err(e) => return Err(e),
        },
        other => other?,
    };
    // Publication is last. A timed-out manifest PUT can be reconciled by
    // exact bytes on a future run, without repeating a single data part.
    if published != bytes {
        return Err(Error::Integrity);
    }
    c.verified(job.batch, super::now_ms()?)
}

pub(super) fn remote_proof(
    config: &Config,
    key: &SecretKey,
    remote: &dyn Objects,
    b: Batch,
) -> Result<Manifest> {
    let name = format!("{}.manifest", b.key(config.remote()?)?);
    let bytes = retry(|| remote.get_small(&name, envelope::MAX_MANIFEST))?;
    Manifest::parse(key, &bytes, b, config.limits().max_bytes)
}

#[cfg(test)]
mod tests;
