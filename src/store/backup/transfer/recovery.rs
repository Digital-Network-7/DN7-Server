//! Bounded recovery of the oldest unverified object in a stream.
//! A missing HTTP route or a partial read is never evidence of object loss.
use super::*;
use rusqlite::OptionalExtension;

const OBSERVE_MS: i64 = 60_000;

pub(super) enum Loss {
    Parts,
    Upload,
    Object,
}

pub(super) fn blocked(c: &Catalog<'_>, id: Uuid) -> Result<bool> {
    Ok(c.db
        .prepare("SELECT 1 FROM transfer_recovery WHERE job=? AND blocked=1")?
        .exists([id.as_bytes()])?)
}

pub(super) fn missing(
    c: &Catalog<'_>,
    remote: &dyn Objects,
    m: &Manifest,
    job: Job,
    loss: Loss,
) -> Result<()> {
    let id = m.batch.id.as_bytes();
    if job.batch != m.batch
        || !matches!(
            (&loss, job.phase),
            (Loss::Parts, catalog::COMPLETING)
                | (Loss::Upload, catalog::PARTS | catalog::COMPLETING)
                | (Loss::Object, catalog::UPLOADED)
        )
    {
        return Err(Error::Integrity);
    }
    let (previous, permitted) =
        c.db.query_row(
            "SELECT missing_ms, retries=approved FROM transfer_recovery WHERE job=?",
            [id],
            |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, bool>(1)?)),
        )
        .optional()?
        .unwrap_or((None, true));
    if !permitted {
        c.db.execute("UPDATE transfer_recovery SET blocked=1 WHERE job=? AND retries=approved+1 AND blocked=0", [id])?;
        return Err(Error::RepairRequired);
    }
    if matches!(loss, Loss::Object) {
        // A single typed NoSuchKey after a successful PUT is ambiguous.
        let now = super::super::now_ms()?;
        if let Some(when) = previous {
            if now < when {
                return Err(Error::Clock);
            }
            if now - when < OBSERVE_MS {
                return Err(Error::Incomplete);
            }
        } else {
            c.db.execute(
                "INSERT INTO transfer_recovery(job,missing_ms) VALUES(?,?)
                ON CONFLICT(job) DO UPDATE SET missing_ms=excluded.missing_ms",
                params![id, now],
            )?;
            return Err(Error::Incomplete);
        }
    }
    let proof = format!("{}.manifest", m.batch.key(c.config.remote()?)?);
    match retry(|| remote.get_small(&proof, envelope::MAX_MANIFEST)) {
        Err(Error::ObjectMissing) => (),
        Ok(_) => return Err(Error::RemoteConflict),
        Err(e) => return Err(e),
    }
    // Re-open and restore the complete local artifact, including inventory.
    // A conflict, missing local image or inaccessible proof keeps the old phase.
    restore(
        c.config,
        c.key,
        m,
        &m.batch.blob(&c.config.state),
        &c.config.state,
    )?;
    let tx = c.db.unchecked_transaction()?;
    if tx.execute(
        "INSERT INTO transfer_recovery(job,retries) VALUES(?1,1)
        ON CONFLICT(job) DO UPDATE SET retries=retries+1,missing_ms=NULL
        WHERE retries=approved",
        [id],
    )? != 1
    {
        return Err(Error::RepairRequired);
    }
    // InvalidPart is not an expired upload. Reissue identical part numbers
    // under that ID. Only a confirmed expired ID or absent completed object
    // may go back to a fresh conditional write.
    let next = if matches!(loss, Loss::Parts) {
        catalog::PARTS
    } else {
        catalog::LOCAL
    };
    if tx.execute(
        "UPDATE jobs SET phase=?1,upload=CASE WHEN ?1=2 THEN upload ELSE NULL END
        WHERE id=?2 AND phase=?3 AND seq=(
          SELECT min(seq) FROM jobs WHERE kind=?4 AND phase BETWEEN 1 AND 4)",
        params![next, id, job.phase, m.batch.kind as i64],
    )? != 1
    {
        return Err(Error::Integrity);
    }
    tx.execute("DELETE FROM parts WHERE job=?", [id])?;
    tx.commit()?;
    Ok(())
}

/// Permit exactly one additional recovery of this FIFO head. No requests,
/// remote credentials or file replacement are involved. All normal evidence
/// checks are repeated when the next sync actually observes a loss.
pub(in crate::store::backup) fn permit(c: &Catalog<'_>, b: Batch) -> Result<()> {
    let current = c.pending(Some(b.kind), false)?.ok_or(Error::NotFound)?;
    if current.batch != b || current.phase == catalog::LOCAL {
        return Err(Error::Config);
    }
    let (m, _) = c.proof(b)?;
    restore(
        c.config,
        c.key,
        &m,
        &b.blob(&c.config.state),
        &c.config.state,
    )?;
    if c.db.execute(
        "UPDATE transfer_recovery SET approved=approved+1,missing_ms=NULL,blocked=0
      WHERE job=? AND retries=approved+1 AND blocked=1",
        [b.id.as_bytes()],
    )? != 1
    {
        return Err(Error::Config);
    }
    Ok(())
}
