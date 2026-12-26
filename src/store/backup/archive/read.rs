//! Read only indexed ranges. UUID spelling is part of the replay keys.
use super::*;
use rusqlite::params;

fn id(s: String) -> Result<Uuid> {
    let n = Uuid::parse_str(&s).map_err(|_| Error::Integrity)?;
    require(!n.is_nil() && n.to_string() == s)?;
    Ok(n)
}

fn share(db: &Connection, allocation: String) -> Result<(Share, i64)> {
    let (control, owner, period, generation) = db
        .prepare_cached(
            "SELECT a.control_id,a.owner_id,a.period,g.generation
         FROM traffic_allocations a JOIN meter_generations g USING(control_id)
         WHERE allocation_id=?",
        )?
        .query_row([&allocation], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
    Ok((
        Share {
            allocation: id(allocation)?,
            control: id(control)?,
            owner: id(owner)?,
            period,
        },
        generation,
    ))
}

fn receipts(
    db: &Connection,
    task: i64,
    lo: [u8; 8],
    hi: [u8; 8],
    count: Option<usize>,
) -> Result<Frame> {
    let (a, t, kind, max) = db
        .prepare_cached(
            "SELECT allocation_id,task_id,kind,max_bytes FROM traffic_tasks WHERE id=?",
        )?
        .query_row([task], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, Option<[u8; 8]>>(3)?,
            ))
        })?;
    let (share, _) = share(db, a)?;
    // A 65th row inside a sealed 64-record range is corruption, not a
    // second page. Legacy ranges alone can be split between batches.
    let proofs = db
        .prepare_cached(
            "SELECT sequence,digest FROM traffic_receipts WHERE task=? AND sequence BETWEEN ? AND ?
         ORDER BY sequence LIMIT ?",
        )?
        .query_map(
            params![task, lo, hi, if count.is_some() { 65 } else { 64 }],
            |r| Ok((u64::from_be_bytes(r.get(0)?), r.get(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    require(proofs.first().is_some_and(|p| p.0.to_be_bytes() == lo))?;
    if let Some(n) = count {
        require(proofs.len() == n && proofs.last().is_some_and(|p| p.0.to_be_bytes() == hi))?;
    }
    Ok(Frame {
        event: None,
        utc_day: None,
        share,
        rows: Rows::Receipts {
            task,
            task_id: id(t)?,
            kind,
            max_bytes: max.map(u64::from_be_bytes),
            proofs,
        },
    })
}

fn renewals(db: &Connection, allocation: String, ids: Vec<u8>, n: usize) -> Result<Frame> {
    require((1..=64).contains(&n) && ids.len() == 16 * n)?;
    let (share, generation) = share(db, allocation)?;
    let control = share.control.to_string();
    let mut read = db.prepare_cached(
        "SELECT allocation_id,expires_ms FROM traffic_renewals WHERE control_id=? AND request_id=?",
    )?;
    let mut requests = Vec::with_capacity(n);
    for bytes in ids.as_chunks::<16>().0 {
        let request = Uuid::from_bytes(*bytes);
        let (found, end) = read.query_row(params![control, request.to_string()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        require(id(found)? == share.allocation)?;
        requests.push((request, end));
    }
    Ok(Frame {
        event: None,
        utc_day: None,
        share,
        rows: Rows::Renewals {
            generation,
            requests,
        },
    })
}

pub(super) fn event(db: &Connection, index: i64) -> Result<Frame> {
    let mut q = db.prepare_cached(
        "SELECT kind,utc_day,task,allocation_id,first_sequence,last_sequence,request_ids,records
         FROM meter_archive_events WHERE event_id=?",
    )?;
    let mut rows = q.query([index])?;
    let r = rows.next()?.ok_or(Error::Integrity)?;
    let n = r.get::<_, usize>(7)?;
    require((1..=64).contains(&n))?;
    let mut frame = match r.get::<_, String>(0)?.as_str() {
        "receipt" => receipts(db, r.get(2)?, r.get(4)?, r.get(5)?, Some(n))?,
        "renewal" => renewals(db, r.get(3)?, r.get(6)?, n)?,
        _ => return Err(Error::Integrity),
    };
    frame.event = Some(index);
    frame.utc_day = r.get(1)?;
    Ok(frame)
}

// Older requests were not ordered by admission. Seek by the full
// (generation, request_id) key. An unrelated allocation can delimit a
// frame, but can never be skipped.
fn legacy_renewals(
    db: &Connection,
    end: i64,
    generation: i64,
    after: &str,
) -> Result<Option<Frame>> {
    if end == 0 {
        return Ok(None);
    }
    let mut controls = db.prepare_cached(
        "SELECT g.generation,g.control_id FROM meter_generations g
         WHERE g.generation BETWEEN ?1 AND ?2 AND EXISTS(
            SELECT 1 FROM traffic_renewals r WHERE r.control_id=g.control_id
            AND r.request_id>CASE WHEN g.generation=?1 THEN ?3 ELSE '' END)
         ORDER BY g.generation LIMIT 1",
    )?;
    let Some((n, control)) = controls
        .query_row(params![generation, end, after], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })
        .optional()?
    else {
        return Ok(None);
    };
    let mut query = db.prepare_cached(
        "SELECT request_id,allocation_id,expires_ms FROM traffic_renewals
         WHERE control_id=? AND request_id>? ORDER BY request_id LIMIT 64",
    )?;
    let mut rows = query.query(params![control, if n == generation { after } else { "" }])?;
    let mut allocation: Option<String> = None;
    let mut requests = Vec::new();
    while let Some(r) = rows.next()? {
        let found = r.get::<_, String>(1)?;
        if allocation.as_ref().is_some_and(|a| a != &found) {
            break;
        }
        allocation = Some(found);
        requests.push((id(r.get(0)?)?, r.get(2)?));
    }
    let (share, actual) = share(db, allocation.ok_or(Error::Integrity)?)?;
    require(share.control == id(control)? && n == actual)?;
    Ok(Some(Frame {
        event: None,
        utc_day: None,
        share,
        rows: Rows::Renewals {
            generation: n,
            requests,
        },
    }))
}

pub(super) fn next(db: &Connection, source: Source, cursor: Cursor) -> Result<Option<Frame>> {
    let last = match cursor {
        Cursor::Receipts(task, sequence) => {
            if source.task > 0
                && let Some((id, lo)) = db
                    .prepare_cached(
                        "SELECT task,sequence FROM traffic_receipts
                 WHERE (task,sequence)>(?,?) AND task<=? ORDER BY task,sequence LIMIT 1",
                    )?
                    .query_row(params![task, sequence.to_be_bytes(), source.task], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .optional()?
            {
                return receipts(db, id, lo, [255; 8], None).map(Some);
            }
            if let Some(frame) = legacy_renewals(db, source.control, 1, "")? {
                return Ok(Some(frame));
            }
            0
        }
        Cursor::Renewals(generation, request) => {
            if let Some(frame) =
                legacy_renewals(db, source.control, generation, &request.to_string())?
            {
                return Ok(Some(frame));
            }
            0
        }
        Cursor::Events(index) => index,
    };
    require(last <= source.sealed)?;
    if last == source.sealed {
        return Ok(None);
    }
    event(db, last + 1).map(Some)
}
