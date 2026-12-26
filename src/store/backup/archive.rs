//! Bounded, read-only export of already sealed replay evidence.
//!
//! Capture holds no SQLite transaction while compressing, encrypting,
//! verifying, or uploading. A range is committed only by promoting its
//! authenticated local manifest in the journal. There is no second cursor
//! to advance or roll back independently.
use super::{
    Batch, Error, Inventory, Kind, Manifest, Result,
    catalog::Catalog,
    private::{self, Scratch},
    snapshot,
};
use crate::store::MIGRATIONS;
use ring::digest::{SHA256, digest};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;

mod read;
#[cfg(test)]
mod tests;

const LINE: usize = 16 * 1024;
const BURST: usize = 64;
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_RECORDS: u64 = 1_000_000;
const MAX_RUN: Duration = Duration::from_secs(90);
const DAY: i64 = 86400;
const SEAL_SCHEMA: usize = 31;

// A later event can be identical in two restores even while an earlier
// group was still growing. Bind the first seal that froze the whole prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    through_event: i64,
    id: Uuid,
}

impl Seal {
    fn covering(db: &Connection, event: i64, upper: i64) -> Result<Self> {
        let seal = db
            .prepare_cached(
                "SELECT through_event,seal_id FROM meter_archive_seals
                 WHERE through_event>=? AND through_event<=? ORDER BY through_event LIMIT 1",
            )?
            .query_row([event, upper], |r| {
                Ok(Self {
                    through_event: r.get(0)?,
                    id: Uuid::from_bytes(r.get(1)?),
                })
            })
            .optional()?
            .ok_or(Error::Integrity)?;
        require(event > 0 && !seal.id.is_nil())?;
        Ok(seal)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Cursor {
    Receipts(i64, u64),
    Renewals(i64, Uuid),
    Events(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Range {
    legacy_task: i64,
    legacy_control: i64,
    from: Cursor,
    to: Cursor,
    previous: Option<[u8; 32]>,
    last_frame: [u8; 32],
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "dn7_protocol::strict::optional_object"
    )]
    seal: Option<Seal>,
    receipts: u64,
    renewals: u64,
    undated: u64,
}

impl Range {
    fn validate_seal(self, schema: usize) -> Result<()> {
        match self.to {
            Cursor::Events(n) if schema >= SEAL_SCHEMA => require(
                self.seal
                    .is_some_and(|s| s.through_event >= n && !s.id.is_nil()),
            ),
            _ => require(self.seal.is_none()),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: u8,
    schema: usize,
    batch: Batch,
    legacy_task: i64,
    legacy_control: i64,
    from: Cursor,
    previous: Option<[u8; 32]>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    allocation: Uuid,
    control: Uuid,
    owner: Uuid,
    period: i64,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Rows {
    Receipts {
        task: i64,
        task_id: Uuid,
        kind: String,
        max_bytes: Option<u64>,
        proofs: Vec<(u64, [u8; 32])>,
    },
    Renewals {
        generation: i64,
        requests: Vec<(Uuid, i64)>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    event: Option<i64>,
    utc_day: Option<i64>,
    share: Share,
    rows: Rows,
}

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Integrity)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Source {
    id: Uuid,
    task: i64,
    control: i64,
    sealed: i64,
}
impl Source {
    fn observe(db: &Connection) -> Result<Self> {
        let value = db.prepare_cached(
            "SELECT source_id,legacy_task,legacy_control,sealed_through FROM meter_archive_source WHERE singleton=1"
        )?.query_row([], |r| Ok(Self{
            id:Uuid::from_bytes(r.get(0)?),task:r.get(1)?,control:r.get(2)?,sealed:r.get(3)?
        }))?;
        require(!value.id.is_nil() && value.task >= 0 && value.control >= 0 && value.sealed >= 0)?;
        Ok(value)
    }
    fn accepts(self, now: Self) -> Result<()> {
        require(
            self.id == now.id
                && self.task == now.task
                && self.control == now.control
                && self.sealed <= now.sealed,
        )
    }
}

fn previous(c: &Catalog<'_>) -> Result<Option<Manifest>> {
    let Some((id,created_ms,sha)) = c.db.query_row(
        "SELECT id,created_ms,digest FROM jobs WHERE kind=1 AND phase>0 ORDER BY seq DESC LIMIT 1",
        [],|r| Ok((r.get::<_,[u8;16]>(0)?, r.get(1)?, r.get::<_,[u8;32]>(2)?))
    ).optional()? else {return Ok(None)};
    let batch = Batch {
        environment: c.config.environment,
        dataset: c.config.dataset,
        id: Uuid::from_bytes(id),
        kind: Kind::Metering,
        created_ms,
    };
    // This lookup only authenticates the prior cursor and never opens a
    // payload. The archive format cap survives a lower capture policy.
    // Transfers and restores still use Catalog::proof with the active limit.
    let bytes = private::read(
        &batch.proof(&c.config.state),
        super::envelope::MAX_MANIFEST as u64,
    )?;
    let m = Manifest::parse(c.key, &bytes, batch, MAX_BYTES)?;
    require(m.stored_sha256 == sha)?;
    m.inventory
        .range
        .ok_or(Error::Integrity)?
        .validate_seal(m.inventory.schema)?;
    Ok(Some(m))
}

pub(super) fn check_predecessor(c: &Catalog<'_>, m: &Manifest) -> Result<()> {
    match (m.batch.kind, m.inventory.range) {
        (Kind::Full, None) => Ok(()),
        (Kind::Metering, Some(range)) => {
            let prev = previous(c)?;
            require(range.previous == prev.map(|p| p.stored_sha256))?;
            let start = prev
                .and_then(|p| p.inventory.range)
                .map_or(Cursor::Receipts(0, 0), |r| r.to);
            require(start == range.from)
        }
        _ => Err(Error::Integrity),
    }
}

impl Header {
    fn inventory(self) -> Result<Inventory> {
        let format = if self.schema >= SEAL_SCHEMA { 2 } else { 1 };
        require(
            self.format == format
                && (28..=MIGRATIONS.len()).contains(&self.schema)
                && self.batch.kind == Kind::Metering
                && self.legacy_task >= 0
                && self.legacy_control >= 0
                && (self.previous.is_none() == (self.from == Cursor::Receipts(0, 0))),
        )?;
        match self.from {
            Cursor::Receipts(n, _) => require((0..=self.legacy_task).contains(&n))?,
            Cursor::Renewals(n, _) => require((1..=self.legacy_control).contains(&n))?,
            Cursor::Events(n) => require(n > 0)?,
        }
        Ok(Inventory {
            schema: self.schema,
            records: 0,
            first_ms: None,
            last_ms: None,
            range: Some(Range {
                legacy_task: self.legacy_task,
                legacy_control: self.legacy_control,
                from: self.from,
                to: self.from,
                previous: self.previous,
                last_frame: [0; 32],
                seal: None,
                receipts: 0,
                renewals: 0,
                undated: 0,
            }),
        })
    }
}

fn advance(inv: &mut Inventory, f: &Frame, encoded: &[u8]) -> Result<()> {
    let span = inv.range.as_mut().ok_or(Error::Integrity)?;
    let origin = span.to;
    require(
        f.share.period > 0
            && !f.share.allocation.is_nil()
            && !f.share.owner.is_nil()
            && !f.share.control.is_nil(),
    )?;
    let (legacy, count) = match &f.rows {
        Rows::Receipts {
            task,
            task_id,
            kind,
            max_bytes: _,
            proofs,
        } => {
            require(
                *task > 0
                    && !task_id.is_nil()
                    && matches!(kind.as_str(), "terminal" | "upload" | "download")
                    && (1..=64).contains(&proofs.len())
                    && proofs.windows(2).all(|w| w[0].0 < w[1].0),
            )?;
            let count = proofs.len() as u64;
            span.receipts += count;
            if *task <= span.legacy_task {
                let Cursor::Receipts(last, seq) = origin else {
                    return Err(Error::Integrity);
                };
                require((*task, proofs[0].0) > (last, seq))?;
                span.to = Cursor::Receipts(*task, proofs[proofs.len() - 1].0);
                (true, count)
            } else {
                (false, count)
            }
        }
        Rows::Renewals {
            generation,
            requests,
        } => {
            require(
                *generation > 0
                    && (1..=64).contains(&requests.len())
                    && requests.iter().all(|(k, t)| !k.is_nil() && *t > 0),
            )?;
            let count = requests.len() as u64;
            span.renewals += count;
            if *generation <= span.legacy_control {
                require(requests.windows(2).all(|w| w[0].0 < w[1].0))?;
                match origin {
                    Cursor::Receipts(..) => (),
                    Cursor::Renewals(n, k) => require((*generation, requests[0].0) > (n, k))?,
                    Cursor::Events(_) => return Err(Error::Integrity),
                }
                span.to = Cursor::Renewals(*generation, requests[requests.len() - 1].0);
                (true, count)
            } else {
                let mut ids = std::collections::HashSet::with_capacity(requests.len());
                require(requests.iter().all(|(id, _)| ids.insert(*id)))?;
                (false, count)
            }
        }
    };
    if legacy {
        require(f.event.is_none() && f.utc_day.is_none())?;
    } else {
        let last = if let Cursor::Events(n) = origin { n } else { 0 };
        let next = last.checked_add(1).ok_or(Error::Limit)?;
        require(f.event == Some(next))?;
        span.to = Cursor::Events(next);
    }
    if let Some(day) = f.utc_day {
        require(day >= 0 && day % DAY == 0)?;
        let start = day.checked_mul(1000).ok_or(Error::Integrity)?;
        let end = start.checked_add(DAY * 1000 - 1).ok_or(Error::Integrity)?;
        inv.first_ms = Some(inv.first_ms.map_or(start, |a| a.min(start)));
        inv.last_ms = Some(inv.last_ms.map_or(end, |b| b.max(end)));
    } else {
        span.undated += count
    }
    inv.records += count;
    require(inv.records <= MAX_RECORDS)?;
    span.last_frame = digest(&SHA256, encoded)
        .as_ref()
        .try_into()
        .map_err(|_| Error::Integrity)?;
    Ok(())
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| Error::Integrity)?;
    bytes.push(b'\n');
    if bytes.len() > LINE {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

fn line<R: BufRead, T: serde::de::DeserializeOwned + Serialize>(
    r: &mut R,
) -> Result<Option<(T, Vec<u8>)>> {
    let mut bytes = Vec::new();
    if r.take((LINE + 1) as u64).read_until(b'\n', &mut bytes)? == 0 {
        return Ok(None);
    }
    require(bytes.len() <= LINE && bytes.last() == Some(&b'\n'))?;
    // Canonical re-encoding also rejects duplicate fields, surrogate
    // substitutions, alternate representations and trailing bytes.
    let row: T = serde_json::from_slice(&bytes).map_err(|_| Error::Integrity)?;
    require(encode(&row)? == bytes)?;
    Ok(Some((row, bytes)))
}

pub(super) fn verify(path: &Path, m: &Manifest) -> Result<Inventory> {
    let file = private::open(path)?;
    require(file.metadata()?.len() <= MAX_BYTES)?;
    let mut reader = BufReader::new(file);
    let (head, _) = line::<_, Header>(&mut reader)?.ok_or(Error::Integrity)?;
    require(head.batch == m.batch)?;
    let mut inv = head.inventory()?;
    while let Some((frame, bytes)) = line::<_, Frame>(&mut reader)? {
        advance(&mut inv, &frame, &bytes)?;
    }
    // Seal identities are authenticated source metadata in the manifest.
    // A standalone restore has no source to consult and must still verify
    // every frame and the exact cursor before accepting that metadata.
    let span = inv.range.as_mut().ok_or(Error::Integrity)?;
    span.seal = m.inventory.range.ok_or(Error::Integrity)?.seal;
    span.validate_seal(inv.schema)?;
    require(inv.records > 0 && inv == m.inventory)?;
    Ok(inv)
}

pub(super) fn capture(c: &Catalog<'_>, batch: Batch) -> Result<Option<(Scratch, Inventory)>> {
    export(c, batch, MAX_BYTES, || Ok(()))
}

fn export(
    c: &Catalog<'_>,
    batch: Batch,
    cap: u64,
    mut yield_read: impl FnMut() -> Result<()>,
) -> Result<Option<(Scratch, Inventory)>> {
    let cfg = c.config;
    let limits = cfg.limits();
    let limit = cap.min(limits.max_bytes);
    require(
        batch.kind == Kind::Metering
            && batch.dataset == cfg.dataset
            && batch.environment == cfg.environment,
    )?;
    let prior = previous(c)?;
    let old = prior.and_then(|p| p.inventory.range);
    let mut db = snapshot::source(&cfg.source)?;
    let protected = snapshot::wal_size(&cfg.source)?;
    let start = Instant::now();
    let source = {
        let tx = db.transaction()?;
        if snapshot::history(&tx)? != MIGRATIONS.len() {
            return Err(Error::Schema);
        }
        let s = Source::observe(&tx)?;
        require(s.id == batch.dataset)?;
        if let Some(last) = old {
            require(s.task == last.legacy_task && s.control == last.legacy_control)?;
            if let Cursor::Events(n) = last.to {
                require(n <= s.sealed)?;
                // V1 data is still recoverable. An unbound event cursor may
                // not be silently adopted by the first post-upgrade seal.
                let expected = last.seal.ok_or(Error::Schema)?;
                require(expected == Seal::covering(&tx, n, s.sealed)?)?;
                require(
                    last.last_frame == digest(&SHA256, &encode(&read::event(&tx, n)?)?).as_ref(),
                )?;
            }
        }
        tx.commit()?;
        s
    };
    let head = Header {
        format: 2,
        schema: MIGRATIONS.len(),
        batch,
        legacy_task: source.task,
        legacy_control: source.control,
        from: old.map_or(Cursor::Receipts(0, 0), |r| r.to),
        previous: prior.map(|m| m.stored_sha256),
    };
    let mut inv = head.inventory()?;
    let mut cursor = head.from;
    let file = Scratch::new(&cfg.state)?;
    let mut out = BufWriter::new(file.file());
    let bytes = encode(&head)?;
    let mut total = bytes.len() as u64;
    private::reserve(&cfg.state, total, limits.floor)?;
    out.write_all(&bytes)?;
    'capture: loop {
        if snapshot::wal_size(&cfg.source)?.saturating_sub(protected) > limits.wal_growth {
            return Err(Error::Busy);
        }
        if start.elapsed() >= MAX_RUN {
            if inv.records == 0 {
                return Err(Error::Busy);
            }
            break;
        }
        private::reserve(&cfg.source, 0, limits.floor)?;
        private::reserve(
            &cfg.state,
            (limit.saturating_sub(total)).min((LINE * BURST) as u64),
            limits.floor,
        )?;
        // Re-open a short read transaction for each burst. The upper bound
        // and legacy prefixes cannot change under the archive fences.
        let tx = db.transaction()?;
        source.accepts(Source::observe(&tx)?)?;
        for _ in 0..BURST {
            let Some(frame) = read::next(&tx, source, cursor)? else {
                break 'capture;
            };
            let encoded = encode(&frame)?;
            let size = total + encoded.len() as u64;
            if size > limit || inv.records > MAX_RECORDS - 64 {
                if inv.records == 0 {
                    return Err(Error::Limit);
                }
                break 'capture;
            }
            advance(&mut inv, &frame, &encoded)?;
            cursor = inv.range.ok_or(Error::Integrity)?.to;
            out.write_all(&encoded)?;
            total = size;
        }
        tx.commit()?;
        yield_read()?;
        std::thread::yield_now();
    }
    if inv.records == 0 {
        return Ok(None);
    }
    if let Cursor::Events(n) = cursor {
        let tx = db.transaction()?;
        source.accepts(Source::observe(&tx)?)?;
        let seal = Seal::covering(&tx, n, source.sealed)?;
        inv.range.as_mut().ok_or(Error::Integrity)?.seal = Some(seal);
        tx.commit()?;
    }
    out.flush()?;
    drop(out);
    file.file().sync_all()?;
    Ok(Some((file, inv)))
}
