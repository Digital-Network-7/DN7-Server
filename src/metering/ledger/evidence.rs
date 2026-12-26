//! Exact cumulative admission. Replays can confirm an earlier committed
//! value without re-adding it. Uncertain writes keep their original credit.
use super::{Counts, Failure, Ledger, Phase, Result, Share, Totals, decode, encode, kind};
use dn7_protocol::metering::v1::{Change, Denial, Report, Return};
use ring::digest::{SHA256, digest};
use rusqlite::{OptionalExtension, params};

fn unknown(report: &Report) -> Counts {
    Counts {
        up: report.unknown_up.get(),
        down: report.unknown_down.get(),
        high: report.unknown_high.get(),
    }
}

impl Totals {
    fn apply(
        &self,
        previous: Option<&Report>,
        report: &Report,
        change: Change,
    ) -> Option<(Self, Counts)> {
        let Change::Apply(delta) = change else {
            return None;
        };
        let delta = Counts {
            up: delta.up,
            down: delta.down,
            high: delta.high,
        };
        let known = self.known.add(delta)?;
        let old = previous.map(unknown).unwrap_or_default();
        let unknown = self.unknown.remove(old)?.add(unknown(report))?;
        Some((Self { known, unknown }, delta))
    }
}

impl Ledger<'_> {
    /// This rejection intentionally commits a freeze. A later request from
    /// the same connection cannot convert a contradiction into a refund.
    fn conflict<T>(&self, share: &Share) -> Result<T> {
        self.tx.execute(
            "UPDATE traffic_allocations SET phase='conflict'
            WHERE allocation_id=? AND phase IN ('active','draining')",
            [share.id()],
        )?;
        Err(Denial::Conflict.into())
    }

    pub fn report(&self, input: Report) -> Result<()> {
        self.require_open()?;
        input.validate().map_err(|_| Denial::Conflict)?;
        let task = input.task;
        let share = self.load(task.scope)?;
        if share.phase == Phase::Orphaned {
            return Err(Denial::Expired.into());
        }
        let (row,previous,bound)=self.tx.query_row(
            "SELECT id,last_report,max_bytes FROM traffic_tasks WHERE allocation_id=? AND kind=? AND task_id=? AND withdrawn_ms IS NULL",
            params![share.id(),kind(task.kind),task.task_id.to_string()],
            |r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<[u8;8]>>(2)?))
        ).optional()?.ok_or(Denial::Forbidden)?;
        // Core already validated the checked directional sums. This ceiling
        // belongs to the original business grant, even after revocation.
        match (task.kind, bound) {
            (dn7_protocol::metering::v1::Kind::Terminal, None) => (),
            (dn7_protocol::metering::v1::Kind::Terminal, Some(_)) | (_, None) => {
                return Err(Failure::Storage);
            }
            (_, Some(limit)) => {
                let possible = input.up.get()
                    + input.down.get()
                    + input.unknown_up.get()
                    + input.unknown_down.get();
                if possible > u64::from_be_bytes(limit) {
                    return self.conflict(&share);
                }
            }
        }
        let previous: Option<Report> = previous.as_deref().map(decode).transpose()?;
        if previous
            .as_ref()
            .is_some_and(|old| old.task != task || old.validate().is_err())
        {
            return Err(Failure::Storage);
        }
        let canonical = encode(&input)?;
        let proof = digest(&SHA256, canonical.as_bytes());
        let seq = input.sequence.get().to_be_bytes();
        if previous
            .as_ref()
            .is_some_and(|old| input.sequence <= old.sequence)
        {
            let found: Option<Vec<u8>> = self
                .tx
                .query_row(
                    "SELECT digest FROM traffic_receipts WHERE task=? AND sequence=?",
                    params![row, seq],
                    |r| r.get(0),
                )
                .optional()?;
            return match found {
                Some(saved) if saved == proof.as_ref() => Ok(()),
                Some(_) => self.conflict(&share),
                None => Err(Denial::Conflict.into()),
            };
        }
        if !matches!(share.phase, Phase::Active | Phase::Draining) {
            return Err(Denial::Conflict.into());
        }
        let Ok(change) = input.change_from(previous.as_ref()) else {
            return self.conflict(&share);
        };
        let Some((totals, delta)) = share.totals.apply(previous.as_ref(), &input, change) else {
            return self.conflict(&share);
        };
        let Some(possible) = totals.known.add(totals.unknown) else {
            return self.conflict(&share);
        };
        if possible.high > share.allocation.high_bytes.get()
            || share.allocation.overage.is_none() && possible.high != possible.up + possible.down
        {
            return self.conflict(&share);
        }
        let mut month = share.month(self.tx)?;
        let Some(known) = month.known.add(delta) else {
            return self.conflict(&share);
        };
        month.known = known;
        month.reserved = month
            .reserved
            .checked_sub(delta.high)
            .ok_or(Failure::Storage)?;
        // All durable changes including the replay proof and the high-water
        // mark are committed by the caller before any acknowledgment.
        self.tx.execute(
            "INSERT INTO traffic_receipts(task,sequence,digest) VALUES(?,?,?)",
            params![row, seq, proof.as_ref()],
        )?;
        if self.tx.execute(
            "UPDATE traffic_tasks SET last_report=?,complete=? WHERE id=?",
            params![canonical, input.final_report, row],
        )? != 1
            || self.tx.execute(
                "UPDATE traffic_allocations SET totals=? WHERE allocation_id=?",
                params![encode(&totals)?, share.id()],
            )? != 1
        {
            return Err(Failure::Storage);
        }
        month.save(self.tx, share.owner, share.period)
    }

    pub fn settle(&self, receipt: Return) -> Result<()> {
        self.require_open()?;
        receipt.validate().map_err(|_| Denial::Conflict)?;
        let share = self.load(receipt.scope)?;
        match share.phase {
            Phase::Settled => {
                let previous: String = self.tx.query_row(
                    "SELECT receipt FROM traffic_allocations WHERE allocation_id=?",
                    [share.id()],
                    |r| r.get(0),
                )?;
                return if decode::<Return>(&previous)? == receipt {
                    Ok(())
                } else {
                    Err(Denial::Conflict.into())
                };
            }
            Phase::Orphaned => return Err(Denial::Expired.into()),
            Phase::Conflict => return Err(Denial::Conflict.into()),
            Phase::Active | Phase::Draining => {}
        }
        let (count, finished) = self.tx.query_row(
            "SELECT count(*),coalesce(sum(complete),0) FROM traffic_tasks WHERE allocation_id=? AND withdrawn_ms IS NULL",
            [share.id()],
            |r| Ok((r.get::<_, u32>(0)?, r.get::<_, u32>(1)?)),
        )?;
        if count == 0 || count != finished || share.totals.unknown != Counts::default() {
            super::drain(self.tx, receipt.scope)?;
            return Err(Denial::Conflict.into());
        }
        let stated = Counts {
            up: receipt.up.get(),
            down: receipt.down.get(),
            high: receipt.high.get(),
        };
        if count != receipt.task_count
            || stated != share.totals.known
            || stated.high.checked_add(receipt.unused_high.get())
                != Some(share.allocation.high_bytes.get())
        {
            return self.conflict(&share);
        }
        let mut month = share.month(self.tx)?;
        month.reserved = month
            .reserved
            .checked_sub(receipt.unused_high.get())
            .ok_or(Failure::Storage)?;
        // Even an immediate return cannot instantly refill the burst bucket.
        // A rollback cannot shorten the conservative original cooldown.
        let cooldown = if self.trusted_time {
            self.now.checked_add(250).ok_or(Failure::Storage)?
        } else {
            i64::MAX
        };
        if self.tx.execute("UPDATE traffic_allocations SET phase='settled',receipt=?,
             rate_until_ms=min(rate_until_ms,?) WHERE allocation_id=? AND phase IN ('active','draining')",
             params![encode(&receipt)?,cooldown,share.id()])?!=1{return Err(Failure::Storage)}
        let (wall, elapsed) = if self.trusted_time {
            super::observation(self.tx, self.now / 1000)?
        } else {
            (None, None)
        };
        self.tx.execute(
            "INSERT INTO meter_settlements(allocation_id,observed_wall,observed_elapsed) VALUES(?,?,?)",
            params![share.id(),wall,elapsed],
        )?;
        month.save(self.tx, share.owner, share.period)
    }
}
