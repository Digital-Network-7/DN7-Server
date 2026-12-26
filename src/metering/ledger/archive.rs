//! Small immutable archive ranges over the existing replay proofs. The
//! owner appends only on first acceptance, in the same transaction.
use super::{Counts, Failure, Ledger, Result, Share, decode, encode};
use dn7_protocol::types::RequestId;
use rusqlite::{OptionalExtension, params};

fn inserted(rows: usize) -> Result<()> {
    (rows == 1).then_some(()).ok_or(Failure::Storage)
}

impl Ledger<'_> {
    pub(super) fn observation(&self) -> Result<(Option<i64>, Option<i64>)> {
        if self.trusted_time {
            super::observation(self.tx, self.now / 1000)
        } else {
            Ok((None, None))
        }
    }

    fn day(&self) -> Result<Option<i64>> {
        Ok(self
            .observation()?
            .0
            .map(|seconds| seconds / 86_400 * 86_400))
    }

    fn daily(&self, share: &Share, day: Option<i64>, delta: Counts) -> Result<()> {
        let owner = share.owner.to_string();
        let prior: Option<String> = self
            .tx
            .prepare_cached(
                "SELECT totals FROM meter_daily WHERE owner_id=? AND period=? AND utc_day IS ?",
            )?
            .query_row(params![owner, share.period, day], |r| r.get(0))
            .optional()?;
        let counts: Counts = prior
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        if !counts.valid() {
            return Err(Failure::Storage);
        }
        // The first genuine zero is evidence. Idle confirmations thereafter
        // need no rewrite of an already-present daily aggregate.
        if prior.is_some() && delta == Counts::default() {
            return Ok(());
        }
        let total = counts.add(delta).ok_or(Failure::Storage)?;
        let changed = self
            .tx
            .prepare_cached(
                "INSERT INTO meter_daily(owner_id,period,utc_day,totals) VALUES(?,?,?,?)
             ON CONFLICT DO UPDATE SET totals=excluded.totals",
            )?
            .execute(params![owner, share.period, day, encode(&total)?])?;
        inserted(changed)
    }

    pub(super) fn archive_receipt(
        &self,
        share: &Share,
        task: i64,
        sequence: [u8; 8],
        delta: Counts,
    ) -> Result<()> {
        let day = self.day()?;
        // Filter by day only *after* finding the latest group. A temporary
        // loss of UTC trust must split two ranges even on the same date.
        let appended = self
            .tx
            .prepare_cached(
                "UPDATE meter_archive_events SET last_sequence=?1,records=records+1
             WHERE event_id=(SELECT event_id FROM meter_archive_events
                 WHERE task=?2 AND event_id>(SELECT sealed_through FROM meter_archive_source)
                 ORDER BY event_id DESC LIMIT 1)
             AND utc_day IS ?3 AND records<64",
            )?
            .execute(params![sequence, task, day])?;
        if appended == 0 {
            let changed = self.tx.prepare_cached(
                "INSERT INTO meter_archive_events(kind,utc_day,task,first_sequence,last_sequence,records)
                 VALUES('receipt',?1,?2,?3,?3,1)"
            )?.execute(params![day,task,sequence])?;
            inserted(changed)?;
        }
        self.daily(share, day, delta)
    }

    pub(super) fn archive_renewal(&self, allocation: &str, key: RequestId) -> Result<()> {
        let day = self.day()?;
        let bytes = key.as_uuid().as_bytes();
        // Renewal request IDs are arbitrary UUIDs. Store their exact bytes in
        // admission order. The original (control,request) key remains live.
        let appended = self.tx.prepare_cached(
            "UPDATE meter_archive_events SET request_ids=CAST(request_ids || ?1 AS BLOB),records=records+1
             WHERE event_id=(SELECT event_id FROM meter_archive_events
                 WHERE allocation_id=?2 AND event_id>(SELECT sealed_through FROM meter_archive_source)
                 ORDER BY event_id DESC LIMIT 1)
             AND utc_day IS ?3 AND records<64"
        )?.execute(params![bytes,allocation,day])?;
        if appended == 0 {
            let changed = self.tx.prepare_cached(
                "INSERT INTO meter_archive_events(kind,utc_day,allocation_id,request_ids,records)
                 VALUES('renewal',?,?,?,1)"
            )?.execute(params![day,allocation,bytes])?;
            inserted(changed)?;
        }
        Ok(())
    }
}
