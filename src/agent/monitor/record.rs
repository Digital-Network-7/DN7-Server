//! This short history belongs to one authenticated connection. Issuing a
//! fresh control or changing owner consent resets every comparable interval.
use super::*;
use dn7_protocol::agent::v1::{Heartbeat, Metrics};

#[derive(Clone, Copy)]
struct Point {
    at: i64,
    revision: i64,
    sequence: u64,
    levels: [Option<u16>; 3],
    received: u64,
    sent: u64,
}

fn percent(used: u64, total: u64) -> u16 {
    // Floor, so a value just below the threshold never raises an alert.
    (u128::from(used) * 10_000 / u128::from(total)) as u16
}

fn levels(m: Metrics) -> [Option<u16>; 3] {
    let total = m.memory.total_bytes.get();
    [
        m.cpu_busy_bp.map(|p| p.get()),
        Some(percent(total - m.memory.available_bytes.get(), total)),
        Some(percent(
            m.root_filesystem.used_bytes.get(),
            m.root_filesystem.total_bytes.get(),
        )),
    ]
}

#[derive(Default, Clone, Copy)]
pub(in crate::agent) struct Recorder {
    previous: Option<Point>,
    older: Option<Point>,
}

impl Recorder {
    /// Only the registered connection that just accepted the heartbeat may
    /// call this. Never record an invalid sequence or a previous generation.
    pub(in crate::agent) fn record(
        &mut self,
        tx: &Transaction<'_>,
        clock: &Clock,
        ping: Heartbeat,
    ) -> Result<()> {
        let Some(now) = clock.current() else {
            *self = Self::default();
            return Ok(());
        };
        self.accept(tx, now, ping)
    }

    pub(super) fn accept(&mut self, tx: &Transaction<'_>, now: i64, ping: Heartbeat) -> Result<()> {
        let id = ping.control.binding.agent_id.to_string();
        let Some(s) = settings(tx, &id)?.filter(|s| s.policy.enabled) else {
            *self = Self::default();
            return Ok(());
        };
        if now < s.evaluated_at || s.last_heartbeat.is_some_and(|v| now - v < MIN_SPACING) {
            // Do not turn a faulty client into an unbounded write stream.
            // The independent presence state machine still accepted the ping.
            *self = Self::default();
            return Ok(());
        }
        alerts::finish(tx, &id, "offline", now, "recovered")?;
        let mut sample_due = if s.heartbeat_due.is_none() {
            Some(now + GRACE)
        } else {
            s.sample_due
        };
        let mut last = s.last_sample;
        if let Some(sample) = ping.metrics {
            if !sample.is_valid() {
                return Err(Error::InvalidInput);
            }
            alerts::finish(tx, &id, "no_data", now, "recovered")?;
            sample_due = Some(now + GRACE);
            last = Some(now);
            let seq = ping.seq.get();
            let point = Point {
                at: now,
                sequence: seq,
                revision: s.revision,
                levels: levels(sample),
                received: sample.network.received_bytes.get(),
                sent: sample.network.sent_bytes.get(),
            };
            let previous = self.previous.filter(|p| {
                p.revision == s.revision
                    && p.sequence.checked_add(1) == Some(seq)
                    && (MIN_SPACING..=MAX_SPACING).contains(&(now - p.at))
                    && sample.elapsed_ms.get() <= 60_000
            });
            let older = previous.and(self.older);
            let delta = previous.and_then(|p| {
                // Rates are absent on interface changes or a reset. Never
                // fabricate an increment across a gap, reset or underflow.
                sample.network.receive_bps?;
                sample.network.send_bps?;
                Some((
                    p.at,
                    point.received.checked_sub(p.received)?,
                    point.sent.checked_sub(p.sent)?,
                ))
            });
            tx.prepare_cached(
                "INSERT INTO agent_observations(agent_id,observed_at,cpu_bp,memory_bp,disk_bp,
                receive_bps,send_bps,interval_start,received,sent,retained_since) VALUES(?,?,?,?,?,?,?,?,?,?,
                (SELECT elapsed FROM agent_retention_clock WHERE singleton=1))",
            )?
            .execute(params![
                id,
                now,
                point.levels[0],
                point.levels[1],
                point.levels[2],
                sample.network.receive_bps.map(|n| n.get().to_string()),
                sample.network.send_bps.map(|n| n.get().to_string()),
                delta.map(|v| v.0),
                delta.map(|v| v.1.to_string()),
                delta.map(|v| v.2.to_string()),
            ])?;
            let p = s.policy;
            for (index, (name, limit)) in [
                ("cpu", p.cpu_percent),
                ("memory", p.memory_percent),
                ("disk", p.disk_percent),
            ]
            .into_iter()
            .enumerate()
            {
                let values = [
                    point.levels[index],
                    previous.and_then(|v| v.levels[index]),
                    older.and_then(|v| v.levels[index]),
                ];
                alerts::resource(tx, &id, name, now, limit, values)?;
            }
            self.older = previous;
            self.previous = Some(point);
        } else {
            *self = Self::default();
        }
        tx.prepare_cached(
            "UPDATE agent_monitors SET evaluated_at=?1,last_heartbeat=?1,last_sample=?2,heartbeat_due=?3,sample_due=?4
            WHERE agent_id=? AND enabled=1 AND revision=?",
        )?
        .execute(params![now, last, now + GRACE, sample_due, id, s.revision])?;
        Ok(())
    }
}
