//! Fixed-size, aligned time buckets. A missing sample is never a zero.
//! U64 measurements are summed in u128 and conveyed as canonical strings.
use super::*;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Copy, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub(super) enum Period {
    #[default]
    Hour,
    Day,
    Week,
}
impl Period {
    fn shape(self) -> (usize, i64) {
        match self {
            Self::Hour => (60, 60),
            Self::Day => (96, 900),
            Self::Week => (168, 3600),
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Average {
    sum: u128,
    count: u32,
}
impl Average {
    fn add(&mut self, v: Option<u64>) {
        if let Some(n) = v {
            self.sum += u128::from(n);
            self.count += 1;
        }
    }
    fn mean(self) -> Option<u64> {
        self.sum
            .checked_div(u128::from(self.count))
            .and_then(|v| v.try_into().ok())
    }
}

#[derive(Default, Clone, Copy)]
struct Bucket {
    count: u32,
    cpu: Average,
    memory: Average,
    disk: Average,
    receive: Average,
    send: Average,
}
impl Bucket {
    fn json(self) -> Value {
        if self.count == 0 {
            return Value::Null;
        }
        json!({
            "samples":self.count,"cpu_bp":self.cpu.mean(),"memory_bp":self.memory.mean(),
            "disk_bp":self.disk.mean(),
            "receive_bps":self.receive.mean().map(|v|v.to_string()),
            "send_bps":self.send.mean().map(|v|v.to_string())
        })
    }
}
fn counter(row: &rusqlite::Row<'_>, index: usize) -> Result<Option<u64>> {
    row.get::<_, Option<String>>(index)?
        .map(|s| {
            s.parse::<u64>()
                .ok()
                .filter(|v| v.to_string() == s)
                .ok_or(Error::Unavailable)
        })
        .transpose()
}

pub(super) fn read(tx: &Transaction<'_>, id: &str, now: i64, period: Period) -> Result<Value> {
    let (size, step) = period.shape();
    // End at the current second, inclusive. A 24-hour view contains
    // exactly 86,400 seconds, including the partial clock hour.
    let start = now + 1 - step * (size as i64);
    let mut buckets = vec![Bucket::default(); size];
    let mut statement = tx.prepare_cached(
        "SELECT observed_at,cpu_bp,memory_bp,disk_bp,receive_bps,send_bps,interval_start,received,sent
         FROM agent_observations WHERE agent_id=? AND observed_at BETWEEN ? AND ? ORDER BY observed_at",
    )?;
    let mut rows = statement.query(params![id, start, now])?;
    let (mut rx, mut sent, mut seconds) = (0u128, 0u128, 0i64);
    while let Some(row) = rows.next()? {
        let at: i64 = row.get(0)?;
        let index = ((at - start) / step) as usize;
        let bin = buckets.get_mut(index).ok_or(Error::Unavailable)?;
        bin.count += 1;
        bin.cpu.add(row.get(1)?);
        bin.memory.add(row.get(2)?);
        bin.disk.add(row.get(3)?);
        bin.receive.add(counter(row, 4)?);
        bin.send.add(counter(row, 5)?);
        if let Some(prev) = row.get::<_, Option<i64>>(6)?.filter(|v| *v >= start) {
            rx += u128::from(counter(row, 7)?.ok_or(Error::Unavailable)?);
            sent += u128::from(counter(row, 8)?.ok_or(Error::Unavailable)?);
            seconds += at - prev;
        }
    }
    let points = buckets.into_iter().map(Bucket::json).collect::<Vec<_>>();
    Ok(json!({
        "period":period,"start":start,"step":step,"points":points,
        "traffic": {
            "seconds": seconds,
            "received": (seconds > 0).then(|| rx.to_string()),
            "sent": (seconds > 0).then(|| sent.to_string()),
        },
    }))
}
