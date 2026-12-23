//! The SQLite writer is the only authority. A successful write and the
//! corresponding admin audit event share the same outer transaction.
use super::{Change, Error, Head, MAX_VERSION, Result};
use crate::transport::fingerprint;
use rusqlite::{OptionalExtension, Transaction, params};

pub(crate) struct Request {
    pub actor: String,
    pub expected: i64,
    pub key: [u8; 32],
    pub reason: &'static str,
    pub change: Change,
}

impl Request {
    fn fingerprint(&self) -> Result<[u8; 32]> {
        let command =
            serde_json::to_vec(&(self.actor.as_str(), self.expected, self.reason, self.change))
                .map_err(|_| Error::Unavailable)?;
        Ok(fingerprint(&command))
    }

    pub(super) fn replay(&self, tx: &Transaction<'_>) -> Result<bool> {
        let hash = self.fingerprint()?;
        let matches:Option<bool>=tx.query_row(
            "SELECT actor_id=? AND command_hash=? FROM node_budget_events WHERE operation_hash=?",
            params![self.actor,hash,self.key],|r|r.get(0)).optional()?;
        match matches {
            None => Ok(false),
            Some(true) => Ok(true),
            Some(false) => Err(Error::OperationConflict),
        }
    }
}

pub(super) fn latest(tx: &Transaction<'_>) -> Result<Option<Head>> {
    let row:Option<(i64,String,String)>=tx.query_row(
        "SELECT revision,relay_id,record FROM node_budget_events ORDER BY revision DESC LIMIT 1",
        [], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((version, id, raw)) = row else {
        return Ok(None);
    };
    let head: Head = crate::json::read(raw.as_bytes()).map_err(|_| Error::Unavailable)?;
    if version != head.version || head.policy.relay_id.to_string() != id {
        return Err(Error::Unavailable);
    }
    head.check()?;
    Ok(Some(head))
}

pub(super) fn save(
    tx: &Transaction<'_>,
    head: &mut Head,
    wall: i64,
    trigger: &str,
    request: Option<&Request>,
) -> Result<()> {
    if !(0..MAX_VERSION).contains(&head.version) {
        return Err(Error::Unavailable);
    }
    head.version += 1;
    head.check()?;
    let raw = serde_json::to_string(head).map_err(|_| Error::Unavailable)?;
    let hash = request.map(Request::fingerprint).transpose()?;
    tx.execute(
        "INSERT INTO node_budget_events(revision,relay_id,observed_ms,trigger,
        actor_id,operation_hash,command_hash,record) VALUES(?,?,?,?,?,?,?,?)",
        params![
            head.version,
            head.policy.relay_id.to_string(),
            wall,
            trigger,
            request.map(|r| r.actor.as_str()),
            request.map(|r| r.key),
            hash,
            raw
        ],
    )?;
    Ok(())
}

/// Keep lifetime clock evidence in one row. A normal read must not change
/// the admission revision or force another audit entry.
pub(super) fn high_water(tx: &Transaction<'_>, head: Option<&Head>, seen: i64) -> Result<i64> {
    let prior = tx
        .prepare_cached("SELECT high_ms FROM node_budget_clock WHERE singleton=1")?
        .query_row([], |r| r.get::<_, i64>(0))
        .optional()?;
    match (prior, head) {
        (None, None) => {
            tx.execute(
                "INSERT INTO node_budget_clock(singleton,high_ms) VALUES(1,?)",
                [seen],
            )?;
            Ok(seen)
        }
        (Some(high), Some(h)) if high >= h.high_ms => {
            if seen > high
                && tx.execute(
                    "UPDATE node_budget_clock SET high_ms=? WHERE singleton=1 AND high_ms=?",
                    params![seen, high],
                )? != 1
            {
                return Err(Error::Unavailable);
            }
            Ok(high.max(seen))
        }
        _ => Err(Error::Unavailable),
    }
}
