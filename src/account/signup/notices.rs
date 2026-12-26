//! Durable, idempotent delivery of security events. No database transaction
//! is held during I/O. The adapter must acknowledge a duplicate delivery ID
//! without sending a second message.
use super::{Adapter, Clock, Delivery, auxiliary};
use crate::{
    account::time,
    error::{Error, Result},
    store::Store,
};
use rusqlite::{OptionalExtension, Transaction, params};
use std::{io, time::Duration};
use tokio::time::{MissedTickBehavior, interval, timeout};
use uuid::Uuid;

pub(super) const REQUESTED: &str = "auxiliary_requested";
pub(super) const CANCELLED: &str = "auxiliary_cancelled";
pub(super) const CHANGED: &str = "auxiliary_changed";

pub(super) fn queue(
    tx: &Transaction<'_>,
    owner: &str,
    account: &str,
    destination: &str,
    request: &str,
    event: &str,
    now: i64,
) -> Result<()> {
    // A successful change and its warnings must commit together.
    tx.execute(
        "INSERT INTO security_notices(id,owner_id,request_id,event,destination,account,created_at,next_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?7)",
        params![Uuid::new_v4().to_string(),owner,request,event,destination,account,now],
    )?;
    Ok(())
}

#[derive(Clone)]
struct Notice {
    id: String,
    request: String,
    event: String,
    recipient: String,
    account: String,
    at: i64,
}

fn take(tx: &Transaction<'_>, now: i64) -> Result<Option<Notice>> {
    // Prevent an unavailable adapter from blocking later events. Crashes
    // before completion resume with the same ID, using a capped backoff.
    let entry = tx
        .query_row(
            "UPDATE security_notices SET attempts=attempts+1,
             next_at=?1+min(300,2<<min(attempts,8))
         WHERE id=(SELECT id FROM security_notices WHERE next_at<=?1
             ORDER BY next_at,rowid LIMIT 1)
         RETURNING id,request_id,event,destination,account,created_at",
            [now],
            |r| {
                Ok(Notice {
                    id: r.get(0)?,
                    request: r.get(1)?,
                    event: r.get(2)?,
                    recipient: r.get(3)?,
                    account: r.get(4)?,
                    at: r.get(5)?,
                })
            },
        )
        .optional()?;
    if entry.is_some() {
        time::issue(tx, now)?;
    }
    Ok(entry)
}

fn acknowledge(tx: &Transaction<'_>, now: i64, clock: &Clock, entry: &Notice) -> Result<()> {
    time::issue(tx, now)?;
    let removed = tx.execute(
        "DELETE FROM security_notices WHERE id=? AND request_id=? AND event=?",
        params![entry.id, entry.request, entry.event],
    )?;
    // Cancellation, expiration and revocation can all win during delivery.
    if removed == 1 && entry.event == REQUESTED {
        auxiliary::notified(tx, &entry.request, now, clock)?;
    }
    Ok(())
}

async fn bounded<T>(work: impl std::future::Future<Output = Result<T>>) -> io::Result<Option<T>> {
    match timeout(Duration::from_secs(5), work).await {
        Ok(Ok(value)) => Ok(Some(value)),
        Ok(Err(Error::BrowserClockBehind)) => Ok(None),
        _ => Err(io::Error::other("account notification store unavailable")),
    }
}

pub(crate) async fn run(db: Store, adapter: Adapter) -> io::Result<()> {
    let mut ticks = interval(Duration::from_millis(500));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let clock = adapter.clock.clone();
        let Some(Some(entry)) = bounded(db.background(move |tx, now| {
            auxiliary::expire(tx, now, &clock)?;
            take(tx, now)
        }))
        .await?
        else {
            continue;
        };
        let receipt = adapter
            .exchange(&Delivery::SecurityNotice {
                delivery_id: &entry.id,
                to: &entry.recipient,
                account: &entry.account,
                event: &entry.event,
                occurred_at: entry.at,
            })
            .await;
        if matches!(receipt, Ok(answer) if *answer == b"OK") {
            let clock = adapter.clock.clone();
            bounded(db.background(move |tx, now| acknowledge(tx, now, &clock, &entry))).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_or_duplicate_delivery_receipts_cannot_start_or_extend_another_wait() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::store::test_schema(&db);
        let tx = db.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO accounts(id,email,password_hash,created_at) VALUES('u','oak@dn7.cn','test',1);
             INSERT INTO address_profiles(owner_id,recovery_email,verified_at) VALUES('u','o@example.invalid',1);
             INSERT INTO account_factors VALUES('u',zeroblob(48),1,5);
             INSERT INTO recovery_batches(owner_id,id,issued_at,confirmed_at) VALUES('u','b',1,2);"
        ).unwrap();
        let clock = Clock {
            process: "test".into(),
            origin: std::time::Instant::now(),
        };
        let insert = |id: &str, now: i64| {
            tx.execute(
                "INSERT INTO auxiliary_changes(owner_id,batch_id,request_id,destination,created_at)
                        VALUES('u','b',?,'new@example.invalid',?)",
                params![id, now],
            )
            .unwrap();
            queue(
                &tx,
                "u",
                "oak@dn7.cn",
                "o@example.invalid",
                id,
                REQUESTED,
                now,
            )
            .unwrap();
            take(&tx, now).unwrap().unwrap()
        };
        let start = || {
            tx.query_row("SELECT notified_at FROM auxiliary_changes", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .unwrap()
        };
        let first = insert("first", 10);
        tx.execute("DELETE FROM auxiliary_changes", []).unwrap();
        let next = insert("second", 11);
        acknowledge(&tx, 12, &clock, &first).unwrap();
        assert_eq!(start(), None);
        assert!(take(&tx, 12).unwrap().is_none());
        let retry = take(&tx, 13).unwrap().unwrap();
        assert_eq!(next.id, retry.id);
        acknowledge(&tx, 14, &clock, &retry).unwrap();
        assert_eq!(start(), Some(14));
        acknowledge(&tx, 15, &clock, &next).unwrap();
        assert_eq!(start(), Some(14));
        assert!(take(&tx, 60).unwrap().is_none());
    }
}
