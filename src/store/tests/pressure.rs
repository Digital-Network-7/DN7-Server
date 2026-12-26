//! Count SQL on the production queue and SQLite connection. One monitored
//! upload writes a single row, isolating maintenance from the transfer codec.
use super::*;
use crate::metering::{Access, Proof};
use dn7_protocol::metering::v1::Kind;
use futures_util::{StreamExt, stream};
use rusqlite::trace::{TraceEvent, TraceEventCodes as Event};
use std::sync::Mutex;

#[derive(Default)]
struct Trace {
    statements: usize,
    active: usize,
    begins: Vec<Instant>,
    commits: Vec<Instant>,
}
async fn trace(store: &Store) -> Arc<Mutex<Trace>> {
    let sample = Arc::new(Mutex::new(Trace::default()));
    let output = sample.clone();
    store
        .queue
        .send(Box::new(move |connection, _| {
            connection
                .trace_v2(
                    Event::SQLITE_TRACE_STMT | Event::SQLITE_TRACE_PROFILE,
                    Some(move |event: TraceEvent<'_>| match event {
                        TraceEvent::Stmt(_, sql) if !sql.starts_with("--") => {
                            let mut s = output.lock().unwrap();
                            s.statements += 1;
                            if sql.starts_with("BEGIN") {
                                s.begins.push(Instant::now());
                            }
                            if sql.starts_with("SELECT")
                                && sql.contains("FROM traffic_allocations")
                                && sql.contains("phase='active'")
                            {
                                s.active += 1;
                            }
                        }
                        TraceEvent::Profile(stmt, _) if stmt.sql() == "COMMIT" => {
                            output.lock().unwrap().commits.push(Instant::now())
                        }
                        _ => (),
                    }),
                )
                .unwrap()
        }))
        .await
        .unwrap();
    sample
}
fn p95(mut samples: Vec<u128>) -> u128 {
    samples.sort_unstable();
    samples[(95 * samples.len()).div_ceil(100) - 1]
}

async fn checkpoint(store: &Store) -> usize {
    let (tx, rx) = oneshot::channel();
    store
        .queue
        .send(Box::new(move |connection, _| {
            let (busy, frames, flushed): (usize, usize, usize) = connection
                .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
            assert_eq!((busy, flushed), (0, frames));
            tx.send(frames).unwrap();
        }))
        .await
        .unwrap();
    rx.await.unwrap()
}

#[tokio::test]
async fn active_share_probes_are_bounded_per_write() {
    let mut counts = Vec::new();
    for n in [10, 32, 64, 100] {
        let root = Temp::new();
        let db = Store::open(&root.0).unwrap();
        let (tasks, mut stops) = db
            .coordinated(move |tx, wall, r| {
                tx.execute("CREATE TABLE probe(id TEXT PRIMARY KEY, bytes INTEGER)", [])?;
                let (ids, events) = crate::metering::Registry::synthetic_uploads(tx, wall, r, n)?;
                for id in &ids {
                    tx.execute("INSERT INTO probe VALUES(?,0)", [id.to_string()])?;
                }
                Ok((ids, events))
            })
            .await
            .unwrap();
        checkpoint(&db).await;
        let sample = trace(&db).await;
        let db = &db;
        let run = Instant::now();
        let mut completed = stream::iter(tasks)
            .enumerate()
            .map(|(order, id)| async move {
                let start = Instant::now();
                let depth = db.queue.max_capacity() - db.queue.capacity();
                db.coordinated(move |tx, _, r| {
                    assert!(matches!(
                        r.metering.business(tx, Kind::Upload, id, Proof::Live)?,
                        Access::Allowed(Some(_))
                    ));
                    assert_eq!(
                        tx.execute("UPDATE probe SET bytes=1 WHERE id=?", [id.to_string()])?,
                        1
                    );
                    Ok(())
                })
                .await
                .unwrap();
                (order, start, depth)
            })
            .buffer_unordered(32)
            .collect::<Vec<_>>()
            .await;
        let elapsed = run.elapsed();
        completed.sort_by_key(|r| r.0);
        assert!(matches!(
            stops.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let frames = checkpoint(db).await;
        let s = sample.lock().unwrap();
        assert_eq!(s.begins.len(), 2 * n);
        assert_eq!(s.commits.len(), 2 * n);
        let tx = p95(s
            .commits
            .iter()
            .zip(&s.begins)
            .map(|(end, start)| (*end - *start).as_micros())
            .collect());
        let wait = p95(completed
            .iter()
            .map(|(i, start, _)| (s.begins[2 * i] - *start).as_micros())
            .collect());
        let peak = completed.iter().map(|&(_, _, depth)| depth).max().unwrap();
        eprintln!(
            "writer n={n} sql={} active_sql={} peak_before_send={peak} wait_p95_us={wait} tx_p95_us={tx} wal_frames={frames} total_us={}",
            s.statements - 1,
            s.active,
            elapsed.as_micros()
        );
        counts.push(s.active);
    }
    assert_eq!(
        counts,
        [20, 64, 128, 200],
        "one active-set query per control and maintenance pass"
    );
}
