//! Real writer admission, SQLite locks and the private inbox worker.
use super::*;
use crate::mail;
use tokio::time::timeout;

const SHORT: Duration = Duration::from_millis(100);
const LIMIT: Duration = Duration::from_secs(3);

fn inbox(root: &Temp) -> mail::Service {
    fs::write(root.0.join("mail.key"), []).unwrap();
    mail::Service::bind(&root.0, mail::Keys::temporary()).unwrap()
}

fn fixture() -> (Temp, Store) {
    // Leave room for the socket name on systems with short sun_path.
    let root = Temp(PathBuf::from("/tmp").join(format!("dn7-store-{}", Uuid::new_v4())));
    let db = Store::open(&root.0).unwrap();
    (root, db)
}

async fn lock_writer(db: &Store, root: &Temp) -> Connection {
    let (done, ready) = oneshot::channel();
    db.queue
        .send(Box::new(move |conn, _| {
            conn.busy_timeout(Duration::from_millis(3)).unwrap();
            done.send(()).unwrap();
        }))
        .await
        .unwrap();
    ready.await.unwrap();
    let blocker = Connection::open(root.0.join("control.sqlite3")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    blocker
}

#[tokio::test]
async fn saturated_inbox_waits_for_admission_but_real_storage_faults_are_fatal() {
    let (root, db) = fixture();
    let slots = db
        .queue
        .reserve_many(db.queue.max_capacity())
        .await
        .unwrap();
    // Ordinary requests still fail quickly and cannot grow the queue.
    assert_eq!(db.transaction(|_, _| Ok(())).await, Err(Error::Unavailable));
    let service = inbox(&root).run(db.clone());
    tokio::pin!(service);
    assert!(
        timeout(SHORT, &mut service).await.is_err(),
        "queue pressure stopped the inbox"
    );
    drop(slots);
    assert!(timeout(SHORT, &mut service).await.is_err());
    db.transaction(|tx, _| {
        tx.execute_batch("DROP TABLE mailbox_queue")?;
        Ok(())
    })
    .await
    .unwrap();
    let failure = timeout(LIMIT, service).await.unwrap().unwrap_err();
    assert_eq!(failure.to_string(), "mailbox reconciliation failed");
}

#[tokio::test]
async fn clock_busy_writer_never_turns_a_fence_into_a_clock_restart() {
    let (root, db) = fixture();
    let events = db
        .coordinated(|tx, wall, r| {
            let (_, events) = crate::metering::Registry::synthetic_uploads(tx, wall, r, 1)?;
            // Use a real control generation but displace UTC by five seconds
            // between its first observation and the next writer job.
            r.metering.tick_archive(tx, wall - 5, Instant::now())?;
            Ok(events)
        })
        .await
        .unwrap();
    let blocker = lock_writer(&db, &root).await;
    assert_eq!(db.control(|_, _, _| Ok(())).await, Err(Error::Unavailable));
    assert!(events.is_closed());
    blocker.execute_batch("ROLLBACK").unwrap();
    db.maintenance().await.unwrap();
    let state = db.transaction(|tx,_| Ok(tx.query_row(
        "SELECT trusted,elapsed,(SELECT count(*) FROM traffic_allocations WHERE phase='orphaned')
            FROM meter_retention_clock", [],|r|Ok((r.get::<_,bool>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))
    )?)).await.unwrap();
    assert_eq!(state, (false, 0, 1));
}

#[tokio::test]
async fn transient_contention_does_not_stop_mail_or_control_maintenance() {
    let (root, db) = fixture();
    let blocker = lock_writer(&db, &root).await;
    let mail = inbox(&root).run(db.clone());
    tokio::pin!(mail);
    assert!(
        timeout(SHORT, &mut mail).await.is_err(),
        "transient write lock stopped the inbox"
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    assert!(timeout(SHORT, &mut mail).await.is_err());
    timeout(LIMIT, db.maintenance()).await.unwrap().unwrap();
}

#[tokio::test]
async fn control_retries_only_while_acquiring_the_initial_writer() {
    let (root, db) = fixture();
    let blocker = lock_writer(&db, &root).await;
    let maintenance = db.maintenance();
    tokio::pin!(maintenance);
    assert!(
        timeout(SHORT, &mut maintenance).await.is_err(),
        "transient lock stopped the authority"
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    timeout(LIMIT, maintenance).await.unwrap().unwrap();
}

#[tokio::test]
async fn prolonged_pressure_cannot_disable_the_watchdog() {
    let (root, db) = fixture();
    let _slots = db
        .queue
        .reserve_many(db.queue.max_capacity())
        .await
        .unwrap();
    let failure = timeout(Duration::from_secs(8), inbox(&root).run(db.clone()))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(failure.to_string(), "mailbox reconciliation timed out");
    assert!(!root.0.join("inbound.sock").exists());
}

#[tokio::test]
async fn operation_errors_and_lost_workers_never_replay_a_job() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let (_root, db) = fixture();
    fn failure(tx: &Transaction<'_>, _: i64) -> Result<()> {
        CALLS.fetch_add(1, Ordering::Relaxed);
        tx.execute_batch("CREATE TABLE must_roll_back(id INTEGER)")?;
        // An ambiguous BUSY after BEGIN must go through the permanent
        // storage failure path, even if the outer timer still has time.
        Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        )
        .into())
    }
    assert_eq!(
        timeout(LIMIT, db.background(failure)).await.unwrap(),
        Err(Error::Unavailable)
    );
    db.transaction(|tx, _| {
        assert!(
            !tx.prepare("SELECT 1 FROM sqlite_master WHERE name='must_roll_back'")?
                .exists([])?
        );
        Ok(())
    })
    .await
    .unwrap();
    let (stopped, closed) = Store::channel(db.authority.clone(), true);
    drop(closed);
    assert_eq!(
        timeout(LIMIT, stopped.background(failure)).await.unwrap(),
        Err(Error::Unavailable)
    );
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
}

fn mark_control(tx: &Transaction<'_>, _: i64, _: &mut Registry) -> Result<()> {
    tx.execute("CREATE TABLE control_probe(id INTEGER)", [])?;
    Ok(())
}
async fn marked(db: &Store) -> bool {
    db.transaction(|tx, _| {
        Ok(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='control_probe')",
            [],
            |r| r.get(0),
        )?)
    })
    .await
    .unwrap()
}

async fn expect_immediate_rejection(db: &Store) {
    let mut read = std::pin::pin!(db.transaction(|_, _| Ok(())));
    assert_eq!(
        futures_util::poll!(&mut read),
        std::task::Poll::Ready(Err(Error::Unavailable))
    );
}

#[tokio::test]
async fn immediate_writer_pressure_is_shared_across_clones_and_released_on_dequeue() {
    let (_root, owner) = fixture();
    // Keep the receiver parked. No timing assumptions about the host or SQLite.
    for (controlled, limit) in [(false, 64usize), (true, 56usize)] {
        let (db, mut jobs) = Store::channel(owner.authority.clone(), controlled);
        let other = db.clone();
        assert_eq!(db.queue.max_capacity(), 64);
        for _ in 0..2 {
            for index in 0..limit {
                let handle = if index % 2 == 0 { &db } else { &other };
                let mut read = std::pin::pin!(handle.transaction(|_, _| Ok(())));
                assert!(futures_util::poll!(&mut read).is_pending());
                // Drop each waiter now. Its job still occupies the real FIFO.
            }
            assert_eq!(db.queue.capacity(), 64 - limit);
            expect_immediate_rejection(&other).await;
            for _ in limit..64 {
                let mut control = std::pin::pin!(db.control(mark_control));
                assert!(futures_util::poll!(&mut control).is_pending());
            }
            assert_eq!(db.queue.capacity(), 0);
            assert_eq!(jobs.len(), 64);
            for _ in 0..64 {
                drop(jobs.try_recv().unwrap());
            }
            assert_eq!(db.queue.capacity(), 64);
        }
    }
}

#[tokio::test]
async fn rejected_immediate_submissions_cannot_leak_capacity_from_the_next_burst() {
    let (_root, owner) = fixture();
    let (db, mut jobs) = Store::channel(owner.authority.clone(), true);
    let slots = db.queue.reserve_many(64).await.unwrap();
    for _ in 0..72 {
        expect_immediate_rejection(&db).await;
    }
    drop(slots);
    for _ in 0..56 {
        let mut read = std::pin::pin!(db.transaction(|_, _| Ok(())));
        assert!(futures_util::poll!(&mut read).is_pending());
    }
    assert_eq!(db.queue.capacity(), 8);
    drop(jobs.try_recv().unwrap());
    let mut replacement = std::pin::pin!(db.transaction(|_, _| Ok(())));
    assert!(futures_util::poll!(&mut replacement).is_pending());
    assert_eq!(db.queue.capacity(), 8);
    expect_immediate_rejection(&db).await;
}

#[tokio::test]
async fn saturated_control_waits_in_fifo_order_without_increasing_capacity() {
    let (_root, db) = fixture();
    assert_eq!(db.queue.max_capacity(), 64);
    let mut slots = db.queue.reserve_many(64).await.unwrap();
    let mut request = std::pin::pin!(db.control(mark_control));
    assert!(
        timeout(Duration::from_millis(10), &mut request)
            .await
            .is_err()
    );
    drop(slots.next().unwrap());
    // A newly arrived HTTP request cannot take the released control slot.
    assert_eq!(db.transaction(|_, _| Ok(())).await, Err(Error::Unavailable));
    timeout(LIMIT, request).await.unwrap().unwrap();
    drop(slots);
    assert!(marked(&db).await);
}

#[tokio::test]
async fn full_queue_timeout_or_late_poll_cannot_enqueue_an_expired_control() {
    let (_root, db) = fixture();
    let slots = db.queue.reserve_many(64).await.unwrap();
    let mut stalled = std::pin::pin!(db.control(mark_control));
    assert!(
        timeout(Duration::from_millis(10), &mut stalled)
            .await
            .is_err()
    );
    let start = Instant::now();
    assert_eq!(
        timeout(LIMIT, db.control(mark_control)).await.unwrap(),
        Err(Error::Unavailable)
    );
    assert!(start.elapsed() >= CONTROL_ADMISSION);
    drop(slots);
    // The slot is ready on the next poll, but so is the old deadline.
    assert_eq!(stalled.await, Err(Error::Unavailable));
    assert!(!marked(&db).await);
}

#[tokio::test]
async fn stopping_or_expiring_a_control_waiter_leaves_no_late_write() {
    use crate::transport::{Validity, deliver};
    use tokio::sync::watch;
    let (_root, db) = fixture();
    let slots = db.queue.reserve_many(64).await.unwrap();
    let valid = Validity::seconds(0, 4_102_444_800).unwrap();
    let (stop, mut events) = watch::channel(());
    {
        let mut request =
            std::pin::pin!(deliver(&mut events, valid, None, db.control(mark_control)));
        assert!(
            timeout(Duration::from_millis(10), &mut request)
                .await
                .is_err()
        );
        drop(stop);
        assert!(request.await.is_none());
    }
    let (_stop, mut events) = watch::channel(());
    let end = Instant::now() + Duration::from_millis(20);
    assert!(
        deliver(&mut events, valid.cap(end), None, db.control(mark_control))
            .await
            .is_none()
    );
    // Dropping the owning service cancels any reserved admission too.
    assert!(
        timeout(Duration::from_millis(10), db.control(mark_control))
            .await
            .is_err()
    );
    drop(slots);
    assert!(!marked(&db).await);
    assert_eq!(db.queue.capacity(), 64);
}

#[tokio::test]
async fn real_writer_failures_still_fence_controls_without_replaying() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (root, db) = fixture();
    let (_, mut stops) = db
        .coordinated(|tx, wall, registry| {
            crate::metering::Registry::synthetic_uploads(tx, wall, registry, 1)
        })
        .await
        .unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let observed = attempts.clone();
    let result = db
        .control(move |tx, wall, r| {
            observed.fetch_add(1, Ordering::Relaxed);
            mark_control(tx, wall, r)?;
            Err::<(), _>(Error::Unavailable)
        })
        .await;
    assert_eq!(result, Err(Error::Unavailable));
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    assert!(timeout(LIMIT, stops.recv()).await.unwrap().is_none());
    assert!(!marked(&db).await);
    let blocker = lock_writer(&db, &root).await;
    assert_eq!(
        timeout(LIMIT, db.control(mark_control)).await.unwrap(),
        Err(Error::Unavailable)
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    assert!(!marked(&db).await);
}
