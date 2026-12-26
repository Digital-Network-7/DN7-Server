use super::*;
use rusqlite::Connection;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn memory() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../../../migrations/0020_placement.sql"))
        .unwrap();
    db
}

fn node(end: Option<u64>) -> Node {
    Node {
        relay: crate::routes::fixture().relay_id,
        expires_at: end,
    }
}
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn unchanged_reads_are_free_and_changes_are_monotone() {
    let mut db = memory();
    let tx = db.transaction().unwrap();
    let device = crate::routes::fixture().control.binding.device_id;
    let current = node(None);
    assert!(get(&tx, device).unwrap().is_none());
    let one = publish(&tx, device, None, current, None).unwrap();
    let writes = tx.total_changes();
    assert_eq!(publish(&tx, device, Some(one), current, None).unwrap(), one);
    assert_eq!(tx.total_changes(), writes);
    let expiring = Node {
        expires_at: Some(2_000_000_000),
        ..current
    };
    let next = node(None);
    let two = publish(&tx, device, Some(one), expiring, Some(next)).unwrap();
    assert_eq!(two.revision, 2);
    assert!(publish(&tx, device, Some(one), expiring, None).is_err());
    assert_eq!(get(&tx, device).unwrap(), Some(two));
    assert!(
        tx.execute("UPDATE device_placements SET revision=1", [])
            .is_err()
    );
    assert!(
        tx.execute(
            "UPDATE device_placements SET revision=3, successor_id=current_id",
            []
        )
        .is_err()
    );
    tx.commit().unwrap();
    let tx = db.transaction().unwrap();
    assert_eq!(get(&tx, device).unwrap(), Some(two));
    publish(&tx, device, Some(two), next, None).unwrap();
    tx.rollback().unwrap();
    assert_eq!(get(&db.transaction().unwrap(), device).unwrap(), Some(two));
}

#[test]
fn configuration_rollback_cannot_remove_shortenings_or_reopen_an_expired_id() {
    let mut db = memory();
    let tx = db.transaction().unwrap();
    let now = clock();
    let id = node(None).relay;
    let permitted = Validity::seconds(0, (now + 10000) as i64).unwrap();
    for (end, effective) in [
        (Some(now + 500), now + 500),
        (Some(now + 100), now + 100),
        (None, now + 100),
        (Some(now + 1000), now + 100),
    ] {
        let mut fence = Retirement::new(id, end).unwrap();
        fence.recover(&tx, now).unwrap();
        assert_eq!(fence.node().expires_at, Some(effective));
        let v = fence.restrict(permitted).unwrap();
        assert_eq!(
            v.expires_at().unwrap().unix_millis(),
            effective as i64 * 1000
        );
    }
    let mut closed = Retirement::new(id, None).unwrap();
    closed.recover(&tx, now + 100).unwrap();
    assert!(closed.restrict(permitted).is_none());
    let mut reloaded = Retirement::new(id, None).unwrap();
    reloaded.recover(&tx, now).unwrap();
    assert!(reloaded.restrict(permitted).is_none());
    assert!(
        tx.execute("UPDATE route_retirements SET retired=0", [])
            .is_err()
    );
}

#[test]
fn monotonic_deadline_alone_seals_until_restart() {
    let mut db = memory();
    let tx = db.transaction().unwrap();
    let now = clock();
    let mut guard = Retirement::new(node(None).relay, Some(now + 100)).unwrap();
    guard.recover(&tx, now).unwrap();
    let v = guard.bound.as_mut().unwrap();
    v.deadline = Instant::now() - Duration::from_millis(1);
    guard.maintain(&tx).unwrap();
    guard.maintain(&tx).unwrap();
    assert!(guard.retired);
    let mut recovered = Retirement::new(guard.node().relay, None).unwrap();
    recovered.recover(&tx, now).unwrap();
    assert!(recovered.retired);
}
