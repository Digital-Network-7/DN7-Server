//! A failed writer or a full notification channel is not a process restart.
use super::*;
use dn7_protocol::types::SequenceNumber;
use rusqlite::Connection;

fn id<T: std::str::FromStr>() -> T {
    uuid::Uuid::new_v4().to_string().parse().ok().unwrap()
}

fn fixture() -> (Connection, Registry, Scope, i64, Instant) {
    let mut db = Connection::open_in_memory().unwrap();
    store::test_schema(&db);
    let wall = store::wall().unwrap();
    let start = Instant::now();
    let scope = Scope {
        allocation_id: id(),
        relay_id: id(),
        instance_id: id(),
        control_id: id(),
        period: SequenceNumber::new(1_798_761_600),
    };
    let open = Open {
        relay_id: scope.relay_id,
        instance_id: scope.instance_id,
    };
    let policy = Policy {
        open,
        service: Service::Files,
        validity: Validity::seconds(wall - 5, wall + 3600).unwrap(),
        budgets: vec![],
    };
    let mut registry = Registry::new(HashMap::from([(scope.instance_id, policy)]));
    let tx = db.transaction().unwrap();
    registry.tick_archive(&tx, wall, start).unwrap();
    tx.commit().unwrap();
    registry.committed();
    (db, registry, scope, wall, start)
}

fn clock(tx: &Transaction<'_>) -> (i64, bool) {
    tx.query_row(
        "SELECT elapsed,trusted FROM meter_retention_clock",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

fn recover_if_needed(registry: &mut Registry, tx: &Transaction<'_>, wall: i64) {
    if registry.needs_maintenance() {
        registry
            .maintain(
                tx,
                wall,
                &mut terminal::Registry::dormant().unwrap(),
                &mut transfer::Registry::dormant().unwrap(),
                Default::default(),
            )
            .unwrap();
    }
}

#[test]
fn clock_rollback_does_not_accept_a_displaced_wall() {
    let (mut db, mut registry, _, wall, start) = fixture();
    let at = |s| start + Duration::from_secs(s);
    let tx = db.transaction().unwrap();
    registry.tick_archive(&tx, wall + 6, at(1)).unwrap();
    assert_eq!(clock(&tx), (0, false));
    assert_eq!(registry.dates_active(), Some(false));
    tx.rollback().unwrap();
    registry.fence();
    for second in [1, 2] {
        let tx = db.transaction().unwrap();
        registry
            .tick_archive(&tx, wall + second + 5, at(second as u64))
            .unwrap();
        recover_if_needed(&mut registry, &tx, wall + second + 5);
        assert_eq!(clock(&tx), (0, false));
        tx.commit().unwrap();
        registry.committed();
    }
    for t in [3, 4, 64] {
        let tx = db.transaction().unwrap();
        registry.tick_archive(&tx, wall + t, at(t as u64)).unwrap();
        assert_eq!(clock(&tx), (if t == 64 { 60 } else { 0 }, t >= 4));
        assert_eq!(registry.dates_active(), Some(t >= 4));
        tx.commit().unwrap();
        registry.committed();
        assert_eq!(registry.dates_active(), Some(t >= 4));
    }
}

#[test]
fn clock_rollback_cannot_publish_a_future_checkpoint_or_count_the_failed_interval() {
    let (mut db, mut registry, _, wall, start) = fixture();
    let at = |s| start + Duration::from_secs(s);
    let tx = db.transaction().unwrap();
    registry.tick_archive(&tx, wall + 61, at(60)).unwrap();
    assert_eq!(clock(&tx), (60, true));
    tx.rollback().unwrap();
    registry.fence();
    for t in [60, 120] {
        let tx = db.transaction().unwrap();
        registry.tick_archive(&tx, wall + t, at(t as u64)).unwrap();
        recover_if_needed(&mut registry, &tx, wall + t);
        assert_eq!(clock(&tx), (t - 60, true));
        tx.commit().unwrap();
        registry.committed();
    }
}

#[test]
fn clock_overflow_closes_the_link_without_replacing_the_reference() {
    let (mut db, mut registry, scope, wall, start) = fixture();
    let (events, receiver) = mpsc::channel(1);
    registry.links.insert(
        scope.instance_id,
        Link {
            control: scope.control(),
            events,
            _stop: watch::channel(()).0,
        },
    );
    registry.outbox.extend([scope, scope]);
    for t in [1, 2, 62, 122] {
        let tx = db.transaction().unwrap();
        registry
            .tick_archive(&tx, wall + t + 5, start + Duration::from_secs(t as u64))
            .unwrap();
        recover_if_needed(&mut registry, &tx, wall + t + 5);
        assert_eq!(clock(&tx), (0, false), "t={t}");
        tx.commit().unwrap();
        registry.committed();
        assert!(receiver.is_closed());
        assert!(registry.links.is_empty());
        assert_eq!(registry.failed, t == 1);
    }
}
