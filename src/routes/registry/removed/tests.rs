//! Removed listeners leave binding and authorization evidence behind.
use super::super::*;
use crate::routes::fixture;
use rusqlite::{Connection, params};
use std::time::Duration;
use uuid::Uuid;

fn offline(end: i64) -> (Connection, Route) {
    let mut db = Connection::open_in_memory().unwrap();
    crate::store::test_schema(&db);
    let tx = db.transaction().unwrap();
    let route = fixture();
    let binding = route.control.binding;
    let relay = route.relay_id.to_string();
    tx.execute("INSERT INTO accounts(id,email,password_hash,created_at,plan,membership_started_at,membership_ends_at)
        VALUES('a','a@example.invalid','test',1,'pro',1,?)",[end]).unwrap();
    tx.execute_batch(
        "INSERT INTO network_profiles(owner_id) VALUES('a');
         INSERT INTO private_networks(id,owner_id,name,name_key,region,created_at,state,revision)
             VALUES('ad696cf2-28f3-4d47-a54b-a8bb65cf9427','a','A','a','overseas',1,'eligible',1);",
    )
    .unwrap();
    tx.execute(
        "INSERT INTO agent_bindings VALUES(?,'a',?,?,'device',1,NULL)",
        params![
            Uuid::new_v4().to_string(),
            binding.device_id.to_string(),
            binding.agent_id.to_string()
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO route_partitions VALUES(?,'overseas')",
        [&relay],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO route_retirements VALUES(?,?,0)",
        params![&relay, end],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO device_placements VALUES(?,1,?,?,NULL,NULL)",
        params![binding.device_id.to_string(), &relay, end],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO network_requests SELECT id,?,?,2 FROM private_networks",
        params![binding.agent_id.to_string(), &relay],
    )
    .unwrap();
    tx.execute("UPDATE network_deliveries SET acknowledged=revision", [])
        .unwrap();
    tx.commit().unwrap();
    (db, route)
}

fn state(db: &Connection) -> (bool, bool, String, i64, i64, i64) {
    db.query_row(
        "SELECT t.retired,r.relay_id IS NULL,n.state,n.revision,d.acknowledged,r.created_at
         FROM network_requests r JOIN private_networks n ON r.network_id=n.id
         JOIN network_deliveries d ON d.network_id=n.id AND d.revision=n.revision
         JOIN route_retirements t ON t.relay_id=d.relay_id",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        },
    )
    .unwrap()
}

#[test]
fn removed_carrier_recovery_preserves_the_frozen_request_and_old_receipt() {
    let now = crate::store::wall().unwrap();
    let (mut db, route) = offline(now - 1);
    let mut agents = agent::Registry::new(Default::default());
    for _ in 0..2 {
        let mut registry = Registry::default();
        let tx = db.transaction().unwrap();
        registry.reset(&tx).unwrap();
        crate::networks::tick(&tx, now).unwrap();
        assert_eq!(
            registry.report(&tx, &mut agents, now).unwrap()["devices"]["expired"],
            1
        );
        tx.commit().unwrap();
        registry.committed();
        assert_eq!(state(&db), (true, true, "frozen_region".into(), 4, 2, 2));
        assert!(!registry.needs_maintenance());
    }
    let tx = db.transaction().unwrap();
    let mut old = placement::Retirement::new(route.relay_id, None).unwrap();
    old.recover(&tx, (now - 100) as u64).unwrap();
    assert!(old.retired());
    assert!(
        crate::networks::rebind(&tx, route.control.binding.agent_id, Some(route.relay_id)).is_err()
    );
    assert_eq!(state(&tx), (true, true, "frozen_region".into(), 4, 2, 2));
}

#[test]
fn removed_carrier_timer_survives_rollback_on_either_deadline() {
    for monotonic in [false, true] {
        let now = crate::store::wall().unwrap();
        let end = if monotonic { now + 120 } else { now - 1 };
        let (mut db, _) = offline(end);
        let mut registry = Registry::default();
        let mut agents = agent::Registry::new(Default::default());
        // At the previous observation this was a future deadline. Either
        // UTC has moved past it or the monotonic bound has elapsed alone.
        let observed = Duration::from_secs((end - 30) as u64);
        let at = if monotonic {
            Instant::now() - Duration::from_secs(60)
        } else {
            Instant::now()
        };
        let tx = db.transaction().unwrap();
        registry
            .removed
            .refresh_at(&tx, "[]", observed, at)
            .unwrap();
        tx.commit().unwrap();
        registry.committed();
        let before = state(&db);
        assert_eq!(before, (false, false, "eligible".into(), 2, 2, 2));
        assert!(registry.needs_maintenance());
        let tx = db.transaction().unwrap();
        registry
            .maintain(&tx, &mut agents, Default::default())
            .unwrap();
        assert_eq!(state(&tx), (true, true, "eligible".into(), 3, 2, 2));
        tx.rollback().unwrap();
        assert_eq!(state(&db), before);
        assert!(registry.needs_maintenance());
        if monotonic {
            // A failed writer must preserve the earlier monotonic guard.
            registry.fence();
        }
        let tx = db.transaction().unwrap();
        registry
            .maintain(&tx, &mut agents, Default::default())
            .unwrap();
        tx.commit().unwrap();
        registry.committed();
        assert_eq!(state(&db), (true, true, "eligible".into(), 3, 2, 2));
        assert!(!registry.needs_maintenance());
    }
}

#[test]
fn removed_carrier_checks_only_rescan_at_the_next_unconfigured_deadline() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let now = crate::store::wall().unwrap();
    let (mut db, _) = offline(now + 3600);
    let mut registry = Registry::default();
    let configured = fixture().relay_id;
    db.execute(
        "INSERT INTO route_retirements VALUES(?,?,0)",
        params![configured.to_string(), now - 1],
    )
    .unwrap();
    let start = Instant::now();
    let wall = Duration::from_secs(now as u64);
    let exclude = serde_json::to_string(&[configured]).unwrap();
    let tx = db.transaction().unwrap();
    registry
        .removed
        .refresh_at(&tx, &exclude, wall, start)
        .unwrap();
    tx.commit().unwrap();
    registry.committed();
    assert_eq!(registry.removed.next.unwrap().utc, now as u64 + 3600);
    let scans = Arc::new(AtomicUsize::new(0));
    let seen = scans.clone();
    db.trace_v2(
        TraceEventCodes::SQLITE_TRACE_STMT,
        Some(move |event: TraceEvent<'_>| {
            if let TraceEvent::Stmt(_, sql) = event
                && sql.contains("route_retirements")
            {
                seen.fetch_add(1, Ordering::Relaxed);
            }
        }),
    )
    .unwrap();
    let tx = db.transaction().unwrap();
    let mut agents = agent::Registry::new(Default::default());
    for _ in 0..128 {
        assert!(!registry.needs_maintenance());
        registry
            .maintain(&tx, &mut agents, Default::default())
            .unwrap();
    }
    assert_eq!(scans.load(Ordering::Relaxed), 0);
    let second = Duration::from_secs(1);
    registry
        .removed
        .refresh_at(
            &tx,
            &exclude,
            wall - second,
            start + Duration::from_secs(3599),
        )
        .unwrap();
    assert!(!state(&tx).0);
    tx.commit().unwrap();
    registry.committed();
    let tx = db.transaction().unwrap();
    registry
        .removed
        .refresh_at(
            &tx,
            &exclude,
            wall - second,
            start + Duration::from_secs(3600),
        )
        .unwrap();
    assert!(scans.load(Ordering::Relaxed) > 0);
    assert!(state(&tx).0);
    assert!(
        !tx.query_row(
            "SELECT retired FROM route_retirements WHERE relay_id=?",
            [configured.to_string()],
            |row| row.get::<_, bool>(0)
        )
        .unwrap()
    );
    tx.commit().unwrap();
    registry.committed();
    assert!(!registry.needs_maintenance());
}
