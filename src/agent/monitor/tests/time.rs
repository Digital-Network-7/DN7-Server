use super::*;

#[test]
fn clock_displacement_blocks_history_for_hours_until_utc_returns_to_the_reference() {
    for shift in [-5, 5, 10_800] {
        let mut db = database();
        let tx = db.transaction().unwrap();
        let mut time = Timeline::new(&tx);
        configure(&tx, ID, 1, policy(), NOW).unwrap();
        time.advance(&tx, NOW + 60).unwrap();
        let mut recorder = Recorder::default();
        recorder
            .record(&tx, &time.clock, sample(1, Some(9500), 1))
            .unwrap();
        let at = |t| time.start + Duration::from_secs(t);
        for t in (70..=21_600).step_by(10) {
            time.clock.tick(&tx, NOW + t + shift, at(t as u64)).unwrap();
            assert!(time.clock.paused());
            assert_eq!(time.clock.current(), None);
        }
        recorder
            .record(&tx, &time.clock, sample(2, Some(9500), 2))
            .unwrap();
        assert_eq!(
            settings(&tx, ID).unwrap().unwrap().last_sample,
            Some(NOW + 60)
        );
        assert_eq!(elapsed(&tx), 60);
        assert_eq!(state(&tx, 21_600)["active"], json!([]));
        let restored = NOW + 21_610;
        time.clock.tick(&tx, restored, at(21_610)).unwrap();
        assert!(!time.clock.paused());
        assert_eq!(time.clock.current(), Some(restored));
        assert_eq!(elapsed(&tx), 60);
        recorder
            .record(&tx, &time.clock, sample(3, Some(9500), 3))
            .unwrap();
        assert_eq!(
            settings(&tx, ID).unwrap().unwrap().last_sample,
            Some(restored)
        );
        assert_eq!(state(&tx, 21_610)["active"], json!([]));
    }
}

#[test]
fn clock_short_restart_uses_the_host_reading_without_crediting_the_gap() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    time.advance(&tx, NOW + 60).unwrap();
    let at = time.start + Duration::from_secs(61);
    time.clock.tick(&tx, NOW + 66, at).unwrap();
    assert_eq!(time.clock.current(), None);
    tx.commit().unwrap();
    let tx = db.transaction().unwrap();
    let mut restarted = Clock::default();
    restarted
        .start(&tx, NOW + 67, at + Duration::from_secs(1))
        .unwrap();
    assert_eq!(restarted.current(), Some(NOW + 67));
    assert_eq!(elapsed(&tx), 60);
}

#[test]
fn a_forward_jump_cannot_prune_recent_history_or_advance_alert_deadlines() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    let mut r = Recorder::default();
    for (i, cpu) in [9500, 9500, 9500, 500, 500].into_iter().enumerate() {
        let now = NOW + 30 * i as i64;
        time.advance(&tx, now).unwrap();
        r.record(&tx, &time.clock, sample(i as u64 + 1, Some(cpu), 1))
            .unwrap();
    }
    let at = NOW + 120;
    let before = history::read(&tx, ID, at, Period::Hour).unwrap();
    let alerts = state(&tx, 120);
    assert_eq!(alerts["recent"][0]["outcome"], "recovered");
    for offset in [1, 5, 10] {
        time.clock
            .tick(
                &tx,
                at + RETENTION * 4 + offset,
                time.start + Duration::from_secs(120 + offset as u64),
            )
            .unwrap();
        assert!(time.clock.current().is_none());
    }
    time.advance(&tx, at + 11).unwrap();
    assert_eq!(history::read(&tx, ID, at, Period::Hour).unwrap(), before);
    assert_eq!(state(&tx, 120), alerts);
    let saved = settings(&tx, ID).unwrap().unwrap();
    assert_eq!(saved.last_sample, Some(at));
    assert_eq!(saved.evaluated_at, at);
    assert_eq!(saved.heartbeat_due, Some(at + GRACE));
}

#[test]
fn a_spurious_future_heartbeat_cannot_block_a_normal_sample_after_clock_correction() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    let mut r = Recorder::default();
    r.record(&tx, &time.clock, sample(1, Some(9200), 10))
        .unwrap();
    let future = NOW + 30 * DAY;
    time.clock
        .tick(&tx, future, time.start + Duration::from_secs(30))
        .unwrap();
    r.record(&tx, &time.clock, sample(2, Some(9800), 20))
        .unwrap();
    time.advance(&tx, NOW + 60).unwrap();
    r.record(&tx, &time.clock, sample(3, Some(9300), 30))
        .unwrap();
    let saved = settings(&tx, ID).unwrap().unwrap();
    assert_eq!(saved.last_heartbeat, Some(NOW + 60));
    assert_eq!(saved.last_sample, Some(NOW + 60));
    let h = history::read(&tx, ID, NOW + 60, Period::Hour).unwrap();
    assert_eq!(h["traffic"]["seconds"], 0);
    assert_eq!(state(&tx, 60)["active"], json!([]));
}

fn elapsed(tx: &Transaction<'_>) -> i64 {
    tx.query_row("SELECT elapsed FROM agent_retention_clock", [], |r| {
        r.get(0)
    })
    .unwrap()
}

#[test]
fn restart_credits_no_downtime_and_can_recover_from_a_bad_boot_or_a_real_outage() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    Recorder::default()
        .record(&tx, &time.clock, sample(1, None, 1))
        .unwrap();
    time.advance(&tx, NOW + 60).unwrap();
    assert_eq!(elapsed(&tx), 60);
    tx.commit().unwrap();

    let tx = db.transaction().unwrap();
    let mut clock = Clock::default();
    let future = NOW + 30 * DAY;
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    clock.start(&tx, future, start).unwrap();
    clock.tick(&tx, future + 10, at(10)).unwrap();
    assert_eq!(clock.current(), None);
    assert_eq!(settings(&tx, ID).unwrap().unwrap().evaluated_at, NOW);
    clock.tick(&tx, NOW + 72, at(12)).unwrap();
    assert_eq!(clock.current(), Some(NOW + 72));
    assert_eq!(elapsed(&tx), 60);
    assert_eq!(state(&tx, 72)["active"], json!([]));

    clock.start(&tx, future, start).unwrap();
    clock.tick(&tx, future + 19, at(19)).unwrap();
    assert_eq!(clock.current(), None);
    clock.tick(&tx, future + 20, at(20)).unwrap();
    assert_eq!(clock.current(), Some(future + 20));
    assert_eq!(elapsed(&tx), 60);
    // A concurrent wall and monotonic jump over the observation limit
    // may fire deadlines but cannot age a row by the length of the gap.
    clock.tick(&tx, future + 800, at(800)).unwrap();
    assert_eq!(elapsed(&tx), 60);
    clock.tick(&tx, future + 860, at(860)).unwrap();
    assert_eq!(elapsed(&tx), 120);
    Recorder::default()
        .record(&tx, &clock, sample(1, None, 2))
        .unwrap();
    assert_eq!(
        settings(&tx, ID).unwrap().unwrap().last_sample,
        Some(future + 860)
    );
    let timestamps = tx
        .prepare("SELECT retained_since FROM agent_observations ORDER BY observed_at")
        .unwrap()
        .query_map([], |r| r.get::<_, i64>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(timestamps, [0, 120]);
    assert_eq!(
        tx.query_row(
            "SELECT retained_since FROM agent_alerts WHERE outcome='recovered'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        120
    );
}

#[test]
fn verified_age_and_utc_are_both_required_and_cleanup_stays_bounded() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    tx.execute("UPDATE agent_retention_clock SET elapsed=?", [RETENTION])
        .unwrap();
    let old = NOW - 2 * RETENTION;
    for n in 1..=513 {
        tx.execute(
            "INSERT INTO agent_observations(agent_id,observed_at,memory_bp,disk_bp)
            VALUES(?,?,1,2)",
            params![ID, old + n * 30],
        )
        .unwrap();
        if n <= 257 {
            tx.execute(
                "INSERT INTO agent_alerts(agent_id,serial,kind,started_at,ended_at,outcome)
                VALUES(?,?,'offline',?3,?3,'recovered')",
                params![ID, n, old + n * 30],
            )
            .unwrap();
        }
    }
    // One row is too young by UTC, one by independently witnessed age.
    tx.execute(
        "INSERT INTO agent_observations(agent_id,observed_at,memory_bp,disk_bp,retained_since)
            VALUES(?1,?2,1,1,0),(?1,?3,1,1,?4)",
        params![ID, NOW, NOW - RETENTION, RETENTION],
    )
    .unwrap();
    let count = || {
        tx.query_row(
            "SELECT (SELECT count(*) FROM agent_observations),
        (SELECT count(*) FROM agent_alerts WHERE ended_at IS NOT NULL)",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .unwrap()
    };
    time.advance(&tx, NOW + 60).unwrap();
    assert_eq!(count(), (515, 257));
    time.advance(&tx, NOW + 120).unwrap();
    assert_eq!(count(), (3, 1));
    time.advance(&tx, NOW + 121).unwrap();
    assert_eq!(count(), (2, 0));
    assert_eq!(state(&tx, 121)["active"][0]["kind"], "offline");
    tx.execute("UPDATE agent_bindings SET revoked_at=?", [NOW + 122])
        .unwrap();
    assert_eq!(
        tx.query_row(
            "SELECT retained_since FROM agent_alerts WHERE outcome='revoked'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        elapsed(&tx)
    );
}

#[test]
fn a_regressed_monotonic_read_and_rolled_back_checkpoint_never_double_credit_time() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    let mut time = Timeline::new(&tx);
    tx.commit().unwrap();
    let tx = db.transaction().unwrap();
    time.advance(&tx, NOW + 60).unwrap();
    assert_eq!(elapsed(&tx), 60);
    tx.rollback().unwrap();
    let tx = db.transaction().unwrap();
    assert_eq!(elapsed(&tx), 0);
    time.clock
        .tick(&tx, NOW + 60, time.start + Duration::from_secs(59))
        .unwrap();
    assert_eq!(time.clock.current(), None);
    time.advance(&tx, NOW + 61).unwrap();
    time.advance(&tx, NOW + 120).unwrap();
    assert_eq!(elapsed(&tx), 0);
    time.advance(&tx, NOW + 121).unwrap();
    assert_eq!(elapsed(&tx), 60);
}
