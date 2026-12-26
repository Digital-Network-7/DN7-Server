//! Deterministic paired observations on the same transaction as the ledger.
use super::*;
use crate::store::clock::Reading;
use std::time::{Duration, Instant};

fn read(start: Instant, seconds: u64, wall: i64) -> Reading {
    Reading {
        wall,
        mono: start + Duration::from_secs(seconds),
    }
}

fn progress(tx: &Transaction<'_>) -> (i64, bool, i64) {
    tx.query_row(
        "SELECT elapsed,trusted,sealed_through
         FROM meter_retention_clock CROSS JOIN meter_archive_source",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}

#[test]
fn clock_displacement_never_redates_old_reports_after_correction_or_restart() {
    for (shift, restart) in [(-5, false), (5, false), (5, true), (10_800, false)] {
        let (mut db, b) = db();
        let tx = db.transaction().unwrap();
        let start = Instant::now();
        let mut clock = Clock::start(&tx, read(start, 0, MONTH)).unwrap();
        let a = request(peer());
        let g = grant(&tx, &b, &a, N).unwrap();
        for t in (10..=21_600).step_by(10) {
            let now = MONTH + t + shift;
            clock.tick(&tx, read(start, t as u64, now)).unwrap();
            assert_eq!(progress(&tx), (0, false, 0));
            if t == 10 {
                Ledger::at(&tx, a.control, now * 1000)
                    .unwrap()
                    .report(report(&g, &a, 1, 4, 1, false))
                    .unwrap();
            }
        }
        let wall = MONTH + 21_610 + if restart { shift } else { 0 };
        tx.commit().unwrap();
        let tx = db.transaction().unwrap();
        if restart {
            // A new authority seals the prefix and closes the old control.
            recover(&tx).unwrap();
            clock = Clock::start(&tx, read(start, 21_610, wall)).unwrap();
            clock.tick(&tx, read(start, 21_669, wall + 59)).unwrap();
        } else {
            clock.tick(&tx, read(start, 21_610, wall)).unwrap();
        }
        let sealed = i64::from(restart);
        assert_eq!(progress(&tx), (0, false, sealed));
        clock.tick(&tx, read(start, 21_670, wall + 60)).unwrap();
        assert_eq!(progress(&tx), (0, true, sealed));
        assert_eq!(totals(&tx, &b).known.high, 5);
        assert!(
            tx.query_row(
                "SELECT utc_day IS NULL AND json_extract(totals,'$.high')=5 AND
             (SELECT utc_day IS NULL FROM meter_archive_events) FROM meter_daily",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
    }
}

#[test]
fn idle_new_year_rollover_seals_an_open_task_and_preserves_its_original_period() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let start = Instant::now();
    let mut clock = Clock::start(&tx, read(start, 0, MONTH - 1)).unwrap();
    let a = request(peer());
    let grant = grant(&tx, &b, &a, N - 1000).unwrap();
    let old_period = grant.scope.period.get() as i64;
    assert!(old_period < MONTH);
    Ledger::at(&tx, a.control, N - 1000)
        .unwrap()
        .report(report(&grant, &a, 1, 3, 0, false))
        .unwrap();
    assert_eq!(progress(&tx), (0, true, 0));
    clock.tick(&tx, read(start, 1, MONTH)).unwrap();
    assert_eq!(progress(&tx), (0, true, 1));
    assert!(active(&tx, grant.scope).unwrap());
    let late = Ledger::at(&tx, a.control, N).unwrap();
    late.report(report(&grant, &a, 3, 3, 4, true)).unwrap();
    late.settle(returned(&grant, 1, 3, 4)).unwrap();
    disconnect(&tx, a.control, MONTH).unwrap();
    assert!(
        tx.query_row(
            "SELECT count(*)=2 AND sum(utc_day=?1)=1 AND sum(utc_day=?2)=1
             AND sum(json_extract(totals,'$.high'))=7 FROM meter_daily WHERE period=?3",
            params![MONTH - 86_400, MONTH, old_period],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    assert!(
        tx.query_row(
            "SELECT closed_wall=?1 AND observed_wall=?1 AND closed_elapsed=0
             AND observed_elapsed=0 FROM meter_generations CROSS JOIN meter_settlements",
            [MONTH],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    assert_eq!(progress(&tx), (0, true, 1));
    assert_eq!(
        usage(&tx, &b.owner_id.to_string(), old_period)
            .unwrap()
            .unwrap()
            .known
            .high,
        7
    );
    assert!(
        usage(&tx, &b.owner_id.to_string(), MONTH)
            .unwrap()
            .is_none()
    );
}

#[test]
fn displaced_wall_time_cannot_prevent_sealing_or_create_retention_age() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let start = Instant::now();
    let mut clock = Clock::start(&tx, read(start, 0, MONTH)).unwrap();
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    clock.tick(&tx, read(start, 1, MONTH + 8 * 86_400)).unwrap();
    assert_eq!(progress(&tx), (0, false, 0));
    Ledger::at(&tx, a.control, N + 1)
        .unwrap()
        .report(report(&g, &a, 1, 4, 1, false))
        .unwrap();
    for sec in [2, 3, 4, 59, 86_399] {
        clock
            .tick(&tx, read(start, sec, MONTH + 8 * 86_400 + sec as i64))
            .unwrap();
        assert_eq!(progress(&tx), (0, false, 0));
    }
    clock
        .tick(&tx, read(start, 86_400, MONTH + 9 * 86_400))
        .unwrap();
    assert_eq!(progress(&tx), (0, false, 1));
    assert!(
        tx.query_row(
            "SELECT e.utc_day IS NULL AND d.utc_day IS NULL
        FROM meter_archive_events e CROSS JOIN meter_daily d",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    assert_eq!(totals(&tx, &b).known.high, 5);
    assert_eq!(totals(&tx, &b).reserved, 595);
}

#[test]
fn retention_age_excludes_gaps_rollbacks_and_restart_downtime() {
    let (mut db, _) = db();
    let tx = db.transaction().unwrap();
    let start = Instant::now();
    let mut clock = Clock::start(&tx, read(start, 0, MONTH)).unwrap();
    let changes = tx.total_changes();
    for sec in 1..60 {
        clock
            .tick(&tx, read(start, sec, MONTH + sec as i64))
            .unwrap();
    }
    assert_eq!(tx.total_changes(), changes);
    for (mono, wall, elapsed, valid) in [
        (60, 60, 60, true),
        (61, 59, 60, false),
        (60, 60, 60, false),
        (62, 62, 60, false),
        (63, 63, 60, true),
        (160, 160, 60, false),
        (161, 161, 60, true),
        (221, 221, 120, true),
    ] {
        clock.tick(&tx, read(start, mono, MONTH + wall)).unwrap();
        assert_eq!(progress(&tx), (elapsed, valid, 0), "sample {mono}");
    }
    tx.commit().unwrap();
    let tx = db.transaction().unwrap();
    let boot = MONTH + 4 * 86_400;
    let mut clock = Clock::start(&tx, read(start, 0, boot)).unwrap();
    for (mono, elapsed, valid) in [
        (0, 120, false),
        (59, 120, false),
        (60, 120, true),
        (120, 180, true),
    ] {
        clock
            .tick(&tx, read(start, mono, boot + mono as i64))
            .unwrap();
        assert_eq!(progress(&tx), (elapsed, valid, 0));
    }
    let mut clock = Clock::start(&tx, read(start, 0, MONTH)).unwrap();
    clock.tick(&tx, read(start, 60, MONTH + 60)).unwrap();
    assert_eq!(progress(&tx), (180, false, 0));
    assert!(
        tx.execute("UPDATE meter_retention_clock SET elapsed=0", [])
            .is_err()
    );
    assert!(
        tx.execute("UPDATE meter_retention_clock SET last_wall=0", [])
            .is_err()
    );
}
