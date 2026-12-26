//! Synthetic owner transactions. Drive the independent time witness directly
//! here so archive grouping and counting are deterministic across dates.
use super::*;

fn witness(tx: &Transaction<'_>, second: i64) {
    tx.execute(
        "UPDATE meter_retention_clock SET trusted=1,last_wall=? WHERE singleton=1",
        [second],
    )
    .unwrap();
}

fn seal(tx: &Transaction<'_>) {
    tx.execute("UPDATE meter_archive_source SET sealed_through=(SELECT max(event_id) FROM meter_archive_events)",[]).unwrap();
}

fn daily(tx: &Transaction<'_>, day: Option<i64>) -> Counts {
    let raw: String = tx
        .query_row(
            "SELECT totals FROM meter_daily WHERE period=? AND utc_day IS ?",
            params![MONTH, day],
            |r| r.get(0),
        )
        .unwrap();
    decode(&raw).unwrap()
}

#[test]
fn open_tasks_archive_bounded_groups_with_gaps_and_exact_request_keys() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    witness(&tx, MONTH);
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    let book = Ledger::at(&tx, a.control, N).unwrap();
    let mut expected = Vec::new();
    for i in 0..65 {
        let sequence = if i == 64 { u64::MAX - 1 } else { 2 * i + 1 };
        let input = report(&g, &a, sequence, i, 0, false);
        book.report(input).unwrap();
        book.report(input).unwrap();
        let key: RequestId = id();
        expected.extend_from_slice(key.as_uuid().as_bytes());
        // Even a renewal capped at the old deadline must have one key.
        book.renew(&b, g.scope, key, END).unwrap();
        book.renew(&b, g.scope, key, END).unwrap();
    }
    assert_eq!(daily(&tx, Some(MONTH)).high, 64);
    let groups = tx
        .prepare("SELECT kind,utc_day,records FROM meter_archive_events ORDER BY event_id")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        groups,
        vec![
            ("receipt".to_owned(), MONTH, 64),
            ("renewal".to_owned(), MONTH, 64),
            ("receipt".to_owned(), MONTH, 1),
            ("renewal".to_owned(), MONTH, 1),
        ]
    );
    let ids = tx
        .prepare(
            "SELECT request_ids FROM meter_archive_events WHERE allocation_id=? ORDER BY event_id",
        )
        .unwrap()
        .query_map([g.scope.allocation_id.to_string()], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
        .concat();
    assert_eq!(ids, expected);
    assert!(
        tx.query_row(
            "SELECT count(*)=2 AND min(first_sequence)=x'0000000000000001'
        AND max(last_sequence)=x'FFFFFFFFFFFFFFFE' AND sum(records)=65
        FROM meter_archive_events e WHERE kind='receipt' AND records=(
            SELECT count(*) FROM traffic_receipts r WHERE r.task=e.task
            AND r.sequence BETWEEN e.first_sequence AND e.last_sequence)",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    assert!(active(&tx, g.scope).unwrap());
    assert_eq!(totals(&tx, &b).reserved, 536);
}

#[test]
fn a_fence_and_uncertain_time_never_merge_disjoint_ranges_or_move_the_original_month() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    witness(&tx, MONTH);
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    let book = Ledger::at(&tx, a.control, N).unwrap();
    let first = report(&g, &a, 1, 2, 1, false);
    book.report(first).unwrap();
    let old = id();
    book.renew(&b, g.scope, old, END).unwrap();
    seal(&tx);
    book.report(report(&g, &a, 3, 5, 2, false)).unwrap();
    book.renew(&b, g.scope, id(), END).unwrap();
    book.renew(&b, g.scope, old, END).unwrap();
    // Billing still accepts confirmations when approvals are frozen.
    Ledger::at(&tx, a.control, N - 1)
        .unwrap()
        .report(report(&g, &a, 4, 6, 2, false))
        .unwrap();
    let mut uncertain = report(&g, &a, 6, 7, 3, true);
    uncertain.unknown_down = ByteCount::new(5);
    uncertain.unknown_high = ByteCount::new(5);
    book.report(uncertain).unwrap();
    witness(&tx, END / 1000);
    let late = Ledger::at(&tx, a.control, END + 5).unwrap();
    late.report(first).unwrap();
    late.report(report(&g, &a, 9, 7, 8, true)).unwrap();
    late.settle(returned(&g, 1, 7, 8)).unwrap();
    assert_eq!(
        daily(&tx, Some(MONTH)),
        Counts {
            up: 6,
            down: 3,
            high: 9
        }
    );
    assert_eq!(
        daily(&tx, None),
        Counts {
            up: 1,
            down: 0,
            high: 1
        }
    );
    assert_eq!(
        daily(&tx, Some(END / 1000)),
        Counts {
            up: 0,
            down: 5,
            high: 5
        }
    );
    assert_eq!(totals(&tx, &b).known.high, 15);
    assert_eq!(totals(&tx, &b).reserved, 0);
    assert!(
        snapshot(&tx, &b.owner_id.to_string(), END / 1000)
            .unwrap()
            .is_none()
    );
    assert!(tx.query_row("SELECT count(*)=7 AND sum(records)=7 AND sum(utc_day IS NULL)=1
        AND sum(event_id<=sealed_through)=2 FROM meter_archive_events CROSS JOIN meter_archive_source",
        [],|r|r.get::<_,bool>(0)).unwrap());
    for sql in [
        "UPDATE meter_archive_events SET records=2,last_sequence=x'0000000000000002' WHERE event_id=1",
        "DELETE FROM meter_archive_events WHERE event_id=1",
        "UPDATE meter_archive_source SET sealed_through=0",
        "INSERT OR REPLACE INTO meter_archive_events SELECT * FROM meter_archive_events WHERE event_id=1",
    ] {
        assert!(tx.execute(sql, []).is_err(), "{sql}");
    }
}

#[test]
fn archive_or_daily_storage_failure_rolls_back_evidence_and_authorization() {
    let (mut db, b) = db();
    let a = request(peer());
    let tx = db.transaction().unwrap();
    witness(&tx, MONTH);
    let g = grant(&tx, &b, &a, N).unwrap();
    tx.commit().unwrap();
    for (table, renew) in [
        ("meter_daily", false),
        ("meter_archive_events", false),
        ("meter_archive_events", true),
    ] {
        let tx = db.transaction().unwrap();
        tx.execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_save BEFORE INSERT ON {table}
             BEGIN SELECT RAISE(ABORT,'fixture'); END;"
        ))
        .unwrap();
        let book = Ledger::at(&tx, a.control, N + 1000).unwrap();
        let result = if renew {
            book.renew(&b, g.scope, id(), END).map(|_| ())
        } else {
            book.report(report(&g, &a, 1, 20, 10, false))
        };
        assert_eq!(result, Err(Failure::Storage));
    }
    let tx = db.transaction().unwrap();
    assert_eq!(totals(&tx, &b).known.high, 0);
    assert_eq!(totals(&tx, &b).reserved, 600);
    assert!(
        tx.query_row(
            "SELECT expires_ms=? AND
       NOT EXISTS(SELECT 1 FROM traffic_receipts) AND NOT EXISTS(SELECT 1 FROM traffic_renewals)
       AND NOT EXISTS(SELECT 1 FROM meter_daily) AND NOT EXISTS(SELECT 1 FROM meter_archive_events)
       AND NOT EXISTS(SELECT 1 FROM traffic_tasks WHERE last_report IS NOT NULL)
       FROM traffic_allocations",
            [g.expires_at.unix_millis()],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}

#[test]
fn a_renewal_key_cannot_cross_shares_in_the_same_open_generation() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    let book = Ledger::at(&tx, a.control, N).unwrap();
    let key = id();
    book.renew(&b, g.scope, key, END).unwrap();
    let zero = report(&g, &a, 1, 0, 0, true);
    book.report(zero).unwrap();
    book.settle(returned(&g, 1, 0, 0)).unwrap();
    let next = grant(&tx, &b, &request(a.control), N + 250).unwrap();
    let fresh = Ledger::at(&tx, a.control, N + 250).unwrap();
    assert_eq!(
        fresh.renew(&b, next.scope, key, END),
        Err(denied(Denial::Conflict))
    );
    fresh.report(zero).unwrap();
    assert_eq!(daily(&tx, None), Counts::default());
    assert!(
        tx.query_row(
            "SELECT count(*)=2 AND sum(records)=2
        AND (SELECT count(*)=1 FROM traffic_renewals WHERE allocation_id=?)
        FROM meter_archive_events",
            [g.scope.allocation_id.to_string()],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}

#[test]
fn recovery_seals_unsettled_receipts_and_renewals_without_releasing_or_redating_them() {
    let (mut db, b) = db();
    let a = request(peer());
    let tx = db.transaction().unwrap();
    let g = grant(&tx, &b, &a, N).unwrap();
    let book = Ledger::at(&tx, a.control, N).unwrap();
    book.report(report(&g, &a, 1, 3, 1, false)).unwrap();
    book.renew(&b, g.scope, id(), END).unwrap();
    tx.commit().unwrap();
    for _ in 0..2 {
        let tx = db.transaction().unwrap();
        recover(&tx).unwrap();
        assert!(
            tx.query_row(
                "SELECT sealed_through=2 AND
            (SELECT count(*)=2 FROM meter_archive_events WHERE utc_day IS NULL)
            FROM meter_archive_source",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        assert_eq!(
            snapshot(&tx, &b.owner_id.to_string(), MONTH)
                .unwrap()
                .unwrap()
                .frozen,
            596
        );
        tx.commit().unwrap();
    }
}
