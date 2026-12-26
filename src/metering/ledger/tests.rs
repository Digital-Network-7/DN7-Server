//! Deterministic account and task races under the same SQLite transactions
//! and schema as the control service. Times are explicit Unix milliseconds.
mod archive;
mod clock;
mod recovery;
#[cfg(feature = "backup")]
mod restore;
use super::*;
use crate::{membership::Catalog, metering::policy::Budget};
use dn7_protocol::{
    metering::v1::{Acquire, Overage, Report, Return, Task},
    types::{ByteCount, RequestId, SequenceNumber, UtcTimestamp},
};
use rusqlite::Connection;
use serde_json::json;
use std::str::FromStr;

const MONTH: i64 = 1_798_761_600; // 2027-01-01T00:00:00Z
const N: i64 = MONTH * 1000 + 321;
const END: i64 = (MONTH + 31 * 86400) * 1000;

fn id<T: FromStr>() -> T {
    uuid::Uuid::new_v4().to_string().parse().ok().unwrap()
}
fn peer() -> Control {
    Control {
        relay_id: id(),
        instance_id: id(),
        control_id: id(),
    }
}
fn spec(owner_id: AccountId) -> Budget {
    Budget {
        owner_id,
        budget_ref: "budget".into(),
        bps: 5_000_000,
        burst_bytes: ByteCount::new(156_250),
        high_bytes: ByteCount::new(600),
        overage: None,
        expires_at: UtcTimestamp::from_unix_millis(END + 86_400_000).unwrap(),
    }
}
fn db() -> (Connection, Budget) {
    let db = Connection::open_in_memory().unwrap();
    crate::store::test_schema(&db);
    let owner: AccountId = id();
    db.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,'a@example.invalid','test',0)",[owner.to_string()]).unwrap();
    (db, spec(owner))
}
fn catalog(monthly: u64) -> Catalog {
    let limits = json!({"monthly_high_speed_bytes":monthly.to_string(),"overage_kbps":1000});
    serde_json::from_value(json!({"free":limits,"pro":limits,"ultra":limits})).unwrap()
}
fn request(control: Control) -> Acquire {
    Acquire {
        control,
        budget_ref: "budget".into(),
        kind: Kind::Terminal,
        task_id: id(),
    }
}
fn grant(
    tx: &Transaction<'_>,
    spec: &Budget,
    request: &Acquire,
    ms: i64,
) -> std::result::Result<Allocation, Failure> {
    Ledger::at(tx, request.control, ms)?.acquire(&catalog(1000), spec, request, i64::MAX)
}
fn totals(tx: &Transaction<'_>, spec: &Budget) -> Month {
    usage(tx, &spec.owner_id.to_string(), MONTH)
        .unwrap()
        .unwrap()
}
fn report(grant: &Allocation, q: &Acquire, seq: u64, up: u64, down: u64, last: bool) -> Report {
    Report {
        task: Task {
            scope: grant.scope,
            task_id: q.task_id,
            kind: q.kind,
        },
        sequence: SequenceNumber::new(seq),
        up: ByteCount::new(up),
        down: ByteCount::new(down),
        high: ByteCount::new(up + down),
        final_report: last,
        unknown_up: ByteCount::new(0),
        unknown_down: ByteCount::new(0),
        unknown_high: ByteCount::new(0),
    }
}
fn returned(grant: &Allocation, count: u32, up: u64, down: u64) -> Return {
    Return {
        scope: grant.scope,
        task_count: count,
        up: ByteCount::new(up),
        down: ByteCount::new(down),
        high: ByteCount::new(up + down),
        unused_high: ByteCount::new(grant.high_bytes.get() - up - down),
    }
}
fn denied(code: Denial) -> Failure {
    Failure::Denied(code)
}

#[test]
fn active_scan_skips_history_and_unrelated_controls() {
    use rusqlite::StatementStatus;

    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let control = peer();
    let share = grant(&tx, &b, &request(control), N).unwrap();
    tx.execute_batch(
        "WITH RECURSIVE rows(i) AS (
        VALUES(1) UNION ALL SELECT i+1 FROM rows WHERE i<4224
    )
    INSERT INTO traffic_allocations(
        allocation_id,owner_id,period,control_id,phase,permission,totals,expires_ms,rate_until_ms)
    SELECT 'fixture-'||i,owner_id,period,'other-'||i,
           CASE WHEN i<=4096 THEN 'orphaned' ELSE 'active' END,
           permission,totals,expires_ms,rate_until_ms
    FROM traffic_allocations CROSS JOIN rows;",
    )
    .unwrap();
    let mut scan = tx.prepare(ACTIVE_FOR_CONTROL).unwrap();
    let ids = scan
        .query_map([control.control_id.to_string()], |row| {
            row.get::<_, String>(0)
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(ids, [share.scope.allocation_id.to_string()]);
    assert_eq!(scan.get_status(StatementStatus::FullscanStep), 0);
}

#[test]
fn active_scan_retains_only_the_matching_generation_after_a_revocation() {
    let (mut db, a) = db();
    let tx = db.transaction().unwrap();
    let b = spec(id());
    tx.execute(
        "INSERT INTO accounts(id,email,password_hash,created_at)
         VALUES(?,'b@example.invalid','fixture',0)",
        [b.owner_id.to_string()],
    )
    .unwrap();
    let peer = peer();
    let first = grant(&tx, &a, &request(peer), N).unwrap().scope;
    let other = grant(&tx, &b, &request(peer), N).unwrap().scope;
    let absent = Scope {
        allocation_id: id(),
        ..first
    };
    let stale = Scope {
        control_id: id(),
        ..first
    };
    let check = |scope| {
        let retired = inactive(&tx, [scope, other, absent])
            .unwrap()
            .collect::<std::collections::HashSet<_>>();
        for s in [scope, other, absent] {
            assert_eq!(retired.contains(&s), !active(&tx, s).unwrap());
        }
        assert!(!retired.contains(&other));
        assert!(retired.contains(&absent));
        retired.contains(&scope)
    };
    assert!(!check(first));
    assert!(check(stale));
    tx.execute(
        "UPDATE accounts SET suspended=1 WHERE id=?",
        [a.owner_id.to_string()],
    )
    .unwrap();
    assert!(check(first));
}

#[test]
fn simultaneous_tasks_reuse_one_share_and_renewal_is_time_only() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let c = request(a.control);
    let first = grant(&tx, &b, &a, N).unwrap();
    let again = grant(&tx, &b, &a, N + 10).unwrap();
    let second = grant(&tx, &b, &c, N + 20).unwrap();
    assert!(first.same_share(&second) && first.same_share(&again));
    assert_eq!(first.expires_at, second.expires_at);
    assert_eq!(again.ttl_ms.get(), 59_990);
    assert_eq!(second.ttl_ms.get(), 59_980);
    assert_eq!(totals(&tx, &b).reserved, 600);
    let key: RequestId = id();
    let extend = |ms, request| {
        Ledger::at(&tx, a.control, ms)
            .unwrap()
            .renew(&b, first.scope, request, i64::MAX)
            .unwrap()
    };
    let newer = extend(N + 10_000, key);
    assert!(newer.same_share(&first));
    assert_eq!(newer.expires_at.unix_millis(), N + 70_000);
    let latest = extend(N + 11_000, id());
    let replay = extend(N + 12_000, key);
    assert_eq!(replay.ttl_ms.get(), 58_000);
    assert_eq!(replay.expires_at, newer.expires_at);
    assert_eq!(
        grant(&tx, &b, &a, N + 13_000).unwrap().expires_at,
        latest.expires_at
    );
    let journal = Ledger::at(&tx, a.control, N + 14_000).unwrap();
    let final_a = report(&first, &a, 1, 7, 17, true);
    journal.report(final_a).unwrap();
    assert_eq!(
        journal.acquire(&catalog(1_000), &b, &a, i64::MAX),
        Err(denied(Denial::Conflict))
    );
    assert_eq!(totals(&tx, &b).reserved, 576);
    journal.report(report(&first, &c, 1, 20, 30, true)).unwrap();
    let receipt = returned(&first, 2, 27, 47);
    journal.settle(receipt).unwrap();
    journal.settle(receipt).unwrap();
    journal.report(final_a).unwrap();
    assert_eq!(
        totals(&tx, &b),
        Month {
            known: Counts {
                up: 27,
                down: 47,
                high: 74
            },
            reserved: 0
        }
    );
}

#[test]
fn simultaneous_instances_cannot_multiply_rate_or_monthly_high_bytes() {
    let (mut db, mut b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let c = request(peer());
    assert_eq!(grant(&tx, &b, &a, N).unwrap().high_bytes.get(), 600);
    b.bps += 1;
    assert_eq!(grant(&tx, &b, &c, N), Err(denied(Denial::Exhausted)));
    b.bps -= 1;
    assert_eq!(grant(&tx, &b, &c, N).unwrap().high_bytes.get(), 400);
    assert_eq!(totals(&tx, &b).reserved, 1000);
    let other = spec(id());
    tx.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,'b@example.invalid','test',0)",[other.owner_id.to_string()]).unwrap();
    let q = request(peer());
    assert_eq!(grant(&tx, &other, &q, N).unwrap().high_bytes.get(), 600);
    assert_eq!(totals(&tx, &b).reserved, 1000);
    assert_eq!(totals(&tx, &other).reserved, 600);
    assert_eq!(grant(&tx, &other, &a, N), Err(denied(Denial::Expired)));
}

#[test]
fn return_does_not_immediately_reset_the_accounts_burst() {
    let (mut db, mut b) = db();
    let tx = db.transaction().unwrap();
    b.bps = 10_000_000;
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    let journal = Ledger::at(&tx, a.control, N).unwrap();
    journal.report(report(&g, &a, 1, 10, 0, true)).unwrap();
    journal.settle(returned(&g, 1, 10, 0)).unwrap();
    let other = request(peer());
    assert_eq!(
        grant(&tx, &b, &other, N + 249),
        Err(denied(Denial::Exhausted))
    );
    assert!(grant(&tx, &b, &other, N + 250).is_ok());
}

#[test]
fn no_unapproved_traffic_or_excess_rate() {
    let (mut db, mut b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let first = Ledger::at(&tx, a.control, N).unwrap();
    assert_eq!(
        first.acquire(&Catalog::default(), &b, &a, END),
        Err(denied(Denial::Unavailable))
    );
    assert_eq!(
        first.acquire(&catalog(0), &b, &a, END),
        Err(denied(Denial::Exhausted))
    );
    b.overage = Some(Overage {
        bps: 500_001,
        burst_bytes: ByteCount::new(10_000),
    });
    let without: Catalog = serde_json::from_value(
        json!({"free":{"monthly_high_speed_bytes":"1000"},"pro":{},"ultra":{}}),
    )
    .unwrap();
    assert_eq!(
        first.acquire(&without, &b, &a, END),
        Err(denied(Denial::Unavailable))
    );
    let g = first.acquire(&catalog(0), &b, &a, END).unwrap();
    assert_eq!(g.high_bytes.get(), 0);
    let second = request(peer());
    assert_eq!(
        Ledger::at(&tx, second.control, N)
            .unwrap()
            .acquire(&catalog(0), &b, &second, END),
        Err(denied(Denial::Exhausted))
    );
    let mut evidence = report(&g, &a, 1, 20, 10, true);
    evidence.high = ByteCount::new(0);
    first.report(evidence).unwrap();
    assert_eq!(
        totals(&tx, &b).known,
        Counts {
            up: 20,
            down: 10,
            high: 0
        }
    );
}

#[test]
fn replay_proofs_deduplicate_old_receipts_and_conflicting_evidence_freezes() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    let journal = Ledger::at(&tx, a.control, N).unwrap();
    let first = report(&g, &a, 1, 8, 1, false);
    journal.report(first).unwrap();
    journal.report(report(&g, &a, 3, 15, 5, false)).unwrap();
    journal.report(first).unwrap();
    assert_eq!(
        journal.report(report(&g, &a, 2, 15, 0, false)),
        Err(denied(Denial::Conflict))
    );
    assert!(active(&tx, g.scope).unwrap());
    assert_eq!(
        journal.report(report(&g, &a, 1, 8, 2, false)),
        Err(denied(Denial::Conflict))
    );
    assert!(!active(&tx, g.scope).unwrap());
    assert_eq!(
        journal.report(report(&g, &a, 4, 15, 5, true)),
        Err(denied(Denial::Conflict))
    );
    assert_eq!(
        journal.settle(returned(&g, 1, 15, 5)),
        Err(denied(Denial::Conflict))
    );
    assert_eq!(
        totals(&tx, &b),
        Month {
            known: Counts {
                up: 15,
                down: 5,
                high: 20
            },
            reserved: 580
        }
    );
    assert!(tx.execute("DELETE FROM traffic_receipts", []).is_err());
    assert!(
        tx.execute("UPDATE traffic_receipts SET digest=zeroblob(32)", [])
            .is_err()
    );
}

#[test]
fn unproved_bytes_stay_reserved_until_an_authenticated_final_resolution() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    let journal = Ledger::at(&tx, a.control, N).unwrap();
    let mut final_a = report(&g, &a, 1, 7, 6, true);
    final_a.unknown_up = ByteCount::new(20);
    final_a.unknown_high = ByteCount::new(20);
    journal.report(final_a).unwrap();
    assert_eq!(
        journal.settle(returned(&g, 1, 7, 6)),
        Err(denied(Denial::Conflict))
    );
    assert!(!active(&tx, g.scope).unwrap());
    assert_eq!(totals(&tx, &b).reserved, 587);
    let resolved = report(&g, &a, 2, 20, 6, true);
    journal.report(resolved).unwrap();
    journal.report(final_a).unwrap();
    assert_eq!(totals(&tx, &b).known.high, 26);
    journal.settle(returned(&g, 1, 20, 6)).unwrap();
    assert_eq!(totals(&tx, &b).reserved, 0);
}

#[test]
fn excess_or_premature_ordinary_speed_evidence_never_reaches_totals() {
    for (amount, claimed) in [(601, 601), (3, 2)] {
        let (mut db, b) = db();
        let tx = db.transaction().unwrap();
        let a = request(peer());
        let g = grant(&tx, &b, &a, N).unwrap();
        let journal = Ledger::at(&tx, a.control, N).unwrap();
        let mut input = report(&g, &a, 1, amount, 0, true);
        input.high = ByteCount::new(claimed);
        assert_eq!(journal.report(input), Err(denied(Denial::Conflict)));
        assert_eq!(
            totals(&tx, &b),
            Month {
                known: Counts::default(),
                reserved: 600
            }
        );
    }
}

#[test]
fn settlement_is_atomic_even_if_the_last_month_update_fails() {
    let (mut db, b) = db();
    let a = request(peer());
    let tx = db.transaction().unwrap();
    let g = grant(&tx, &b, &a, N).unwrap();
    tx.commit().unwrap();
    let input = report(&g, &a, 1, 3, 4, true);
    {
        let tx = db.transaction().unwrap();
        tx.execute_batch("CREATE TEMP TRIGGER fail_total BEFORE UPDATE ON traffic_periods BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        let journal = Ledger::at(&tx, a.control, N).unwrap();
        assert_eq!(journal.report(input), Err(Failure::Storage));
    }
    let tx = db.transaction().unwrap();
    assert_eq!(totals(&tx, &b).known.high, 0);
    assert_eq!(
        tx.query_row("SELECT count(*) FROM traffic_receipts", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        0
    );
    Ledger::at(&tx, a.control, N)
        .unwrap()
        .report(input)
        .unwrap();
    assert_eq!(totals(&tx, &b).known.high, 7);
}

#[test]
fn disconnected_restarted_or_substituted_generations_never_reconcile_old_credit() {
    for restart in [false, true] {
        let (mut db, b) = db();
        let tx = db.transaction().unwrap();
        let a = request(peer());
        let g = grant(&tx, &b, &a, N).unwrap();
        let input = report(&g, &a, 1, 10, 8, true);
        if restart {
            recover(&tx).unwrap()
        } else {
            disconnect(&tx, a.control, N / 1000).unwrap()
        }
        let other = Control {
            control_id: id(),
            ..a.control
        };
        assert_eq!(
            Ledger::at(&tx, other, N).unwrap().report(input),
            Err(denied(Denial::Forbidden))
        );
        let original = Ledger::at(&tx, a.control, N).unwrap();
        assert_eq!(original.report(input), Err(denied(Denial::Expired)));
        assert_eq!(
            original.settle(returned(&g, 1, 10, 8)),
            Err(denied(Denial::Expired))
        );
        assert_eq!(
            grant(&tx, &b, &request(other), N + 61_000)
                .unwrap()
                .high_bytes
                .get(),
            400
        );
        assert_eq!(totals(&tx, &b).reserved, 1000);
    }
}

#[test]
fn a_closed_generation_cannot_replay_a_settled_share_or_reserve_another() {
    for restart in [false, true] {
        let (mut db, b) = db();
        let tx = db.transaction().unwrap();
        let a = request(peer());
        let g = grant(&tx, &b, &a, N).unwrap();
        let book = Ledger::at(&tx, a.control, N).unwrap();
        let input = report(&g, &a, 1, 10, 8, true);
        let receipt = returned(&g, 1, 10, 8);
        book.report(input).unwrap();
        book.settle(receipt).unwrap();
        book.report(input).unwrap();
        book.settle(receipt).unwrap();
        assert_eq!(
            tx.query_row("SELECT count(*) FROM meter_settlements", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        if restart {
            recover(&tx).unwrap();
        } else {
            disconnect(&tx, a.control, N / 1000).unwrap();
        }
        assert_eq!(book.report(input), Err(denied(Denial::Expired)));
        assert_eq!(book.settle(receipt), Err(denied(Denial::Expired)));
        assert!(register(&tx, a.control).is_err());
        assert_eq!(
            grant(&tx, &b, &request(a.control), N + 61_000),
            Err(denied(Denial::Expired))
        );
        assert_eq!(totals(&tx, &b).reserved, 0);
        assert_eq!(totals(&tx, &b).known.high, 18);
    }
}

#[test]
fn disconnect_of_an_empty_control_is_permanent_even_after_another_startup() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let control = peer();
    disconnect(&tx, control, N / 1000).unwrap();
    recover(&tx).unwrap();
    assert_eq!(
        grant(&tx, &b, &request(control), N),
        Err(denied(Denial::Expired))
    );
    let next = Control {
        control_id: id(),
        ..control
    };
    grant(&tx, &b, &request(next), N).unwrap();
    let wrong = Control {
        instance_id: id(),
        ..next
    };
    assert_eq!(
        grant(&tx, &b, &request(wrong), N),
        Err(denied(Denial::Forbidden))
    );
    assert_eq!(totals(&tx, &b).reserved, 600);
}

#[test]
fn a_failed_settlement_observation_cannot_release_credit() {
    let (mut db, b) = db();
    let a = request(peer());
    let tx = db.transaction().unwrap();
    let g = grant(&tx, &b, &a, N).unwrap();
    Ledger::at(&tx, a.control, N)
        .unwrap()
        .report(report(&g, &a, 1, 5, 1, true))
        .unwrap();
    tx.commit().unwrap();
    let receipt = returned(&g, 1, 5, 1);
    {
        let tx = db.transaction().unwrap();
        tx.execute_batch(
            "CREATE TEMP TRIGGER refuse BEFORE INSERT ON meter_settlements
            BEGIN SELECT RAISE(ABORT,'fixture'); END;",
        )
        .unwrap();
        assert_eq!(
            Ledger::at(&tx, a.control, N).unwrap().settle(receipt),
            Err(Failure::Storage)
        );
    }
    let tx = db.transaction().unwrap();
    assert_eq!(totals(&tx, &b).reserved, 594);
    assert!(active(&tx, g.scope).unwrap());
    Ledger::at(&tx, a.control, N)
        .unwrap()
        .settle(receipt)
        .unwrap();
    assert_eq!(totals(&tx, &b).reserved, 0);
}

#[test]
fn local_proof_for_a_never_polled_grant_still_works_after_disconnect() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let book = Ledger::at(&tx, a.control, N).unwrap();
    let (_, pending) = book.reserve(&catalog(1000), &b, &a, END, None).unwrap();
    disconnect(&tx, a.control, N / 1000).unwrap();
    assert!(pending.unwrap().withdraw(&tx, N).unwrap().is_some());
    assert_eq!(totals(&tx, &b).reserved, 0);
    assert_eq!(
        book.acquire(&catalog(1000), &b, &request(a.control), END),
        Err(denied(Denial::Expired))
    );
}

#[test]
fn expiry_clock_rollback_or_entitlement_change_cannot_resurrect_an_old_lease() {
    for change in ["expiry", "clock", "tier", "suspension"] {
        let (mut db, b) = db();
        let tx = db.transaction().unwrap();
        let a = request(peer());
        let g = grant(&tx, &b, &a, N).unwrap();
        let ms = match change {
            "expiry" => N + 60_000,
            "clock" => N - 1,
            "tier" => {
                tx.execute(
                    "UPDATE accounts SET membership_revision=membership_revision+1",
                    [],
                )
                .unwrap();
                N
            }
            _ => {
                tx.execute("UPDATE accounts SET suspended=1", []).unwrap();
                N
            }
        };
        let old = Ledger::at(&tx, a.control, ms).unwrap();
        assert!(!active(&tx, g.scope).unwrap());
        assert!(old.renew(&b, g.scope, id(), END).is_err());
        assert!(old.acquire(&catalog(1000), &b, &a, END).is_err());
        old.report(report(&g, &a, 1, 1, 2, true)).unwrap();
        old.settle(returned(&g, 1, 1, 2)).unwrap();
        assert_eq!(totals(&tx, &b).known.high, 3);
    }
}

#[test]
fn month_and_entitlement_end_are_exclusive_deadlines_even_on_renewal() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    tx.execute(
        "UPDATE accounts SET plan='ultra',membership_ends_at=?",
        [MONTH + 8],
    )
    .unwrap();
    let a = request(peer());
    let g = grant(&tx, &b, &a, N).unwrap();
    assert_eq!(g.ttl_ms.get(), 7_679);
    assert_eq!(g.priority, 1);
    let fresh = Ledger::at(&tx, a.control, N + 1)
        .unwrap()
        .renew(&b, g.scope, id(), END)
        .unwrap();
    assert_eq!(fresh.expires_at, g.expires_at);
    let q = request(peer());
    let nearing = grant(&tx, &b, &q, END - 19).unwrap();
    assert_eq!(nearing.ttl_ms.get(), 19);
    assert_eq!(nearing.priority, 3);
    let at_boundary = Ledger::at(&tx, q.control, END).unwrap();
    assert!(
        at_boundary
            .renew(&b, nearing.scope, id(), i64::MAX)
            .is_err()
    );
    at_boundary
        .report(report(&nearing, &q, 1, 12, 34, true))
        .unwrap();
    assert_eq!(totals(&tx, &b).known.high, 46);
    let next = grant(&tx, &b, &request(peer()), END + 251).unwrap();
    assert_eq!(next.scope.period.get(), (END / 1000) as u64);
    assert_eq!(next.high_bytes.get(), 600);
}

#[test]
fn full_unsigned_counters_and_sequence_are_preserved_exactly() {
    let (mut db, mut b) = db();
    b.high_bytes = ByteCount::new(u64::MAX);
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let journal = Ledger::at(&tx, a.control, N).unwrap();
    let g = journal.acquire(&catalog(u64::MAX), &b, &a, END).unwrap();
    journal.report(report(&g, &a, 1, 0, 0, false)).unwrap();
    let input = report(&g, &a, u64::MAX, u64::MAX - 1, 1, true);
    journal.report(input).unwrap();
    journal.report(input).unwrap();
    journal.settle(returned(&g, 1, u64::MAX - 1, 1)).unwrap();
    assert_eq!(totals(&tx, &b).known.high, u64::MAX);
    let raw: String = tx
        .query_row("SELECT totals FROM meter_daily", [], |r| r.get(0))
        .unwrap();
    assert_eq!(decode::<Counts>(&raw).unwrap(), totals(&tx, &b).known);
    assert!(
        tx.query_row(
            "SELECT records=2 AND last_sequence=x'ffffffffffffffff'
        FROM meter_archive_events WHERE kind='receipt'",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}

#[test]
fn withdrawing_a_new_sibling_does_not_block_the_original_tasks_return() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let sibling = request(a.control);
    let journal = Ledger::at(&tx, a.control, N).unwrap();
    let original = journal.acquire(&catalog(1000), &b, &a, END).unwrap();
    let (_, repeated) = journal.reserve(&catalog(1000), &b, &a, END, None).unwrap();
    assert!(repeated.is_none());
    let (_, fresh) = journal
        .reserve(&catalog(1000), &b, &sibling, END, None)
        .unwrap();
    assert_eq!(fresh.unwrap().withdraw(&tx, N).unwrap(), None);
    assert_eq!(totals(&tx, &b).reserved, 600);
    assert_eq!(
        journal.report(report(&original, &sibling, 1, 1, 1, true)),
        Err(denied(Denial::Forbidden))
    );
    assert_eq!(
        journal.acquire(&catalog(1000), &b, &sibling, END),
        Err(denied(Denial::Conflict))
    );
    journal
        .report(report(&original, &a, 1, 33, 2, true))
        .unwrap();
    journal.settle(returned(&original, 1, 33, 2)).unwrap();
    assert_eq!(
        totals(&tx, &b),
        Month {
            known: Counts {
                up: 33,
                down: 2,
                high: 35
            },
            reserved: 0
        }
    );
}

#[test]
fn immutable_file_bound_covers_unconfirmed_bytes_even_after_business_revocation() {
    for (op, limit, up, down, unknown) in [
        (Kind::Upload, 0, 1, 0, 0),
        (Kind::Download, 5, 0, 6, 0),
        (Kind::Upload, 7, 5, 0, 3),
        (Kind::Download, 7, 0, 5, 3),
    ] {
        let (mut db, b) = db();
        let tx = db.transaction().unwrap();
        let mut file = request(peer());
        file.kind = op;
        let journal = Ledger::at(&tx, file.control, N).unwrap();
        let (grant, _) = journal
            .reserve(&catalog(1000), &b, &file, END, Some(ByteCount::new(limit)))
            .unwrap();
        drain(&tx, grant.scope).unwrap();
        assert!(
            tx.execute("UPDATE traffic_tasks SET max_bytes=zeroblob(8)", [])
                .is_err()
        );
        let mut evidence = report(&grant, &file, 1, up, down, true);
        if op == Kind::Download {
            evidence.unknown_down = ByteCount::new(unknown)
        } else {
            evidence.unknown_up = ByteCount::new(unknown)
        }
        evidence.unknown_high = ByteCount::new(unknown);
        assert_eq!(journal.report(evidence), Err(denied(Denial::Conflict)));
        assert_eq!(
            totals(&tx, &b),
            Month {
                known: Counts::default(),
                reserved: 600
            }
        );
    }
}

#[test]
fn delayed_join_after_stop_does_not_rebind_the_live_generation() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let first = grant(&tx, &b, &a, N).unwrap();
    drain(&tx, first.scope).unwrap();
    let q = request(a.control);
    assert_eq!(grant(&tx, &b, &q, N + 5), Err(denied(Denial::Unavailable)));
    let next = grant(&tx, &b, &q, N + 60_250).unwrap();
    assert_ne!(next.scope, first.scope);
    assert_eq!(next.high_bytes.get(), 400);
    let journal = Ledger::at(&tx, a.control, N + 60_250).unwrap();
    journal.report(report(&next, &q, 1, 400, 0, false)).unwrap();
    assert_eq!(
        journal.acquire(&catalog(1000), &b, &request(a.control), END),
        Err(denied(Denial::Exhausted))
    );
}

#[test]
fn unresolved_claims_are_a_subset_and_a_withdrawal_only_month_has_no_evidence() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let a = request(peer());
    let journal = Ledger::at(&tx, a.control, N).unwrap();
    let (_, pending) = journal.reserve(&catalog(1000), &b, &a, END, None).unwrap();
    pending.unwrap().withdraw(&tx, N).unwrap();
    let owner = b.owner_id.to_string();
    assert!(snapshot(&tx, &owner, MONTH).unwrap().is_none());
    let q = request(a.control);
    let g = grant(&tx, &b, &q, N).unwrap();
    let mut first = report(&g, &q, 1, 10, 5, true);
    first.unknown_down = ByteCount::new(8);
    first.unknown_high = ByteCount::new(8);
    journal.report(first).unwrap();
    let read = || snapshot(&tx, &owner, MONTH).unwrap().unwrap();
    assert_eq!(read().frozen, 8);
    assert_eq!(read().month.reserved, 585);
    drain(&tx, g.scope).unwrap();
    assert_eq!(read().frozen, 585);
    let late = Ledger::at(&tx, a.control, END + 1).unwrap();
    late.report(report(&g, &q, 2, 10, 11, true)).unwrap();
    assert_eq!(read().frozen, 579);
    late.settle(returned(&g, 1, 10, 11)).unwrap();
    assert_eq!(read().month.known.high, 21);
    assert_eq!(read().frozen, 0);
    assert!(snapshot(&tx, &owner, END / 1000).unwrap().is_none());
}

#[test]
fn degraded_or_mismatched_totals_do_not_escape_as_fabricated_credit() {
    let (mut db, b) = db();
    let tx = db.transaction().unwrap();
    let q = request(peer());
    grant(&tx, &b, &q, N).unwrap();
    for revision in [
        "UPDATE traffic_periods SET totals=json_set(totals,'$.reserved',599)",
        "UPDATE traffic_periods SET totals=json_set(totals,'$.reserved',600)",
        "UPDATE traffic_allocations SET totals=json_set(totals,'$.unknown.high',1)",
    ] {
        tx.execute(revision, []).unwrap();
        let view = snapshot(&tx, &b.owner_id.to_string(), MONTH);
        assert_eq!(view.is_ok(), revision.contains("600"));
    }
}
