//! Deterministic dual-clock tests with a real SQLite schema, no wall sleeps.
use super::*;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::time::Duration;
use uuid::Uuid;

const START: i64 = 1_780_000_000_000;
const G: u64 = 1_000_000_000;
const RESUME: Change = Change::Mode(Command::Resume);
const STOP: Change = Change::Mode(Command::Stop);
const DRAIN: Change = Change::Mode(Command::Drain);

fn policy() -> Policy {
    Policy {
        relay_id: RelayId::try_from(Uuid::new_v4()).unwrap(),
        limit_bytes: ByteCount::new(800 * G),
        safety_bytes: ByteCount::new(3 * G),
        min_admission_bytes: ByteCount::new(G),
        max_billed_bps: 60_000_000,
        sample_ttl_secs: 120,
        drain_seconds: 45,
    }
}
fn reading(at: i64, confirmed: u64, unreported: u64, issued: u64) -> Value {
    json!({"period_start_ms":START-2000,"period_end_ms":START+600_000,
        "covered_until_ms":at-1,"observed_at_ms":at,
        "confirmed_bytes":confirmed.to_string(),"unreported_upper_bytes":unreported.to_string(),
        "outstanding_bytes":issued.to_string()})
}
fn sample(v: Value) -> Change {
    Change::Snapshot(serde_json::from_value(v).unwrap())
}
fn request(expected: i64, change: Change, key: u8) -> Request {
    Request {
        actor: "a".into(),
        expected,
        key: [key; 32],
        reason: "review",
        change,
    }
}
struct Lab {
    db: Connection,
    budget: OperatorBudget,
    start: Instant,
}
impl Lab {
    fn new() -> Self {
        let mut db = Connection::open_in_memory().unwrap();
        crate::store::test_schema(&db);
        db.execute_batch(
            "INSERT INTO admin_operators(id,username,password_hash,role,created_at)
        VALUES('a','first','test','administrator',1),('b','second','test','administrator',1);",
        )
        .unwrap();
        let mut budget = OperatorBudget {
            policy: Some(policy()),
            ..Default::default()
        };
        let start = Instant::now();
        let tx = db.transaction().unwrap();
        budget.recover(&tx, true, START, start).unwrap();
        tx.commit().unwrap();
        Self { db, budget, start }
    }
    fn send(&mut self, wall: i64, mono: u64, req: Request) -> Result<Outcome> {
        let tx = self.db.transaction()?;
        let response =
            self.budget
                .apply(&tx, req, wall, self.start + Duration::from_millis(mono))?;
        tx.commit()?;
        Ok(response)
    }
    fn change(&mut self, by: u8, change: Change) -> Value {
        self.send(
            START + i64::from(by),
            u64::from(by),
            request(i64::from(by), change, by),
        )
        .unwrap()
        .status
    }
    fn decision(&mut self, wall: i64, elapsed: u64) -> Decision {
        let tx = self.db.transaction().unwrap();
        let out = self
            .budget
            .observe(&tx, wall, self.start + Duration::from_millis(elapsed))
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        out
    }
    fn open(&mut self) {
        let status = self.change(1, sample(reading(START + 1, 790 * G, 0, 0)));
        assert_eq!(status["mode"], "locked");
        assert_eq!(status["resume_allowed"], true);
        assert_eq!(self.change(2, RESUME)["mode"], "open");
    }
    fn head(&self) -> Head {
        let tx = self.db.unchecked_transaction().unwrap();
        ledger::latest(&tx).unwrap().unwrap()
    }
}

#[test]
fn strict_config_has_an_approved_relay_full_refresh_and_stop_margin() {
    use std::{fs, os::unix::fs::DirBuilderExt};
    let dir = std::env::temp_dir().join(format!("dn7-budget-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let p = policy();
    let path = dir.join("node-budget.json");
    let load = |v: Value| {
        fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        OperatorBudget::load(&dir, p.relay_id)
    };
    assert!(load(json!(p)).unwrap().enabled());
    assert!(OperatorBudget::load(&dir, policy().relay_id).is_err());
    for (k, v) in [
        ("max_billed_bps", json!(0)),
        ("sample_ttl_secs", json!(0)),
        ("sample_ttl_secs", json!(3601)),
        ("drain_seconds", json!(0)),
        ("drain_seconds", json!(301)),
        ("min_admission_bytes", json!("899999999")),
        ("safety_bytes", json!("487499999")),
        ("limit_bytes", json!("3999999999")),
        ("safety_bytes", json!(G)),
        ("safety_bytes", json!("0487500000")),
        ("unrecognized", json!("no")),
    ] {
        let mut bad = json!(p);
        bad[k] = v;
        assert!(load(bad).is_err(), "{k}");
    }
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn decimal_seoul_example_drains_and_never_extends_or_resumes_in_place() {
    let mut lab = Lab::new();
    lab.open();
    let pending = lab.change(3, sample(reading(START + 3, 790 * G, 4 * G, 3 * G)));
    assert_eq!(pending["mode"], "drain");
    assert_eq!(pending["reason"], "low");
    assert_eq!(pending["remaining_bytes"], "0");
    let was = START + 45_003;
    assert_eq!(pending["drain_until_ms"], was);
    let improved = lab.change(4, sample(reading(START + 4, 790 * G, 0, 0)));
    assert_eq!(improved["drain_until_ms"], was);
    assert_eq!(improved["resume_allowed"], false);
    for extra in [RESUME, DRAIN] {
        assert!(matches!(
            lab.send(START + 5, 5, request(5, extra, 5)),
            Err(Error::OperationConflict)
        ));
    }
    assert_eq!(
        lab.decision(was - 1, 45002).admission,
        Admission::Drain { deadline_ms: was }
    );
    assert_eq!(lab.decision(was, 45003).admission, Admission::Locked);
    assert_eq!(lab.head().status()["reason"], "deadline");
    assert_eq!(lab.decision(was + 1, 45004).revision, 6);
    assert!(lab.send(was + 1, 45004, request(6, RESUME, 6)).is_err());
    let fresh = sample(reading(was + 2, 790 * G, 0, 0));
    assert_eq!(
        lab.send(was + 2, 45005, request(6, fresh, 6))
            .unwrap()
            .after,
        "locked"
    );
    assert_eq!(
        lab.send(was + 3, 45006, request(7, RESUME, 7))
            .unwrap()
            .after,
        "open"
    );
}

#[test]
fn lock_is_immediate_for_exhaustion_overcommit_or_extreme_numbers() {
    for (confirmed, late, out) in [
        (800 * G, 0, 0),
        (790 * G, 10 * G, 0),
        (790 * G, 4 * G, 3 * G + 1),
        (797 * G, 0, 0),
        (u64::MAX, u64::MAX, u64::MAX),
    ] {
        let mut lab = Lab::new();
        lab.open();
        let status = lab.change(3, sample(reading(START + 3, confirmed, late, out)));
        assert_eq!(status["mode"], "locked");
        assert_eq!(status["reason"], "exhausted");
        assert_eq!(status["resume_allowed"], false);
        assert_eq!(status["remaining_bytes"], "0");
        assert_eq!(lab.decision(START + 3, 3).valid_until_ms, 0);
    }
}

#[test]
fn last_physical_margin_caps_a_short_drain_below_the_operator_deadline() {
    let mut lab = Lab::new();
    lab.open();
    let status = lab.change(
        3,
        sample(reading(START + 3, 797 * G - 7_500_000, 0, 7_500_000)),
    );
    assert_eq!(status["drain_until_ms"], START + 1003);
    assert_eq!(
        lab.decision(START + 1003, 1003).admission,
        Admission::Locked
    );
}

#[test]
fn duplicate_key_authenticates_actor_and_exact_operation_and_returns_latest_state() {
    let mut lab = Lab::new();
    lab.open();
    assert_eq!(lab.change(3, STOP)["mode"], "locked");
    let retry = lab.send(START + 4, 4, request(2, RESUME, 2)).unwrap();
    assert!(retry.replay);
    assert_eq!(retry.after, "locked");
    assert_eq!(retry.status["version"], 4);
    for bad in [
        request(2, STOP, 2),
        request(4, RESUME, 2),
        Request {
            actor: "b".into(),
            ..request(2, RESUME, 2)
        },
        Request {
            reason: "request",
            ..request(2, RESUME, 2)
        },
    ] {
        assert!(matches!(
            lab.send(START + 4, 4, bad),
            Err(Error::OperationConflict)
        ));
    }
    assert!(matches!(
        lab.send(START + 4, 4, request(3, STOP, 5)),
        Err(Error::VersionConflict)
    ));
    assert_eq!(lab.head().version, 4);
    assert!(
        lab.db
            .execute("UPDATE node_budget_events SET observed_ms=1", [])
            .is_err()
    );
    assert!(
        lab.db
            .execute("DELETE FROM node_budget_events", [])
            .is_err()
    );
}

#[test]
fn manual_drain_deadline_and_manual_stop_require_a_new_attestation() {
    let mut lab = Lab::new();
    lab.open();
    let drained = lab.change(3, DRAIN);
    assert_eq!(drained["mode"], "drain");
    assert_eq!(drained["reason"], "manual");
    let stopped = lab.change(4, STOP);
    assert_eq!(stopped["drain_until_ms"], Value::Null);
    assert!(!stopped["resume_allowed"].as_bool().unwrap());
    let old = sample(reading(START + 4, 790 * G, 0, 0));
    assert!(matches!(
        lab.send(START + 5, 5, request(5, old, 5)),
        Err(Error::OperationConflict)
    ));
    assert_eq!(
        lab.change(5, sample(reading(START + 5, 790 * G, 0, 0)))["resume_allowed"],
        true
    );
    assert_eq!(lab.change(6, STOP)["resume_allowed"], false);
}

#[test]
fn wall_stall_does_not_extend_lifetime_and_late_reading_cannot_reopen() {
    let mut lab = Lab::new();
    lab.open();
    let final_ms = lab.decision(START + 2, 120_000);
    assert_eq!(final_ms.valid_until_ms, START + 3);
    assert_eq!(
        lab.decision(START + 2, 120_001).admission,
        Admission::Locked
    );
    assert_eq!(lab.head().status()["reason"], "expired");
    let stale = sample(reading(START + 3, 790 * G, 0, 0));
    assert!(matches!(
        lab.send(START + 3, 120_003, request(4, stale, 6)),
        Err(Error::OperationConflict)
    ));
    assert_eq!(
        lab.decision(START + 120_004, 120_004).admission,
        Admission::Locked
    );
}

#[test]
fn a_backwards_step_latches_and_a_newer_safe_sample_is_still_required() {
    let mut lab = Lab::new();
    lab.open();
    assert_eq!(lab.decision(START + 6000, 6000).admission, Admission::Open);
    assert_eq!(
        lab.decision(START + 5000, 6001).admission,
        Admission::Locked
    );
    assert_eq!(lab.head().status()["reason"], "rollback");
    assert_eq!(lab.decision(START + 5001, 6002).revision, 4);
    assert!(lab.send(START + 5002, 6003, request(4, RESUME, 5)).is_err());
    let old = sample(reading(START + 5999, 790 * G, 0, 0));
    assert!(lab.send(START + 6001, 6004, request(4, old, 6)).is_err());
    let next = sample(reading(START + 6002, 790 * G, 0, 0));
    let status = lab
        .send(START + 6002, 6005, request(4, next, 6))
        .unwrap()
        .status;
    assert_eq!(status["resume_allowed"], true);
    assert_eq!(
        lab.send(START + 6003, 6006, request(5, RESUME, 7))
            .unwrap()
            .after,
        "open"
    );
}

#[test]
fn database_preserves_arming_identity_and_operator_must_recover_after_restart() {
    let mut lab = Lab::new();
    lab.open();
    let tx = lab.db.transaction().unwrap();
    let mut missing = OperatorBudget::default();
    assert!(missing.recover(&tx, true, START + 3, lab.start).is_err());
    missing.recover(&tx, false, START + 3, lab.start).unwrap();
    assert!(!missing.enabled());
    let mut wrong = OperatorBudget {
        policy: Some(policy()),
        ..Default::default()
    };
    assert!(wrong.recover(&tx, true, START + 3, lab.start).is_err());
    let mut same = lab.budget.policy.unwrap();
    same.limit_bytes = ByteCount::new(800 * 1024 * 1024 * 1024);
    lab.budget = OperatorBudget {
        policy: Some(same),
        ..Default::default()
    };
    lab.budget.recover(&tx, true, START + 3, lab.start).unwrap();
    tx.commit().unwrap();
    let head = lab.head();
    assert_eq!(head.status()["reason"], "startup");
    assert_eq!(head.status()["resume_allowed"], false);
    assert_eq!(head.status()["snapshot"]["confirmed_bytes"], "790000000000");
    assert_eq!(head.status()["limit_bytes"], "858993459200");
    assert!(matches!(
        lab.send(START + 4, 4, request(4, RESUME, 5)),
        Err(Error::OperationConflict)
    ));
    assert_eq!(lab.decision(START + 4, 4).admission, Admission::Locked);
    assert_eq!(
        lab.change(4, sample(reading(START + 4, 790 * G, 0, 0)))["remaining_bytes"],
        "65993459200"
    );
}

#[test]
fn failed_transaction_never_opens_the_authority_in_memory() {
    let mut lab = Lab::new();
    lab.change(1, sample(reading(START + 1, 0, 0, 0)));
    let tx = lab.db.transaction().unwrap();
    let staged = lab
        .budget
        .apply(
            &tx,
            request(2, RESUME, 2),
            START + 2,
            lab.start + Duration::from_millis(2),
        )
        .unwrap();
    assert_eq!(staged.after, "open");
    tx.rollback().unwrap();
    let d = lab.decision(START + 3, 3);
    assert_eq!(d.revision, 2);
    assert_eq!(d.admission, Admission::Locked);
    assert_eq!(
        lab.send(START + 4, 4, request(2, RESUME, 2)).unwrap().after,
        "open"
    );
}

#[test]
fn rejects_stale_reordered_future_or_overlapping_periods() {
    let mut lab = Lab::new();
    lab.open();
    let change = sample(reading(START + 1, 790 * G, 0, 0));
    assert!(matches!(
        lab.send(START + 3, 3, request(3, change, 4)),
        Err(Error::OperationConflict)
    ));
    for (k, v) in [
        ("observed_at_ms", json!(START + 4)),
        ("period_start_ms", json!(0)),
        ("period_start_ms", json!(START)),
        ("period_end_ms", json!(START + 500_000)),
        ("period_end_ms", json!(MAX_TIME + 1)),
        ("confirmed_bytes", json!("789999999999")),
        ("covered_until_ms", json!(START - 1)),
        ("covered_until_ms", json!(START + 4)),
    ] {
        let mut raw = reading(START + 3, 790 * G, 0, 0);
        raw[k] = v;
        assert!(
            lab.send(START + 3, 3, request(3, sample(raw), 3)).is_err(),
            "{k}"
        );
    }
    assert_eq!(lab.head().version, 3);
    assert_eq!(lab.decision(START + 3, 3).admission, Admission::Open);
}

#[test]
fn exact_period_end_invalidates_even_a_healthy_snapshot_and_rollover_is_explicit() {
    let mut lab = Lab::new();
    let mut v = reading(START + 1, 790 * G, 0, 0);
    v["period_end_ms"] = json!(START + 5000);
    lab.change(1, sample(v));
    lab.change(2, RESUME);
    assert_eq!(
        lab.decision(START + 4999, 4999).valid_until_ms,
        START + 5000
    );
    assert_eq!(
        lab.decision(START + 5000, 5000).admission,
        Admission::Locked
    );
    assert_eq!(lab.head().status()["reason"], "period_end");
    let mut next = reading(START + 5001, 0, 0, 0);
    next["period_start_ms"] = json!(START + 5000);
    let status = lab
        .send(START + 5001, 5001, request(4, sample(next), 6))
        .unwrap()
        .status;
    assert_eq!(status["mode"], "locked");
    assert_eq!(status["reason"], "new_period");
    assert_eq!(status["resume_allowed"], true);
    assert_eq!(
        lab.send(START + 5002, 5002, request(5, RESUME, 7))
            .unwrap()
            .after,
        "open"
    );
}

#[test]
fn expiry_before_a_delayed_confirmation_invalidates_the_recovery_sample() {
    let mut lab = Lab::new();
    lab.change(1, sample(reading(START + 1, 0, 0, 0)));
    let expired = lab.decision(START + 120001, 120001);
    assert_eq!(expired.admission, Admission::Locked);
    assert_eq!(lab.head().status()["resume_allowed"], false);
    assert!(matches!(
        lab.send(START + 120002, 120002, request(expired.revision, RESUME, 2)),
        Err(Error::OperationConflict)
    ));
}

#[test]
fn disabled_by_default_has_no_decision_and_cannot_accept_writes() {
    let mut lab = Lab::new();
    lab.budget = OperatorBudget::default();
    let tx = lab.db.transaction().unwrap();
    assert!(lab.budget.observe(&tx, START, lab.start).unwrap().is_none());
    assert_eq!(lab.budget.status(&tx).unwrap(), json!({"enabled":false}));
    assert!(matches!(
        lab.budget.update(&tx, request(1, STOP, 1)),
        Err(Error::OperationConflict)
    ));
}

#[test]
fn observed_time_survives_restart_without_changing_the_operator_revision() {
    let mut lab = Lab::new();
    lab.open();
    let observed = lab.decision(START + 6000, 6000);
    assert_eq!(observed.admission, Admission::Open);
    assert_eq!(observed.revision, 3);
    let writes = lab.db.total_changes();
    assert_eq!(lab.decision(START + 6000, 6000), observed);
    assert_eq!(lab.db.total_changes(), writes);
    assert_eq!(
        lab.db
            .query_row("SELECT high_ms FROM node_budget_clock", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        START + 6000
    );
    for mutation in [
        "DELETE FROM node_budget_clock",
        "UPDATE node_budget_clock SET high_ms=1",
        "INSERT OR REPLACE INTO node_budget_clock VALUES(1,1)",
    ] {
        assert!(lab.db.execute(mutation, []).is_err());
    }
    let tx = lab.db.transaction().unwrap();
    lab.budget = OperatorBudget {
        policy: lab.budget.policy,
        ..Default::default()
    };
    lab.budget
        .recover(&tx, true, START + 5000, lab.start)
        .unwrap();
    tx.commit().unwrap();
    let latest = lab.head();
    assert_eq!(latest.status()["reason"], "rollback");
    assert_eq!(latest.version, 4);
    let stale = sample(reading(START + 5500, 790 * G, 0, 0));
    assert!(matches!(
        lab.send(START + 5501, 501, request(4, stale, 8)),
        Err(Error::OperationConflict)
    ));
    assert!(matches!(
        lab.send(START + 6000, 1000, request(4, stale, 8)),
        Err(Error::OperationConflict)
    ));
    assert!(matches!(
        lab.send(START + 6000, 1000, request(4, RESUME, 9)),
        Err(Error::OperationConflict)
    ));
    let fresh = sample(reading(START + 6001, 790 * G, 0, 0));
    let prepared = lab
        .send(START + 6001, 1001, request(4, fresh, 10))
        .unwrap()
        .status;
    assert_eq!(prepared["resume_allowed"], true);
    assert_eq!(
        lab.send(START + 6002, 1002, request(5, RESUME, 11))
            .unwrap()
            .after,
        "open"
    );
}

#[test]
fn lost_clock_row_cannot_silently_rearm_an_existing_relay() {
    let mut lab = Lab::new();
    lab.open();
    lab.db
        .execute_batch("DROP TRIGGER node_budget_clock_no_delete; DELETE FROM node_budget_clock;")
        .unwrap();
    let tx = lab.db.transaction().unwrap();
    assert!(matches!(
        lab.budget
            .observe(&tx, START + 10, lab.start + Duration::from_millis(10)),
        Err(Error::Unavailable)
    ));
    assert!(matches!(
        lab.budget.recover(&tx, true, START + 10, lab.start),
        Err(Error::Unavailable)
    ));
}

#[tokio::test]
async fn final_projection_observes_expiry_between_execution_and_commit() {
    // Stage a successful resume against an earlier clock. The real writer
    // then runs its final sweep at the current time, well beyond this TTL.
    let dir = std::env::temp_dir().join(format!("dn7-budget-tx-{}", Uuid::new_v4()));
    let db = crate::store::Store::open(&dir).unwrap();
    let response = db
        .coordinated_projected(
            |tx, _, registry| {
                let now = now_ms()?;
                let at = now - 10_000;
                let origin = Instant::now();
                let p = Policy {
                    sample_ttl_secs: 1,
                    ..policy()
                };
                registry.budget = OperatorBudget {
                    policy: Some(p),
                    ..Default::default()
                };
                let guard = &mut registry.budget;
                guard.recover(tx, true, at - 1, origin)?;
                tx.execute(
                    "INSERT INTO admin_operators(id,username,password_hash,role,created_at)
            VALUES('a','first','test','administrator',1)",
                    [],
                )?;
                let mut value = reading(at, 0, 0, 0);
                value["period_start_ms"] = json!(at - 60_000);
                value["period_end_ms"] = json!(now + 60_000);
                guard.apply(tx, request(1, sample(value), 1), at, origin)?;
                let result = guard.apply(tx, request(2, RESUME, 2), at, origin)?;
                assert_eq!(result.after, "open");
                assert_eq!(result.status["version"], 3);
                Ok(Ok(result.status))
            },
            publish,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response["mode"], "locked");
    assert_eq!(response["reason"], "expired");
    assert_eq!(response["version"], 4);
    let head = db
        .transaction(|tx, _| Ok(ledger::latest(tx)?.unwrap().status()))
        .await
        .unwrap();
    assert_eq!(head, response);
    let denied = db
        .coordinated_projected(|_, _, _| Ok(Err(Error::Forbidden)), publish)
        .await
        .unwrap();
    assert_eq!(denied, Err(Error::Forbidden));
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
}
