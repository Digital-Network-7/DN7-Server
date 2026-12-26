use super::*;
use crate::backup::{Temp, now_ms};

// Only the queue is present. No source, destination, credentials or batch files.
fn queue(tmp: &Temp) -> Config {
    let mut cfg = tmp.config(tmp.0.join("absent-source"));
    cfg.daily_archive = false;
    cfg.full_interval_days = None;
    cfg
}

fn insert(c: &Catalog<'_>, kind: Kind, created: i64, phase: i64, verified: Option<i64>) -> Batch {
    let job = c.begin(kind, created).unwrap();
    let upload =
        matches!(phase, catalog::PARTS | catalog::COMPLETING).then_some(b"private-multipart-id");
    c.db.execute(
        "UPDATE jobs SET phase=?,stored_bytes=123,records=7,digest=zeroblob(32),
         upload=?,verified_ms=? WHERE id=?",
        params![phase, upload, verified, job.batch.id.as_bytes()],
    )
    .unwrap();
    job.batch
}

#[test]
fn both_heads_match_the_sender_even_when_hidden_by_the_recent_ten() {
    let tmp = Temp::new();
    let cfg = queue(&tmp);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let now = now_ms().unwrap();
    for kind in [Kind::Full, Kind::Metering] {
        insert(&c, kind, now - DAY, catalog::VERIFIED, Some(now));
        insert(&c, kind, now - 50, catalog::PARTS, None);
        // A clock change can put a later job earlier by wall time.
        for i in 1..=10 {
            insert(&c, kind, now - 100 - i, catalog::LOCAL, None);
        }
        c.begin(kind, now).unwrap();
    }
    let output = report(&cfg, &key).unwrap();
    for kind in [Kind::Full, Kind::Metering] {
        let pending = c.pending(Some(kind), false).unwrap().unwrap();
        let info = &output[label(kind)];
        let recent = info["recent"].as_array().unwrap();
        assert_eq!(recent.len(), 10);
        assert!(
            recent
                .iter()
                .all(|row| row["batch"] != json!(pending.batch))
        );
        assert_eq!(info["building"], 1);
        assert_eq!(info["awaiting_remote"], 11);
        assert_eq!(info["waiting_bytes"], 11 * 123);
        assert_eq!(info["oldest_pending"]["batch"], json!(pending.batch));
        assert_eq!(info["oldest_pending"]["phase"], "parts");
        assert_eq!(info["oldest_pending"]["stored_bytes"], 123);
        assert_eq!(info["oldest_pending"]["records"], 7);
        assert_eq!(info["backlog_over_10"], true);
        assert_eq!(info["pending_overdue"], false);
    }
    assert_eq!(output["attention"], true);
    for private in [
        "private-multipart-id",
        "credentials",
        "store.invalid",
        "absent-source",
    ] {
        assert!(!output.to_string().contains(private));
    }
}

#[test]
fn a_fresh_verification_can_cover_an_old_snapshot_despite_a_recent_local_copy() {
    let tmp = Temp::new();
    let mut cfg = queue(&tmp);
    cfg.full_interval_days = Some(1);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let now = now_ms().unwrap();
    insert(&c, Kind::Full, now - 6 * DAY, catalog::VERIFIED, Some(now));
    insert(&c, Kind::Full, now - 4 * DAY, catalog::VERIFIED, Some(now));
    insert(
        &c,
        Kind::Full,
        now - 3 * DAY,
        catalog::VERIFIED,
        Some(now - 1),
    );
    insert(&c, Kind::Full, now - 50, catalog::LOCAL, None);
    let output = report(&cfg, &key).unwrap();
    assert_eq!(output["full"]["last_verified_ms"], now);
    assert_eq!(output["full"]["last_local_ms"], now - 50);
    assert_eq!(output["full"]["last_verified_created_ms"], now - 4 * DAY);
    assert_eq!(output["overdue_full"], false);
    assert_eq!(output["overdue_remote_full"], true);
    assert_eq!(output["attention"], true);
}

#[test]
fn metering_only_watchdog_uses_drained_windows_even_on_an_empty_ledger() {
    let tmp = Temp::new();
    let mut cfg = queue(&tmp);
    cfg.daily_archive = true;
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let now = now_ms().unwrap();
    for (age, overdue) in [(3 * DAY, true), (DAY, false), (-DAY, true)] {
        c.db.execute("UPDATE scope SET archived_window=?", [now - age])
            .unwrap();
        let output = report(&cfg, &key).unwrap();
        assert_eq!(output["attention"], overdue);
        assert_eq!(output["overdue_metering"], overdue);
        assert_eq!(output["metering"]["last_local_ms"], Value::Null);
    }
}

#[test]
fn unobserved_schedules_are_distinct_from_overdue_work() {
    let tmp = Temp::new();
    let mut cfg = queue(&tmp);
    cfg.full_interval_days = Some(1);
    cfg.daily_archive = true;
    cfg.utc_minute = 1439;
    let key = SecretKey::generate().unwrap();
    let _c = Catalog::open(&cfg, &key).unwrap();
    let output = report(&cfg, &key).unwrap();
    assert_eq!(output["attention"], false);
    assert_eq!(output["overdue_full"], false);
    assert_eq!(output["overdue_metering"], false);
    for name in ["full", "metering"] {
        assert_eq!(output[name]["schedule_state"], "unobserved");
        assert_eq!(output[name]["oldest_pending"], Value::Null);
    }
}

#[test]
fn an_incomplete_first_metering_window_can_also_stop_making_progress() {
    let tmp = Temp::new();
    let mut cfg = queue(&tmp);
    cfg.s3 = None;
    cfg.daily_archive = true;
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let at = 1_796_083_200_000;
    insert(&c, Kind::Metering, at, catalog::LOCAL, None);
    let check = |window, now| stream(&c.db, &cfg, Kind::Metering, window, Some(now)).unwrap();
    assert_eq!(check(None, at).data["schedule_state"], "unobserved");
    assert!(!check(None, at + 2 * DAY).attention);
    assert!(check(None, at + 2 * DAY + 1).overdue);
    insert(&c, Kind::Metering, at + 3 * DAY, catalog::LOCAL, None);
    assert!(check(Some(at), at + 3 * DAY).overdue);
    assert!(!check(Some(at + 3 * DAY), at + 3 * DAY).attention);
}

#[test]
fn deadlines_are_strict_and_disabled_remote_queues_do_not_raise_alarms() {
    let tmp = Temp::new();
    let mut cfg = queue(&tmp);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let at = 1_796_083_200_000;
    insert(&c, Kind::Full, at, catalog::COMPLETING, None);
    for _ in 1..10 {
        insert(&c, Kind::Full, at, catalog::LOCAL, None);
    }
    let check = |now| stream(&c.db, &cfg, Kind::Full, None, now).unwrap();
    let fresh = check(Some(at + DAY));
    assert_eq!(fresh.data["oldest_pending"]["phase"], "completing");
    assert_eq!(fresh.data["backlog_over_10"], false);
    assert_eq!(fresh.data["pending_overdue"], false);
    assert!(!fresh.attention);
    for now in [Some(at + DAY + 1), Some(at - 1), None] {
        let old = check(now);
        assert!(old.attention);
        assert_eq!(old.data["pending_overdue"], true);
        assert!(!old.overdue_remote);
    }
    insert(&c, Kind::Full, at, catalog::LOCAL, None);
    assert!(check(Some(at)).attention);
    drop(c);
    cfg.s3 = None;
    let local = report(&cfg, &key).unwrap();
    assert_eq!(local["attention"], false);
    assert_eq!(local["full"]["schedule_state"], "disabled");
    assert_eq!(local["full"]["backlog_over_10"], true);
    assert_eq!(local["full"]["pending_overdue"], false);
}

#[test]
fn a_first_upload_has_grace_and_only_verified_batches_count_after_readback() {
    let tmp = Temp::new();
    let mut cfg = queue(&tmp);
    cfg.full_interval_days = Some(7);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let at = 1_796_083_200_000;
    let batch = insert(&c, Kind::Full, at, catalog::UPLOADED, None);
    let check = |now| stream(&c.db, &cfg, Kind::Full, None, Some(now)).unwrap();
    let fresh = check(at);
    assert!(!fresh.attention);
    assert_eq!(fresh.data["oldest_pending"]["phase"], "uploaded");
    assert_eq!(fresh.data["last_verified_created_ms"], Value::Null);
    assert!(!check(at + 8 * DAY).overdue_remote);
    assert!(check(at + 8 * DAY + 1).overdue_remote);
    c.db.execute(
        "UPDATE jobs SET phase=5,verified_ms=? WHERE id=?",
        params![at + 1000, batch.id.as_bytes()],
    )
    .unwrap();
    let finished = check(at + 1000);
    assert_eq!(finished.data["last_verified_created_ms"], at);
    assert_eq!(finished.data["oldest_pending"], Value::Null);
    assert_eq!(finished.data["verified_records"], 7);
    assert!(!finished.attention);
}

#[test]
fn blocked_head_needs_attention_even_if_worker_stops_before_reporting_failure() {
    let tmp = Temp::new();
    let cfg = queue(&tmp);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let batch = insert(&c, Kind::Full, now_ms().unwrap(), catalog::COMPLETING, None);
    c.db.execute(
        "INSERT INTO transfer_recovery(job,retries,blocked) VALUES(?,1,1)",
        [batch.id.as_bytes()],
    )
    .unwrap();
    let result = report(&cfg, &key).unwrap();
    let head = &result["full"]["oldest_pending"];
    assert_eq!(head["batch"], json!(batch));
    assert_eq!(head["repair_blocked"], true);
    assert_eq!(head["repair_attempts"], 1);
    assert_eq!(result["attention"], true);
    c.db.execute_batch("DROP TABLE transfer_recovery").unwrap();
    let old = report(&cfg, &key).unwrap();
    assert_eq!(old["full"]["oldest_pending"]["repair_attempts"], 0);
    assert_eq!(old["attention"], false);
    assert!(
        !c.db
            .prepare("SELECT 1 FROM sqlite_schema WHERE name='transfer_recovery'")
            .unwrap()
            .exists([])
            .unwrap()
    );
}
