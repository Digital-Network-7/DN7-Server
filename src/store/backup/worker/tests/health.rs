use super::*;

#[test]
fn recovery_cleanup_never_clears_a_failed_manual_snapshot() {
    let tmp = Temp::new();
    let (dir, writer) = tmp.database();
    let mut cfg = tmp.config(dir);
    cfg.s3 = None;
    cfg.daily_archive = false;
    cfg.full_interval_days = None;
    cfg.max_mib = 1;
    let key = SecretKey::generate().unwrap();
    writer
        .execute(
            "INSERT INTO auth_attempts VALUES(randomblob(1100000),1,1)",
            [],
        )
        .unwrap();
    {
        let c = Catalog::open(&cfg, &key).unwrap();
        assert_eq!(cycle(&c, "snapshot", T), Err(Error::Limit));
        assert!(c.pending(None, true).unwrap().is_some());
    }
    {
        let c = Catalog::open(&cfg, &key).unwrap();
        for at in [T + 1, T + DAY] {
            assert_eq!(cycle(&c, "run", at).unwrap()["captured"], json!([]));
            assert!(c.pending(None, true).unwrap().is_none());
            let report = status::report(&cfg, &key).unwrap();
            assert_eq!(report["full"]["last_local_ms"], Value::Null);
            assert_eq!(report["health"]["full"]["last_error"], "limit");
            assert_eq!(report["health"]["full"]["last_success_ms"], Value::Null);
            assert_eq!(report["attention"], true);
        }
    }
    cfg.max_mib = 64;
    let c = Catalog::open(&cfg, &key).unwrap();
    assert_eq!(
        cycle(&c, "snapshot", T + 2 * DAY).unwrap()["captured"][0]["kind"],
        "full"
    );
    let report = status::report(&cfg, &key).unwrap();
    assert_eq!(report["health"]["full"]["last_error"], Value::Null);
    assert_eq!(report["full"]["last_local_ms"], T + 2 * DAY);
}

#[test]
fn manual_export_does_not_mask_a_future_automatic_archive_window() {
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let mut cfg = tmp.config(dir);
    cfg.s3 = None;
    cfg.full_interval_days = None;
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let future = T + 1000 * DAY;
    cycle(&c, "run", future).unwrap();
    assert_eq!(cycle(&c, "run", T), Err(Error::Clock));
    assert_eq!(
        cycle(&c, "archive", T + 1000).unwrap()["captured"],
        json!([])
    );
    let report = status::report(&cfg, &key).unwrap();
    assert_eq!(report["health"]["metering"]["last_error"], "clock");
    assert_eq!(report["attention"], true);
    assert_eq!(cycle(&c, "run", T + DAY), Err(Error::Clock));
    assert_eq!(
        c.db.query_row("SELECT archived_window FROM scope", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        boundary(&cfg, future).unwrap()
    );
}

#[test]
fn completed_remote_job_and_stream_health_are_one_transaction() {
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let full = local(&c, Kind::Full, T, true).unwrap().unwrap();
    c.mark(full.id, catalog::LOCAL, catalog::UPLOADED).unwrap();
    for task in ["send_metering", "send_full"] {
        health(&c.db, task, T, Some(Error::Transport)).unwrap();
    }
    c.db.execute_batch(
        "CREATE TEMP TRIGGER deny_health BEFORE UPDATE ON health
        BEGIN SELECT RAISE(ABORT,'injected storage error'); END;",
    )
    .unwrap();
    assert!(c.verified(full, T + 1).is_err());
    assert_eq!(
        c.pending(Some(Kind::Full), false).unwrap().unwrap().phase,
        catalog::UPLOADED
    );
    c.db.execute_batch("DROP TRIGGER deny_health").unwrap();
    c.verified(full, T + 2).unwrap();
    drop(c);
    let report = status::report(&cfg, &key).unwrap();
    assert_eq!(report["full"]["awaiting_remote"], 0);
    assert_eq!(report["full"]["last_verified_ms"], T + 2);
    assert_eq!(report["health"]["send_full"]["last_error"], Value::Null);
    assert_eq!(report["health"]["send_full"]["last_success_ms"], T + 2);
    assert_eq!(report["health"]["send_metering"]["last_error"], "transport");
    assert_eq!(report["attention"], true);
}
