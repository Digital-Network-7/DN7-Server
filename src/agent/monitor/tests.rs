mod time;
use super::*;
use dn7_protocol::agent::v1::Heartbeat;
use history::Period;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const NOW: i64 = 1_900_000_000;
const ID: &str = "7bb9f7c1-6032-4947-9ed7-000000000011";

fn database() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE agent_bindings(agent_id TEXT PRIMARY KEY,revoked_at INTEGER) STRICT;").unwrap();
    db.execute("INSERT INTO agent_bindings(agent_id) VALUES(?)", [ID])
        .unwrap();
    db.execute_batch(include_str!(
        "../../../migrations/0022_agent_monitoring.sql"
    ))
    .unwrap();
    db.execute_batch(include_str!(
        "../../../migrations/0027_monitor_retention.sql"
    ))
    .unwrap();
    db
}

// Advance both clocks in short steps for ordinary retention and alert tests.
struct Timeline {
    clock: Clock,
    start: Instant,
    wall: i64,
}

impl Timeline {
    fn new(tx: &Transaction<'_>) -> Self {
        let start = Instant::now();
        let mut clock = Clock::default();
        clock.start(tx, NOW, start).unwrap();
        Self {
            clock,
            start,
            wall: NOW,
        }
    }
    fn advance(&mut self, tx: &Transaction<'_>, until: i64) -> Result<()> {
        assert!(until >= self.wall);
        while self.wall < until {
            self.wall = (self.wall + 60).min(until);
            let mono = self.start + Duration::from_secs((self.wall - NOW) as u64);
            self.clock.tick(tx, self.wall, mono)?;
        }
        Ok(())
    }
}

fn policy() -> Policy {
    Policy {
        enabled: true,
        ..Default::default()
    }
}

fn sample(seq: u64, cpu: Option<u16>, received: u64) -> Heartbeat {
    let mut v: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/",
        env!("DN7_VERIFIED_CORE"),
        "/contracts/agent/v1/fixtures/valid/control-request.metrics.json"
    )))
    .unwrap();
    let p = &mut v["payload"];
    p["seq"] = json!(seq.to_string());
    let m = &mut p["metrics"];
    if let Some(cpu) = cpu {
        m["cpu_busy_bp"] = json!(cpu);
    } else {
        m.as_object_mut().unwrap().remove("cpu_busy_bp");
    }
    m["network"]["received_bytes"] = json!(received.to_string());
    m["network"]["receive_bps"] = json!(u64::MAX.to_string());
    serde_json::from_value(p.take()).unwrap()
}

fn state(tx: &Transaction<'_>, t: i64) -> Value {
    alerts::list(tx, ID, NOW + t, None).unwrap()
}

#[test]
fn consent_versions_clock_and_bursts_guard_history() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    let mut r = Recorder::default();
    r.accept(&tx, NOW, sample(1, None, 0)).unwrap();
    assert!(settings(&tx, ID).unwrap().is_none());
    for invalid in [0, 101, 255] {
        assert!(matches!(
            configure(
                &tx,
                ID,
                1,
                Policy {
                    memory_percent: invalid,
                    ..policy()
                },
                NOW
            ),
            Err(Error::InvalidInput)
        ));
    }
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    assert!(matches!(
        configure(&tx, ID, 1, policy(), NOW),
        Err(Error::VersionConflict)
    ));
    configure(&tx, ID, 2, policy(), NOW + 1).unwrap();
    assert_eq!(settings(&tx, ID).unwrap().unwrap().revision, 2);
    for (n, at) in [0, 19, -1, 20].into_iter().enumerate() {
        r.accept(&tx, NOW + at, sample(n as u64 + 2, None, 0))
            .unwrap();
    }
    assert!(matches!(
        configure(&tx, ID, 2, Policy::default(), NOW + 19),
        Err(Error::BrowserClockBehind)
    ));
    configure(&tx, ID, 2, Policy::default(), NOW + 21).unwrap();
    r.accept(&tx, NOW + 45, sample(6, Some(10000), 500))
        .unwrap();
    time.advance(&tx, NOW + 200).unwrap();
    let h = history::read(&tx, ID, NOW + 45, Period::Hour).unwrap();
    let last = &h["points"][59];
    assert_eq!(last["samples"], 2);
    assert!(last["cpu_bp"].is_null());
    assert_eq!(last["disk_bp"], 7000);
    assert_eq!(last["receive_bps"], u64::MAX.to_string());
    assert_eq!(
        h["traffic"],
        json!({"seconds":0,"received":null,"sent":null})
    );
    assert_eq!(state(&tx, 200)["active"], json!([]));
}

#[test]
fn confirmed_intervals_do_not_span_resets_rate_gaps_sessions_or_revision_changes() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    let mut r = Recorder::default();
    for (n, (seq, rx)) in [
        (1, 0),
        (2, u64::MAX),
        (3, 0),
        (4, u64::MAX),
        (6, 11),
        (7, 22),
        (8, 30),
        (9, 50),
        (10, 70),
    ]
    .into_iter()
    .enumerate()
    {
        let mut ping = sample(seq, Some(0), rx);
        let at = NOW + 30 * n as i64;
        if seq == 7 {
            ping.metrics.as_mut().unwrap().network.receive_bps = None;
        }
        if seq == 8 {
            r = Recorder::default();
        }
        if seq == 9 {
            configure(
                &tx,
                ID,
                2,
                Policy {
                    cpu_percent: 95,
                    ..policy()
                },
                at,
            )
            .unwrap();
        }
        r.accept(&tx, at, ping).unwrap();
    }
    let end = NOW + 240;
    for (period, count, width) in [
        (Period::Hour, 60, 60),
        (Period::Day, 96, 900),
        (Period::Week, 168, 3600),
    ] {
        let h = history::read(&tx, ID, end, period).unwrap();
        assert_eq!(h["points"].as_array().unwrap().len(), count);
        assert_eq!(h["step"], width);
        assert_eq!(h["start"], end + 1 - width * (count as i64));
        assert!(h["points"][0].is_null());
        assert_eq!(h["points"][count - 1]["cpu_bp"], 0);
        assert_eq!(
            h["traffic"],
            json!({"seconds":90,"received":(2*u128::from(u64::MAX)+20).to_string(),"sent":"0"})
        );
    }
    let h = history::read(&tx, ID, NOW + 3600, Period::Hour).unwrap();
    assert_eq!(
        h["traffic"]["seconds"], 60,
        "exclude the interval straddling a boundary"
    );
    assert_eq!(
        history::read(&tx, "other", end, Period::Hour).unwrap()["points"],
        json!(vec![Value::Null; 60])
    );
}

#[test]
fn three_high_two_healthy_with_holes_and_threshold_changes() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    let mut r = Recorder::default();
    let high = Some(9000);
    let low = Some(8999);
    for (n, cpu) in [
        high, high, None, high, high, high, high, low, None, low, low, high, high, high,
    ]
    .into_iter()
    .enumerate()
    {
        let t = n as i64 * 30;
        r.accept(&tx, NOW + t, sample(n as u64 + 1, cpu, 123))
            .unwrap();
        let a = state(&tx, t);
        assert_eq!(
            a["active"].as_array().unwrap().len(),
            usize::from((5..10).contains(&n) || n == 13)
        );
        if n == 6 {
            assert_eq!(a["active"][0]["started_at"], NOW + 150);
            assert_eq!(a["active"][0]["threshold_percent"], 90);
            assert_eq!(a["active"][0]["observed_bp"], 9000);
        }
        if n == 10 {
            assert_eq!(a["recent"][0]["outcome"], "recovered");
            assert_eq!(a["recent"][0]["ended_at"], NOW + 300);
        }
    }
    configure(
        &tx,
        ID,
        2,
        Policy {
            cpu_percent: 95,
            ..policy()
        },
        NOW + 391,
    )
    .unwrap();
    assert_eq!(state(&tx, 391)["recent"][0]["outcome"], "rules_changed");
    for n in 14..17 {
        r.accept(&tx, NOW + n * 30, sample(n as u64 + 1, Some(9999), 0))
            .unwrap();
        assert_eq!(
            state(&tx, n * 30)["active"].as_array().unwrap().len(),
            usize::from(n == 16)
        );
    }
    configure(&tx, ID, 3, Policy::default(), NOW + 481).unwrap();
    assert_eq!(state(&tx, 481)["recent"][0]["outcome"], "disabled");
}

#[test]
fn missing_metrics_offline_recovery_and_retirement_have_distinct_outcomes() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    let mut r = Recorder::default();
    let mut ping = sample(1, None, 0);
    ping.metrics = None;
    r.accept(&tx, NOW + 30, ping).unwrap();
    time.advance(&tx, NOW + 89).unwrap();
    assert_eq!(state(&tx, 89)["active"], json!([]));
    time.advance(&tx, NOW + 90).unwrap();
    assert_eq!(state(&tx, 90)["active"][0]["kind"], "no_data");
    time.advance(&tx, NOW + 120).unwrap();
    time.advance(&tx, NOW + 130).unwrap();
    let a = state(&tx, 130);
    assert_eq!(a["recent"][0]["outcome"], "offline");
    assert_eq!(a["active"].as_array().unwrap().len(), 1);
    assert_eq!(a["active"][0]["started_at"], NOW + 120);
    r.accept(&tx, NOW + 140, ping).unwrap();
    assert_eq!(state(&tx, 140)["recent"][0]["outcome"], "recovered");
    assert_eq!(
        settings(&tx, ID).unwrap().unwrap().sample_due,
        Some(NOW + 230)
    );
    r.accept(&tx, NOW + 190, ping).unwrap();
    time.advance(&tx, NOW + 231).unwrap();
    r.accept(&tx, NOW + 240, sample(4, None, 0)).unwrap();
    let a = state(&tx, 240);
    assert_eq!(a["recent"][0]["kind"], "no_data");
    assert_eq!(a["recent"][0]["outcome"], "recovered");
    time.advance(&tx, NOW + 400).unwrap();
    tx.execute(
        "UPDATE agent_bindings SET revoked_at=? WHERE agent_id=?",
        params![NOW + 401, ID],
    )
    .unwrap();
    assert!(!settings(&tx, ID).unwrap().unwrap().policy.enabled);
    assert_eq!(state(&tx, 401)["recent"][0]["outcome"], "revoked");
    time.advance(&tx, NOW + RETENTION + 402).unwrap();
    assert_eq!(state(&tx, RETENTION + 402)["recent"], json!([]));
    // Physical deletion also requires the independent checkpoint margin.
    time.advance(&tx, NOW + RETENTION + 402 + 120).unwrap();
    for table in ["agent_alerts", "agent_observations"] {
        let rows: i64 = tx
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }
}

#[test]
fn paginated_alerts_preserve_active_episodes_and_hide_expired_rows_before_cleanup() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    for i in 0..24 {
        let start = NOW + i * 120;
        time.advance(&tx, start + 90).unwrap();
        if i != 23 {
            Recorder::default()
                .accept(&tx, start + 120, sample(1, None, 0))
                .unwrap();
        }
    }
    let now = NOW + 23 * 120 + 90;
    let first = alerts::list(&tx, ID, now, None).unwrap();
    assert_eq!(first["active"][0]["kind"], "offline");
    assert_eq!(first["recent"].as_array().unwrap().len(), 20);
    let cursor = first["next"].as_str().unwrap().parse().unwrap();
    let next = alerts::list(&tx, ID, now, Some(cursor)).unwrap();
    assert_eq!(first["active"], next["active"]);
    assert_eq!(next["recent"].as_array().unwrap().len(), 3);
    assert!(next["next"].is_null());
    let later = alerts::list(&tx, ID, now + RETENTION, None).unwrap();
    assert_eq!(later["recent"], json!([]));
    assert_eq!(later["active"], first["active"]);
}

#[test]
fn deadline_survives_clock_regression_between_sessions() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    time.advance(&tx, NOW + 100).unwrap();
    let mut r = Recorder::default();
    r.accept(&tx, NOW + 80, sample(1, Some(9000), 20)).unwrap();
    assert!(matches!(
        configure(&tx, ID, 2, Policy::default(), NOW + 85),
        Err(Error::BrowserClockBehind)
    ));
    assert!(settings(&tx, ID).unwrap().unwrap().last_sample.is_none());
    assert_eq!(state(&tx, 100)["active"][0]["kind"], "offline");
    r.accept(&tx, NOW + 101, sample(2, Some(9300), 100))
        .unwrap();
    assert_eq!(state(&tx, 101)["recent"][0]["ended_at"], NOW + 101);
}

#[test]
fn all_resource_limits_are_independent_and_a_long_gap_breaks_confirmation() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    configure(
        &tx,
        ID,
        1,
        Policy {
            memory_percent: 50,
            disk_percent: 70,
            ..policy()
        },
        NOW,
    )
    .unwrap();
    let mut r = Recorder::default();
    for (n, offset) in [0, 30, 91, 121, 151].into_iter().enumerate() {
        r.accept(&tx, NOW + offset, sample(n as u64 + 1, None, 21))
            .unwrap();
        if n < 4 {
            assert_eq!(state(&tx, offset)["active"], json!([]));
        }
    }
    let a = state(&tx, 151);
    let mut kinds = a["active"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["kind"].as_str().unwrap())
        .collect::<Vec<_>>();
    kinds.sort();
    assert_eq!(kinds, ["disk", "memory"]);
    for i in 6..=7 {
        let mut ping = sample(i, None, 80);
        let mem = &mut ping.metrics.as_mut().unwrap().memory;
        mem.available_bytes = mem.total_bytes;
        r.accept(&tx, NOW + 30 * i as i64, ping).unwrap();
    }
    let a = state(&tx, 210);
    assert_eq!(a["active"][0]["kind"], "disk");
    assert_eq!(a["recent"][0]["kind"], "memory");
}

#[test]
fn episode_cursors_are_installation_local_and_are_not_reused_after_pruning() {
    let mut db = database();
    db.execute("INSERT INTO agent_bindings(agent_id) VALUES('another')", [])
        .unwrap();
    let tx = db.transaction().unwrap();
    let mut time = Timeline::new(&tx);
    for id in [ID, "another"] {
        configure(&tx, id, 1, policy(), NOW).unwrap();
    }
    time.advance(&tx, NOW + GRACE).unwrap();
    for id in [ID, "another"] {
        let a = alerts::list(&tx, id, NOW + GRACE, None).unwrap();
        assert_eq!(a["active"][0]["id"], "1");
        configure(&tx, id, 2, Policy::default(), NOW + GRACE + 1).unwrap();
    }
    let next = NOW + RETENTION + GRACE + 2 + 120;
    time.advance(&tx, next).unwrap();
    configure(&tx, ID, 3, policy(), next).unwrap();
    time.advance(&tx, next + GRACE).unwrap();
    assert_eq!(
        alerts::list(&tx, ID, next + GRACE, None).unwrap()["active"][0]["id"],
        "2"
    );
    assert_eq!(
        alerts::list(&tx, "another", next + GRACE, None).unwrap()["recent"],
        json!([])
    );
}

#[test]
fn stopped_policy_rejects_silent_threshold_changes_but_repeated_stop_is_safe() {
    let mut db = database();
    let tx = db.transaction().unwrap();
    let stopped = Policy::default();
    configure(&tx, ID, 1, stopped, NOW).unwrap();
    assert!(settings(&tx, ID).unwrap().is_none());
    let changed = Policy {
        cpu_percent: 60,
        ..stopped
    };
    assert!(matches!(
        configure(&tx, ID, 1, changed, NOW),
        Err(Error::OperationConflict)
    ));
    configure(&tx, ID, 1, policy(), NOW).unwrap();
    configure(&tx, ID, 2, stopped, NOW + 1).unwrap();
    configure(&tx, ID, 3, stopped, NOW + 2).unwrap();
    assert!(matches!(
        configure(&tx, ID, 3, changed, NOW + 2),
        Err(Error::OperationConflict)
    ));
    let current = settings(&tx, ID).unwrap().unwrap();
    assert!(current.policy == stopped);
    assert_eq!(current.revision, 3);
}
