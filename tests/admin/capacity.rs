//! The operator API must never expose a cached permission or force a new
//! Relay identity merely because Server restarted.
use super::*;
use crate::{metering::Meter, terminal::Relay};
use dn7_server::{ControlDirectories, control_plane_with_options};
use std::time::{SystemTime, UNIX_EPOCH};

const PATH: &str = "node-budget";
const SNAP: &str = "node-budget/snapshot";
const MODE: &str = "node-budget/mode";

fn put(operator: &Operator, path: &str, version: u64, key: Uuid) -> Builder {
    operator
        .change(path, version)
        .header("Idempotency-Key", key.to_string())
}
fn command(mode: &str) -> Value {
    json!({"mode":mode,"reason":"review","confirm":true})
}
fn sample() -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    json!({"snapshot":{"period_start_ms":now-5000,"period_end_ms":now+600_000,
        "observed_at_ms":now,"covered_until_ms":now-1000,
        "confirmed_bytes":"790000000000","unreported_upper_bytes":"0","outstanding_bytes":"0"},
        "confirm":true,"reason":"security"})
}

struct Rig {
    data: Data,
    relay: Relay,
    meter: Meter,
    policy: Data,
}

impl Rig {
    async fn new() -> Self {
        let data = Data::new();
        provision(&data, "lead", "administrator").await;
        provision(&data, "watch", "observer").await;
        let app = data.router();
        let (_, binding) = crate::transport::asset(&app, "127.0.0.1").await;
        drop(app);
        let relay = Relay::new(binding);
        let config: Value =
            serde_json::from_slice(&fs::read(relay.dir.0.join("relay.json")).unwrap()).unwrap();
        let meter = Meter::new(&data, &config);
        let policy = Data::new();
        fs::DirBuilder::new().mode(0o700).create(&policy.0).unwrap();
        let spec = json!({"relay_id":config["relay_id"],"limit_bytes":"800000000000",
            "safety_bytes":"3000000000","min_admission_bytes":"1000000000",
            "sample_ttl_secs":120,"drain_seconds":45,"max_billed_bps":60_000_000});
        fs::write(policy.0.join("node-budget.json"), spec.to_string()).unwrap();
        Self {
            data,
            relay,
            meter,
            policy,
        }
    }
    fn options(&self) -> ControlDirectories<'_> {
        ControlDirectories {
            relay: Some(&self.relay.dir.0),
            metering: Some(&self.meter.dir.0),
            node_budget: Some(&self.policy.0),
            ..Default::default()
        }
    }
    async fn start(&self) -> (dn7_server::Controller, Router, Operator) {
        let (_app, controller) = control_plane_with_options(&self.data.0, ORIGIN, self.options())
            .await
            .unwrap();
        let admin = management(&controller).await;
        let lead = Operator::login(&admin, "lead").await;
        (controller, admin, lead)
    }
}

#[tokio::test]
async fn disabled_budget_is_inert_and_roles_are_separate_from_accounts() {
    let (_data, app, admin, _controller, lead) = setup(&[
        ("help", "support"),
        ("watch", "observer"),
        ("check", "auditor"),
    ])
    .await;
    empty(&app, admin_req("GET", PATH), 403)
        .await
        .error("origin_denied");
    for name in ["help", "check", "watch"] {
        let operator = Operator::login(&admin, name).await;
        let code = if name == "watch" { 200 } else { 403 };
        empty(&admin, operator.req("GET", PATH), code).await;
        json_req(
            &admin,
            put(&operator, MODE, 1, Uuid::new_v4()),
            command("stop"),
            403,
        )
        .await;
    }
    assert_eq!(
        empty(&admin, lead.req("GET", PATH), 200).await.value,
        json!({"enabled":false})
    );
    json_req(
        &admin,
        put(&lead, MODE, 1, Uuid::new_v4()),
        command("stop"),
        409,
    )
    .await
    .error("operation_conflict");
}

#[tokio::test]
async fn snapshot_or_mode_requires_csrf_exact_revision_confirmation_and_closed_shape() {
    let rig = Rig::new().await;
    let (_controller, admin, lead) = rig.start().await;
    let watch = Operator::login(&admin, "watch").await;
    let initial = empty(&admin, watch.req("GET", PATH), 200).await.value;
    assert_eq!(initial["mode"], "locked");
    assert!(initial["snapshot"].is_null());
    let key = Uuid::new_v4();
    json_req(&admin, put(&watch, SNAP, 1, key), sample(), 403).await;
    json_req(
        &admin,
        lead.req("PUT", SNAP)
            .header("Idempotency-Key", key.to_string()),
        sample(),
        428,
    )
    .await;
    json_req(&admin, lead.change(SNAP, 1), sample(), 400).await;
    json_req(
        &admin,
        put(&lead, SNAP, 1, key).header("Idempotency-Key", key.to_string()),
        sample(),
        400,
    )
    .await;
    json_req(
        &admin,
        admin_req("PUT", MODE)
            .header(header::COOKIE, &lead.cookie)
            .header(header::IF_MATCH, "\"1\"")
            .header("Idempotency-Key", key.to_string()),
        command("stop"),
        403,
    )
    .await;
    for bad in [json!(false), json!("yes")] {
        let mut value = sample();
        value["confirm"] = bad;
        json_req(&admin, put(&lead, SNAP, 1, key), value, 400).await;
    }
    for bad in [
        json!(1),
        json!("02"),
        json!("18446744073709551616"),
        json!(-1),
    ] {
        let mut value = sample();
        value["snapshot"]["confirmed_bytes"] = bad;
        json_req(&admin, put(&lead, SNAP, 1, key), value, 400).await;
    }
    let mut bad = sample();
    bad["snapshot"]["unexpected"] = json!("denied");
    json_req(&admin, put(&lead, SNAP, 1, key), bad, 400).await;
    json_req(
        &admin,
        put(&lead, SNAP, 1, key),
        json!({"snapshot":[1,2,1,1,"0","0","0"],"reason":"review","confirm":true}),
        400,
    )
    .await;
    json_req(&admin, put(&lead, MODE, 1, key), command("open"), 400).await;
    let disguised = json!({"mode":{"stop":null},"confirm":true,"reason":"security"});
    json_req(&admin, put(&lead, MODE, 1, key), disguised, 400).await;
    json_req(&admin, put(&lead, MODE, 1, key), command("resume"), 409).await;
    assert_eq!(
        empty(&admin, lead.req("GET", PATH), 200).await.value,
        initial
    );
}

#[tokio::test]
async fn concurrent_modes_retry_and_recovery_publish_only_the_committed_head() {
    let rig = Rig::new().await;
    {
        let (_controller, admin, lead) = rig.start().await;
        let input = sample();
        let id = Uuid::new_v4();
        let accepted = json_req(&admin, put(&lead, SNAP, 1, id), input.clone(), 200)
            .await
            .value;
        assert_eq!(accepted["version"], 2);
        assert_eq!(accepted["resume_allowed"], true);
        assert_eq!(accepted["remaining_bytes"], "7000000000");
        let resume_key = Uuid::new_v4();
        let restored = json_req(
            &admin,
            put(&lead, MODE, 2, resume_key),
            command("resume"),
            200,
        )
        .await
        .value;
        assert_eq!(restored["mode"], "open");
        assert_eq!(restored["version"], 3);
        json_req(
            &admin,
            put(&lead, MODE, 2, resume_key),
            command("stop"),
            409,
        )
        .await
        .error("operation_conflict");
        let request = || {
            put(&lead, MODE, 3, Uuid::new_v4())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(command("drain").to_string()))
                .unwrap()
        };
        let (first, second) = tokio::join!(
            admin.clone().oneshot(request()),
            admin.clone().oneshot(request())
        );
        let mut codes = [
            first.unwrap().status().as_u16(),
            second.unwrap().status().as_u16(),
        ];
        codes.sort();
        assert_eq!(codes, [200, 412]);
        let stopped = json_req(
            &admin,
            put(&lead, MODE, 4, Uuid::new_v4()),
            command("stop"),
            200,
        )
        .await
        .value;
        assert_eq!(stopped["mode"], "locked");
        assert_eq!(stopped["version"], 5);
        let retry = json_req(&admin, put(&lead, SNAP, 1, id), input, 200)
            .await
            .value;
        assert_eq!(retry, stopped);
        assert_eq!(
            json_req(
                &admin,
                put(&lead, MODE, 2, resume_key),
                command("resume"),
                200
            )
            .await
            .value,
            stopped
        );
        let audit = empty(&admin, lead.req("GET", "audit"), 200).await.value;
        assert!(!audit.to_string().contains("790000000000"));
        assert!(!audit.to_string().contains(&id.to_string()));
        let rows = audit["items"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["action"] == "budget.stop"
            && r["previous"] == "drain"
            && r["current"] == "locked"));
        assert!(rows.iter().any(|r| r["action"] == "budget.replay"));
        assert!(
            rows.iter()
                .any(|r| r["action"] == "budget.drain" && r["outcome"] == "conflict")
        );
        let entries: i64 = rig
            .data
            .db()
            .query_row("SELECT COUNT(*) FROM node_budget_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(entries, 5);
    }
    let mut dirs = rig.options();
    dirs.node_budget = None;
    assert!(
        control_plane_with_options(&rig.data.0, ORIGIN, dirs)
            .await
            .is_err()
    );
    let (_controller, admin, lead) = rig.start().await;
    let latest = empty(&admin, lead.req("GET", PATH), 200).await.value;
    assert_eq!(latest["mode"], "locked");
    assert_eq!(latest["reason"], "startup");
    assert_eq!(latest["version"], 6);
    assert_eq!(latest["resume_allowed"], false);
    assert_eq!(latest["snapshot"]["confirmed_bytes"], "790000000000");
}

#[tokio::test]
async fn rejected_audit_rolls_back_resume_and_does_not_consume_the_operator_retry_key() {
    let rig = Rig::new().await;
    let (_controller, admin, lead) = rig.start().await;
    let observed = json_req(&admin, put(&lead, SNAP, 1, Uuid::new_v4()), sample(), 200)
        .await
        .value;
    assert_eq!(observed["resume_allowed"], true);
    let key = Uuid::new_v4();
    let db = rig.data.db();
    db.execute_batch(
        "CREATE TRIGGER fail_budget_audit BEFORE INSERT ON admin_events
       WHEN NEW.action='budget.resume' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;",
    )
    .unwrap();
    json_req(&admin, put(&lead, MODE, 2, key), command("resume"), 503)
        .await
        .error("unavailable");
    assert_eq!(
        empty(&admin, lead.req("GET", PATH), 200).await.value,
        observed
    );
    let count: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM node_budget_events WHERE trigger='resume'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    db.execute_batch("DROP TRIGGER fail_budget_audit;").unwrap();
    let committed = json_req(&admin, put(&lead, MODE, 2, key), command("resume"), 200)
        .await
        .value;
    assert_eq!(committed["mode"], "open");
    assert_eq!(committed["version"], 3);
    for mutation in [
        "UPDATE node_budget_events SET trigger='stop' WHERE revision=3",
        "DELETE FROM node_budget_events WHERE revision=3",
    ] {
        assert!(db.execute(mutation, []).is_err());
    }
    assert_eq!(
        empty(&admin, lead.req("GET", PATH), 200).await.value,
        committed
    );
}
