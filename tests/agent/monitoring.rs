//! End-to-end consent through the owner API and the local mTLS Agent protocol.
use super::*;

fn path(binding: &Value) -> String {
    format!("agent/monitoring/{}", binding["agent_id"].as_str().unwrap())
}
fn policy(enabled: bool) -> Value {
    json!({"enabled":enabled,"cpu_percent":75,"memory_percent":80,"disk_percent":85,"confirm":true})
}
fn sample(control: &Value, seq: &str) -> Value {
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/",
        env!("DN7_VERIFIED_CORE"),
        "/contracts/agent/v1/fixtures/valid/control-request.metrics.json"
    )))
    .unwrap();
    json!({"control":control,"seq":seq,"metrics":fixture["payload"]["metrics"]})
}
async fn get(rig: &Rig, url: &str) -> Value {
    empty(&rig.app, rig.owner.request("GET", url), 200)
        .await
        .value
}
fn count(rig: &Rig) -> i64 {
    rig.data
        .db()
        .query_row("SELECT count(*) FROM agent_observations", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn monitoring_requires_both_consents_valid_revision_and_current_ownership() {
    let rig = Rig::new().await;
    let other = register(&rig.app, "different@example.invalid").await;
    let binding = rig.bind(0, None).await;
    let url = path(&binding);
    let initial = get(&rig, &url).await;
    assert_eq!(initial["policy"]["enabled"], false);
    assert_eq!(initial["online"], false);
    assert_eq!(initial["revision"], 1);
    assert_eq!(initial["history"]["points"], json!(vec![Value::Null; 60]));
    empty(&rig.app, request("GET", &url), 401).await;
    empty(&rig.app, other.request("GET", &url), 404).await;
    json_req(&rig.app, other.change("PUT", &url, 1), policy(true), 404).await;
    json_req(&rig.app, rig.owner.request("PUT", &url), policy(true), 428).await;
    json_req(
        &rig.app,
        request("PUT", &url)
            .header(header::COOKIE, &rig.owner.cookie)
            .header(header::IF_MATCH, "\"1\""),
        policy(true),
        403,
    )
    .await;
    json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 1),
        policy(true),
        409,
    )
    .await;
    let (mut bare, _) = rig.connect(0, &binding, false).await;
    assert_eq!(get(&rig, &url).await["capable"], false);
    json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 1),
        policy(true),
        409,
    )
    .await;
    let (_current, _) = rig.connect(0, &binding, true).await;
    closed(&mut bare).await;
    for (key, val) in [
        ("confirm", json!(false)),
        ("cpu_percent", json!(0)),
        ("disk_percent", json!(101)),
        ("memory_percent", json!("88")),
        ("owner_id", json!("owner")),
    ] {
        let mut body = policy(true);
        body[key] = val;
        json_req(&rig.app, rig.owner.change("PUT", &url, 1), body, 400).await;
    }
    for query in [
        "period=month",
        "period=hour&period=week",
        "before=0",
        "before=01",
        "before=-1",
        "unknown=1",
    ] {
        empty(
            &rig.app,
            rig.owner.request("GET", &format!("{url}?{query}")),
            400,
        )
        .await;
    }
    json_req(
        &rig.app,
        rig.owner.change("PUT", &format!("{url}?period=week"), 1),
        policy(true),
        400,
    )
    .await;
    let updated = json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 1),
        policy(true),
        200,
    )
    .await
    .value;
    assert_eq!(updated["revision"], 2);
    assert_eq!(updated["capable"], true);
    assert_eq!(updated["policy"]["disk_percent"], 85);
    json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 1),
        policy(false),
        412,
    )
    .await;
    assert_eq!(get(&rig, &url).await["policy"]["enabled"], true);
    assert_eq!(
        get(&rig, &format!("{url}?period=week&before=25")).await["history"]["points"]
            .as_array()
            .unwrap()
            .len(),
        168
    );
    let off = json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 2),
        policy(false),
        200,
    )
    .await
    .value;
    assert_eq!(off["revision"], 3);
    assert_eq!(off["policy"]["enabled"], false);
    json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 3),
        policy(false),
        200,
    )
    .await;
    let mut altered = policy(false);
    altered["cpu_percent"] = json!(42);
    json_req(&rig.app, rig.owner.change("PUT", &url, 3), altered, 409).await;
    let saved = get(&rig, &url).await;
    assert_eq!(saved["revision"], 3);
    assert_eq!(saved["policy"]["cpu_percent"], 75);
}

#[tokio::test]
async fn monitoring_records_only_fresh_authorized_pings_and_never_follows_replacement() {
    let mut rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let url = path(&binding);
    let (mut peer, control) = rig.connect(0, &binding, true).await;
    assert_eq!(
        rpc(&mut peer, "agent.heartbeat", sample(&control, "1")).await["type"],
        "agent.received"
    );
    assert_eq!(count(&rig), 0);
    json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 1),
        policy(true),
        200,
    )
    .await;
    assert_eq!(
        rpc(&mut peer, "agent.heartbeat", sample(&control, "1")).await["payload"]["code"],
        "conflict"
    );
    assert_eq!(count(&rig), 0);
    assert_eq!(
        rpc(&mut peer, "agent.heartbeat", sample(&control, "2")).await["type"],
        "agent.received"
    );
    assert_eq!(count(&rig), 1);
    let v = get(&rig, &format!("{url}?period=day")).await;
    assert_eq!(v["agent_id"], binding["agent_id"]);
    assert_eq!(v["device_id"], binding["device_id"]);
    assert_eq!(v["history"]["points"][95]["cpu_bp"], 625);
    assert_eq!(v["history"]["points"][95]["receive_bps"], "704");
    assert_eq!(v["history"]["traffic"]["received"], Value::Null);
    assert!(v["last_sample_at"].is_number());
    assert_eq!(v["last_heartbeat_at"], v["last_sample_at"]);
    rig.restart(true).await;
    closed(&mut peer).await;
    let saved = get(&rig, &url).await;
    assert_eq!(saved["online"], false);
    assert_eq!(saved["last_sample_at"], v["last_sample_at"]);
    assert_eq!(saved["history"]["points"][59]["cpu_bp"], 625);
    let replacement = rig.bind(1, Some(&binding)).await;
    assert_eq!(replacement["device_id"], binding["device_id"]);
    empty(&rig.app, rig.owner.request("GET", &url), 404).await;
    json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 2),
        policy(true),
        404,
    )
    .await;
    let fresh = get(&rig, &path(&replacement)).await;
    assert_eq!(fresh["policy"]["enabled"], false);
    assert_eq!(fresh["history"]["points"], json!(vec![Value::Null; 60]));
    assert!(fresh["last_sample_at"].is_null());
}

#[tokio::test]
async fn clients_receive_independent_network_rates_and_conservative_live_percentages() {
    // Two independent devices in the same list. A type error in either sample
    // would otherwise hide both devices from a strict client.
    let rig = Rig::new().await;
    let mut peers = Vec::new();
    let mut reports = Vec::new();
    for (index, missing) in ["receive_bps", "send_bps"].into_iter().enumerate() {
        let binding = rig.bind(index, None).await;
        let url = path(&binding);
        let (mut peer, control) = rig.connect(index, &binding, true).await;
        json_req(
            &rig.app,
            rig.owner.change("PUT", &url, 1),
            policy(true),
            200,
        )
        .await;
        let mut ping = sample(&control, "1");
        ping["metrics"]["network"]
            .as_object_mut()
            .unwrap()
            .remove(missing)
            .unwrap();
        ping["metrics"]["memory"] = json!({"total_bytes":"100000","available_bytes":"20001"});
        assert_eq!(
            rpc(&mut peer, "agent.heartbeat", ping).await["type"],
            "agent.received"
        );
        let view = get(&rig, &url).await;
        let point = &view["history"]["points"][59];
        assert_eq!(point["memory_bp"], 7999);
        assert!(point[missing].is_null());
        assert_eq!(
            point[if index == 0 {
                "send_bps"
            } else {
                "receive_bps"
            }],
            if index == 0 { "1344" } else { "704" }
        );
        reports.push(view);
        peers.push(peer);
    }
    let devices = rig.list(&rig.owner).await;
    assert_eq!(devices["items"].as_array().unwrap().len(), 2);
    for item in devices["items"].as_array().unwrap() {
        let rates = &item["metrics"]["network"];
        assert_ne!(
            rates.get("receive_bps").is_some(),
            rates.get("send_bps").is_some()
        );
    }
    // Optional handoff for the eight-project verifier. Only disposable owner
    // responses are written, never headers, credentials or live samples.
    export_fixture(
        "DN7_TEST_MONITOR_FIXTURE",
        &json!({"devices":devices,"reports":reports}),
    );
}

#[tokio::test]
async fn legacy_missing_point_cannot_leave_a_dangling_in_window_sample_time() {
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let url = path(&binding);
    let (mut peer, control) = rig.connect(0, &binding, true).await;
    json_req(
        &rig.app,
        rig.owner.change("PUT", &url, 1),
        policy(true),
        200,
    )
    .await;
    assert_eq!(
        rpc(&mut peer, "agent.heartbeat", sample(&control, "1")).await["type"],
        "agent.received"
    );
    // Model a pre-upgrade database whose original clock jump pruned an
    // in-window sample while its last-sample timestamp remained.
    assert_eq!(
        rig.data
            .db()
            .execute(
                "DELETE FROM agent_observations WHERE agent_id=?",
                [binding["agent_id"].as_str().unwrap()],
            )
            .unwrap(),
        1
    );
    let view = get(&rig, &url).await;
    assert!(view["last_heartbeat_at"].is_number());
    assert_eq!(view["last_sample_at"], Value::Null);
    assert_eq!(view["history"]["points"], json!(vec![Value::Null; 60]));
}
