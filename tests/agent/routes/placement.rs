use super::*;
mod fleet;
use dn7_protocol::placement::v1::{
    self as plan,
    Direction::{AgentDown, AgentUp},
};
use std::time::{SystemTime, UNIX_EPOCH};

async fn snapshot(agent: &mut Socket, control: &Value) -> Value {
    let raw = message("placement.read", control.clone()).to_string();
    let req = plan::decode(AgentUp, raw.as_bytes()).unwrap();
    agent.send(Frame::text(raw)).await.unwrap();
    let bytes = timeout(WAIT, agent.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    let reply = plan::decode(AgentDown, bytes.as_bytes()).unwrap();
    assert!(reply.answers(&req));
    let data: Value = serde_json::from_str(&bytes).unwrap();
    let payload = &data["payload"];
    assert_eq!(&payload["control"], control);
    assert!(payload["observed_ms"].as_u64().is_some_and(|n| n >= 1000));
    payload["binding"].clone()
}

fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn configure(standby: &Standby, config: &Value) {
    fs::write(standby.path.0.join("routes.json"), config.to_string()).unwrap();
}

#[tokio::test]
async fn placement_requires_the_authenticated_device_and_cannot_authorize_a_route() {
    let (standby, rig, _) = Standby::start(false).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    assert!(snapshot(&mut agent, &control).await.is_null());
    let _relay = standby.open().await;
    let plan = snapshot(&mut agent, &control).await;
    assert_eq!(
        plan,
        json!({"device":binding["device_id"],"revision":1,
       "current":{"relay":standby.config["relay_id"],"expires_at":null},"successor":null})
    );
    assert_eq!(snapshot(&mut agent, &control).await, plan);
    check(&rig, &binding, false).await;
    let other = rig.bind(1, None).await;
    let (mut unauthorized, second) = rig.connect(1, &other, false).await;
    assert!(snapshot(&mut unauthorized, &second).await.is_null());
    unauthorized
        .send(Frame::text(
            message("placement.read", control.clone()).to_string(),
        ))
        .await
        .unwrap();
    closed(&mut unauthorized).await;
    assert_eq!(snapshot(&mut agent, &control).await, plan);
    let granted = allocate(&mut agent, &control, 1).await;
    assert_eq!(granted["route"]["relay_id"], plan["current"]["relay"]);
}

#[tokio::test]
async fn device_revision_survives_restart_and_retirement_clips_old_clients_too() {
    let (standby, mut rig, _) = Standby::start(false).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let relay = standby.open().await;
    let first = snapshot(&mut agent, &control).await;
    drop((agent, relay));
    let mut config = standby.config.clone();
    let end = clock() + 9;
    config["expires_at"] = json!(end);
    configure(&standby, &config);
    rig.restart_with(true, Some(&standby.path)).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    // A legacy caller may skip the new query but must observe the same cap.
    let issued = ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.assigned",
    )
    .await;
    assert!(issued["ttl_ms"].as_u64().unwrap() <= 9000);
    assert_eq!(issued["ticket_ttl_ms"], issued["ttl_ms"]);
    let open = json!({"route":issued["route"],"ticket":issued["ticket"]});
    let grant = ask(&mut relay, "route.redeem", open, "route.granted").await;
    assert!(grant["ttl_ms"].as_u64().unwrap() <= 9000);
    let revised = snapshot(&mut agent, &control).await;
    assert_eq!(revised["revision"], 2);
    assert_eq!(revised["current"]["relay"], first["current"]["relay"]);
    assert_eq!(revised["current"]["expires_at"], end);
    drop((agent, relay));
    configure(&standby, &standby.config);
    rig.restart_with(true, Some(&standby.path)).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let _relay = standby.open().await;
    assert_eq!(snapshot(&mut agent, &control).await, revised);
}

#[tokio::test]
async fn retired_standby_never_blocks_the_authenticated_heartbeat() {
    let agents = Config::new();
    let standby = Standby::new(&agents);
    let mut config = standby.config.clone();
    config["expires_at"] = json!(clock() - 1);
    configure(&standby, &config);
    let (rig, _) = Rig::configured(false, agents, Some(&standby.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = transport::dial(standby.control, &standby.key, route::CONTROL_PATH)
        .await
        .unwrap();
    closed(&mut relay).await;
    assert!(snapshot(&mut agent, &control).await.is_null());
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    assert_eq!(
        rpc(
            &mut agent,
            "agent.heartbeat",
            json!({"control":control,"seq":"1"})
        )
        .await["type"],
        "agent.received"
    );
}

#[tokio::test]
async fn an_active_standby_expires_without_an_agent_poll_or_a_client_clock() {
    let agents = Config::new();
    let standby = Standby::new(&agents);
    let mut config = standby.config.clone();
    let expires = clock() + 4;
    config["expires_at"] = json!(expires);
    configure(&standby, &config);
    let (rig, _) = Rig::configured(false, agents, Some(&standby.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    let issued = ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.assigned",
    )
    .await;
    assert!(issued["ttl_ms"].as_u64().unwrap() <= 4000);
    let open = json!({"route":issued["route"],"ticket":issued["ticket"]});
    let proof = prove(&mut relay, &open).await;
    let active = ask(&mut agent, "route.confirm", proof, "route.ready").await;
    check(&rig, &binding, true).await;
    let until = UNIX_EPOCH + Duration::from_secs(expires);
    sleep(until.duration_since(SystemTime::now()).unwrap_or_default() + Duration::from_millis(50))
        .await;
    check(&rig, &binding, false).await;
    expect_revoked(&mut agent, &active).await;
    // Issued leases are truncated to whole milliseconds. Maintenance may
    // retire the grant just before the control socket reaches its own hard
    // deadline. Accept only that exact unsolicited stop, then require EOF
    // within the original timeout. No extra reply can follow it.
    timeout(WAIT, async {
        let mut end = relay.next().await;
        if let Some(Ok(Frame::Text(ref raw))) = end {
            let frame = route::decode(Flow::RelayDown, raw.as_bytes()).unwrap();
            assert!(frame.request_id.is_none());
            assert!(matches!(frame.body, route::Body::Stop(_)));
            let record: Value = serde_json::from_str(raw).unwrap();
            assert_eq!(record["payload"], active);
            end = relay.next().await;
        }
        assert!(matches!(
            end,
            None | Some(Err(_)) | Some(Ok(Frame::Close(_)))
        ));
    })
    .await
    .unwrap();
    let blocked = snapshot(&mut agent, &control).await;
    assert_eq!(blocked["current"]["relay"], standby.config["relay_id"]);
    assert_eq!(blocked["current"]["expires_at"], expires);
    assert!(blocked["successor"].is_null());
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    assert_eq!(
        rpc(
            &mut agent,
            "agent.heartbeat",
            json!({"control":control,"seq":"1"})
        )
        .await["type"],
        "agent.received"
    );
}

#[tokio::test]
async fn operator_report_exposes_only_aggregate_placement_health() {
    const PATH: &str = "overview/placements";
    let agents = Config::new();
    let standby = Standby::new(&agents);
    let mut config = standby.config.clone();
    config["expires_at"] = json!(clock() + 3600);
    configure(&standby, &config);
    let (rig, admin) = Rig::configured(true, agents, Some(&standby.path)).await;
    let admin = admin.unwrap();
    let binding = rig.bind(0, None).await;
    empty(
        &rig.app,
        Request::builder().uri("/admin/v1/overview/placements"),
        404,
    )
    .await;
    let operator = crate::admin::Operator::login(&admin, "lead").await;
    let initial = empty(&admin, operator.req("GET", PATH), 200).await.value;
    assert_eq!(initial["devices"]["unassigned"], 1);
    assert_eq!(initial["ready"], 0);
    assert_eq!(initial["nodes"], json!({"configured":1,"connected":0}));
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    snapshot(&mut agent, &control).await;
    establish(&mut agent, &mut relay, &control, 1).await;
    let result = empty(&admin, operator.req("GET", PATH), 200).await.value;
    assert!(result["updated_at"].as_u64().is_some());
    assert_eq!(
        result,
        json!({
            "updated_at":result["updated_at"],"next_handover_at":null,
            "ready":1,"nodes":{"configured":1,"connected":1},
            "devices":{"unassigned":0,"stable":0,"missing_replacement":1,
                "awaiting_confirmation":0,"scheduled":0,"expired":0}
        })
    );
}
