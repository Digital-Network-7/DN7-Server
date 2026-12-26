//! Independent mTLS listeners and replaceable, generation-bound Relay links.
use super::*;

fn profiles(agents: &Config) -> (Standby, Standby) {
    let mut first = Standby::new(agents);
    let mut second = Standby::new(agents);
    while first.control == second.control {
        second = Standby::new(agents);
    }
    second.config["standby"] = json!("127.0.0.1:17447");
    let id = second.config["relay_id"].as_str().unwrap();
    let target = first.path.0.join(id);
    fs::rename(&second.path.0, &target).unwrap();
    second.path.0 = target;
    first.config["alternates"] = json!([id]);
    first.config["region"] = json!("mainland");
    second.config["region"] = json!("mainland");
    configure(&first, &first.config);
    configure(&second, &second.config);
    (first, second)
}

async fn begin() -> (Rig, Standby, Standby, Value, Socket, Value, Socket) {
    let agents = Config::new();
    let (mut first, second) = profiles(&agents);
    first.config["expires_at"] = json!(clock() + 86_400);
    configure(&first, &first.config);
    let (rig, _) = Rig::configured(false, agents, Some(&first.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let relay = first.open().await;
    let plan = snapshot(&mut agent, &control).await;
    assert_eq!(plan["current"]["relay"], first.config["relay_id"]);
    assert_eq!(plan["revision"], 1);
    assert!(plan["successor"].is_null());
    (rig, first, second, binding, agent, control, relay)
}

async fn next_open(agent: &mut Socket, control: &Value, second: &Standby) -> Value {
    let data = ask(agent, "route.allocate", control.clone(), "route.assigned").await;
    assert_eq!(data["route"]["relay_id"], second.config["relay_id"]);
    assert_eq!(
        data["route"]["peer_id"],
        second.config["peers"][0]["peer_id"]
    );
    assert_eq!(data["relay_url"], "wss://127.0.0.1:17447/agent/v1/standby");
    json!({"route":data["route"],"ticket":data["ticket"]})
}

#[tokio::test]
async fn neither_registration_nor_redemption_can_publish_a_handover() {
    let (mut rig, first, second, binding, mut agent, control, mut old) = begin().await;
    let active = establish(&mut agent, &mut old, &control, 1).await;
    let mut new = second.open().await;
    check(&rig, &binding, true).await;
    let handover = snapshot(&mut agent, &control).await;
    assert_eq!(handover["current"]["relay"], first.config["relay_id"]);
    assert_eq!(handover["successor"]["relay"], second.config["relay_id"]);
    assert_eq!(handover["revision"], 2);
    notify(&mut agent, "route.release", active.clone()).await;
    expect_stop(&mut old, &active).await;
    let open = next_open(&mut agent, &control, &second).await;
    assert_eq!(open["route"]["route_epoch"], "2");
    ask(&mut old, "route.redeem", open.clone(), "route.denied").await;
    let proof = prove(&mut new, &open).await;
    check(&rig, &binding, false).await;
    assert_eq!(snapshot(&mut agent, &control).await, handover);
    let mut bad = proof.clone();
    bad["challenge"] = json!(format!("dn7c1_{}", "A".repeat(43)));
    ask(&mut agent, "route.confirm", bad, "route.unavailable").await;
    assert_eq!(snapshot(&mut agent, &control).await, handover);
    ask(&mut agent, "route.confirm", proof, "route.ready").await;
    let published = snapshot(&mut agent, &control).await;
    assert_eq!(published["current"], handover["successor"]);
    assert_eq!(published["revision"], 3);
    assert!(published["successor"].is_null());
    let replacement = first.open().await;
    closed(&mut old).await;
    check(&rig, &binding, true).await;
    assert_eq!(snapshot(&mut agent, &control).await, published);
    drop((agent, replacement, new));
    rig.restart_with(true, Some(&first.path)).await;
    let _a = first.open().await;
    let _b = second.open().await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    assert_eq!(snapshot(&mut agent, &control).await, published);
    let fresh = next_open(&mut agent, &control, &second).await;
    assert_eq!(fresh["route"]["route_epoch"], "3");
}

#[tokio::test]
async fn interrupted_proof_and_a_late_confirmation_cannot_steal_the_current_binding() {
    let (rig, first, second, binding, mut agent, control, mut old) = begin().await;
    let mut new = second.open().await;
    // The offered version has no successor. A later connection cannot
    // silently change the destination of an earlier read.
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    let plan = snapshot(&mut agent, &control).await;
    assert_eq!(plan["successor"]["relay"], second.config["relay_id"]);
    let open = next_open(&mut agent, &control, &second).await;
    let proof = prove(&mut new, &open).await;
    drop(new);
    expect_revoked(&mut agent, &open["route"]).await;
    ask(&mut agent, "route.confirm", proof, "route.unavailable").await;
    let current = snapshot(&mut agent, &control).await;
    assert_eq!(current["current"]["relay"], first.config["relay_id"]);
    assert!(current["successor"].is_null());
    assert_eq!(current["revision"], 3);
    establish(&mut agent, &mut old, &control, 2).await;
    check(&rig, &binding, true).await;
}

#[tokio::test]
async fn fresh_comparable_paths_affect_first_choice_but_do_not_relocate_a_bound_device() {
    let agents = Config::new();
    let (mut first, mut second) = profiles(&agents);
    let measurement = |us: u64| {
        let ms = clock() * 1000;
        json!({"rtt_us":us,"observed_ms":ms,"valid_until_ms":ms+180_000})
    };
    first.config["peers"][0]["path"] = measurement(53_000);
    second.config["peers"][0]["path"] = measurement(25_000);
    configure(&first, &first.config);
    configure(&second, &second.config);
    let (mut rig, _) = Rig::configured(false, agents, Some(&first.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let a = first.open().await;
    let b = second.open().await;
    let plan = snapshot(&mut agent, &control).await;
    assert_eq!(plan["current"]["relay"], second.config["relay_id"]);
    drop((agent, a, b));
    first.config["peers"][0]["path"] = measurement(3_000);
    configure(&first, &first.config);
    rig.restart_with(true, Some(&first.path)).await;
    let _a = first.open().await;
    let _b = second.open().await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    assert_eq!(snapshot(&mut agent, &control).await, plan);
}

#[tokio::test]
async fn region_role_and_listener_conflicts_fail_before_accepting_any_agent() {
    let agents = Config::new();
    let (first, second) = profiles(&agents);
    let data = Data::new();
    for (key, invalid) in [
        ("standby", first.config["standby"].clone()),
        ("instance_id", first.config["instance_id"].clone()),
        ("control", first.config["control"].clone()),
        ("region", json!("overseas")),
        ("region", json!(null)),
        ("peers", first.config["peers"].clone()),
        ("alternates", json!([first.config["relay_id"]])),
        ("relay_id", first.config["relay_id"].clone()),
    ] {
        let mut cfg = second.config.clone();
        cfg[key] = invalid;
        configure(&second, &cfg);
        assert!(
            matches!(
                dn7_server::control_plane_with_routes(
                    &data.0,
                    ORIGIN,
                    None,
                    Some(&agents.path.0),
                    None,
                    Some(&first.path.0)
                )
                .await,
                Err(dn7_server::StartupError::Routes)
            ),
            "{key}"
        );
    }
    let mut config = second.config.clone();
    config["peers"][0]["path"] = json!({"rtt_us":34,"observed_ms":1,"valid_until_ms":300002});
    configure(&second, &config);
    assert!(matches!(
        dn7_server::control_plane_with_routes(
            &data.0,
            ORIGIN,
            None,
            Some(&agents.path.0),
            None,
            Some(&first.path.0)
        )
        .await,
        Err(dn7_server::StartupError::Routes)
    ));
    configure(&second, &second.config);
    fs::copy(
        first.path.0.join("instance.der"),
        second.path.0.join("instance.der"),
    )
    .unwrap();
    assert!(matches!(
        dn7_server::control_plane_with_routes(
            &data.0,
            ORIGIN,
            None,
            Some(&agents.path.0),
            None,
            Some(&first.path.0)
        )
        .await,
        Err(dn7_server::StartupError::Routes)
    ));
}

#[tokio::test]
async fn offline_across_retirement_reports_the_block_without_offering_a_route() {
    let agents = Config::new();
    let (mut first, second) = profiles(&agents);
    let (mut rig, _) = Rig::configured(false, agents, Some(&first.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let relay = first.open().await;
    let original = snapshot(&mut agent, &control).await;
    assert_eq!(original["revision"], 1);
    drop((agent, relay));

    // A network outage with no retirement is not an expired assignment.
    rig.restart_with(true, Some(&first.path)).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    assert!(snapshot(&mut agent, &control).await.is_null());
    drop(agent);

    // The device never saw an expiry or the warning window during its absence.
    let end = clock() - 1;
    first.config["expires_at"] = json!(end);
    configure(&first, &first.config);
    rig.restart_with(true, Some(&first.path)).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let blocked = snapshot(&mut agent, &control).await;
    assert_eq!(blocked["current"]["relay"], original["current"]["relay"]);
    assert_eq!(blocked["current"]["expires_at"], end);
    assert_eq!(blocked["revision"], 2);
    assert!(blocked["successor"].is_null());
    assert_eq!(snapshot(&mut agent, &control).await, blocked);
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

    // A later replacement must still be offered and proved on this connection.
    let mut next = second.open().await;
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    let fresh = snapshot(&mut agent, &control).await;
    assert_eq!(fresh["revision"], 3);
    assert_eq!(fresh["current"], blocked["current"]);
    assert_eq!(fresh["successor"]["relay"], second.config["relay_id"]);
    let open = next_open(&mut agent, &control, &second).await;
    let proof = prove(&mut next, &open).await;
    check(&rig, &binding, false).await;
    ask(&mut agent, "route.confirm", proof, "route.ready").await;
    let published = snapshot(&mut agent, &control).await;
    assert_eq!(published["current"], fresh["successor"]);
    assert_eq!(published["revision"], 4);
    check(&rig, &binding, true).await;
}

#[tokio::test]
async fn removing_the_retired_profile_cannot_hide_an_unobserved_deadline() {
    let agents = Config::new();
    let (mut first, second) = profiles(&agents);
    let (mut rig, _) = Rig::configured(false, agents, Some(&first.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let old = first.open().await;
    let original = snapshot(&mut agent, &control).await;
    assert_eq!(original["revision"], 1);
    drop((agent, old));
    let end = clock() - 1;
    first.config["expires_at"] = json!(end);
    configure(&first, &first.config);
    rig.restart_with(true, Some(&first.path)).await;
    // The device remained offline until after the former listener was removed.
    rig.restart_with(true, Some(&second.path)).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let blocked = snapshot(&mut agent, &control).await;
    assert_eq!(blocked["current"]["expires_at"], end);
    assert_eq!(blocked["current"]["relay"], original["current"]["relay"]);
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    let _relay = second.open().await;
    let fresh = snapshot(&mut agent, &control).await;
    assert_eq!(fresh["successor"]["relay"], second.config["relay_id"]);
    assert_eq!(fresh["revision"], 3);
}
