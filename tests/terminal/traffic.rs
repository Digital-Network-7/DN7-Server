use super::super::metering::{self, Meter};
use super::*;
use dn7_protocol::metering::v1::{self, Body as Wire, Kind};

pub(super) async fn launch() -> (Rig, Meter, Router) {
    configured(None).await
}
async fn configured(drain: Option<u32>) -> (Rig, Meter, Router) {
    let data = Data::new();
    super::super::admin::provision(&data, "lead", "administrator").await;
    let app = data.router();
    let (alice, binding) = transport::asset(&app, "edge.example.invalid").await;
    let request = json!({"device_id":binding["device_id"],"identity_id":binding["identity_id"],
        "purpose":"terminal","terminal":{"cols":137,"rows":43}});
    drop(app);
    let relay = Relay::new(binding);
    let config =
        serde_json::from_slice(&fs::read(relay.dir.0.join("relay.json")).unwrap()).unwrap();
    let meter = Meter::new(&data, &config);
    let policy = drain.map(|duration| crate::admin::node::policy(&config, duration));
    let (app, controller) = dn7_server::control_plane_with_options(
        &data.0,
        ORIGIN,
        dn7_server::ControlDirectories {
            relay: Some(&relay.dir.0),
            metering: Some(&meter.dir.0),
            node_budget: policy.as_ref().map(|p| p.0.as_path()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let admin = super::super::admin::management(&controller).await;
    let service = tokio::spawn(controller.run());
    (
        Rig {
            data,
            relay,
            app,
            service,
            alice,
            request,
        },
        meter,
        admin,
    )
}
async fn usage(rig: &Rig, browser: &Browser) -> Value {
    let result = empty(&rig.app, browser.request("GET", "account/membership"), 200)
        .await
        .value;
    let value = &result["usage"];
    if !value.is_null() {
        let at = value["as_of"].as_i64().unwrap();
        assert!(result["period"]["starts_at"].as_i64().unwrap() <= at);
        assert!(result["period"]["ends_at"].as_i64().unwrap() > at);
    }
    value.clone()
}
async fn ended(peer: &mut Socket) {
    assert!(matches!(
        timeout(WAIT, peer.next()).await.unwrap(),
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
}

#[tokio::test]
async fn private_overview_observes_enabled_dates_before_meter_connects() {
    let (rig, meter, admin) = launch().await;
    let operator = super::super::admin::Operator::login(&admin, "lead").await;
    let view = operator.health(&admin).await;
    assert_eq!(view["health"]["metering_dates"], "active");
    assert_eq!(
        view["relay"],
        json!({"configured":true, "connected":false, "pending":0, "ready":0, "closing":0})
    );
    assert_eq!(view["health"].get("terminal_admission"), Some(&Value::Null));
    let _live = meter.open().await;
    let _peer = rig.online().await;
    let connected = operator.health(&admin).await;
    assert_eq!(connected["relay"]["connected"], true);
    assert_eq!(connected["health"]["terminal_admission"], "legacy");
    assert_eq!(connected["health"]["metering_dates"], "active");
}

#[tokio::test]
async fn exact_peer_and_meter_open_required_before_business_control() {
    let (rig, meter, _) = launch().await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    let mut early = rig.relay.open().await;
    ended(&mut early).await;
    assert!(
        transport::dial(meter.address, &meter.stranger, v1::CONTROL_PATH)
            .await
            .is_err()
    );
    assert!(
        transport::dial(meter.address, &meter.identity, "/relay/v1/control")
            .await
            .is_err()
    );
    assert!(
        transport::dial(meter.address, &rig.relay.identity, v1::CONTROL_PATH)
            .await
            .is_err()
    );
    let mut wrong = meter.dial().await;
    let mut role = meter.role;
    role.instance_id = Uuid::new_v4().to_string().parse().unwrap();
    metering::write(&mut wrong, &metering::message(Wire::Open(role))).await;
    ended(&mut wrong).await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    json_req(
        &rig.app,
        rig.post("sessions", Uuid::new_v4()),
        rig.request.clone(),
        503,
    )
    .await
    .error("relay_unavailable");
}

#[tokio::test]
async fn only_live_business_grants_can_reserve_and_late_receipts_do_not_revive_them() {
    let (rig, meter, _) = launch().await;
    let other = register(&rig.app, "other@example.invalid").await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    assert!(usage(&rig, &rig.alice).await.is_null());
    let issued = rig.issue(Uuid::new_v4()).await;
    let request = m.task(issued.session_id, Kind::Terminal);
    m.reject(Wire::Acquire(request.clone())).await;
    let session = accept(&mut peer, &issued).await;
    m.reject(Wire::Acquire(request.clone())).await;
    advance(&mut peer, &session, SessionState::Connecting, 1).await;
    let mut wrong = request.clone();
    wrong.budget_ref = "different".into();
    m.reject(Wire::Acquire(wrong)).await;
    m.reject(Wire::Acquire(m.task(session.session_id, Kind::Download)))
        .await;
    let first = m.acquire(&request).await;
    assert_eq!(first.allocation.high_bytes.get(), 800);
    let retry = m.acquire(&request).await;
    assert!(retry.allocation.same_share(&first.allocation));
    assert_eq!(retry.allocation.expires_at, first.allocation.expires_at);
    advance(&mut peer, &session, SessionState::Ready, 2).await;
    assert!(matches!(
        m.call(Wire::Renew(first.allocation.scope)).await,
        Wire::Renewed(_)
    ));
    let evidence = m.report(&first, 1, 8, 14, false).await;
    assert_eq!(
        m.call(Wire::Report(evidence)).await,
        Wire::Recorded(evidence)
    );
    let snapshot = usage(&rig, &rig.alice).await;
    assert_eq!(snapshot["uploaded_bytes"], "8");
    assert_eq!(snapshot["downloaded_bytes"], "14");
    assert_eq!(snapshot["high_speed_bytes"], "22");
    assert_eq!(snapshot["reserved_bytes"], "778");
    assert!(usage(&rig, &other).await.is_null());
    assert!(history(&rig, &other).await.is_null());
    assert_eq!(
        history(&rig, &rig.alice).await,
        json!({"uploaded_bytes":"8","downloaded_bytes":"14",
        "high_speed_bytes":"22","reserved_bytes":"778","frozen_bytes":"0"})
    );
    assert!(snapshot.get("frozen_bytes").is_none());
    empty(&rig.app, rig.alice.request("POST", "auth/logout"), 204).await;
    revoked(&mut peer, &session).await;
    m.reject(Wire::Acquire(request)).await;
    m.reject(Wire::Renew(first.allocation.scope)).await;
    m.report(&first, 2, 10, 15, true).await;
    m.settle(&first, 1, 10, 15).await;
    m.settle(&first, 1, 10, 15).await;
    assert!(rig.data.db().query_row(
        "SELECT observed_wall IS NOT NULL AND observed_elapsed IS NOT NULL
         AND (SELECT sum(records)=3 AND count(utc_day)=count(*) FROM meter_archive_events)
         AND (SELECT sum(json_extract(totals,'$.high'))=25 AND count(utc_day)=count(*) FROM meter_daily)
         FROM meter_settlements",
        [],|r|r.get::<_,bool>(0)).unwrap());
    let fresh = json_req(
        &rig.app,
        request_login(),
        credentials("owner@example.invalid"),
        200,
    )
    .await
    .browser();
    let snapshot = usage(&rig, &fresh).await;
    assert_eq!(snapshot["high_speed_bytes"], "25");
    assert_eq!(snapshot["reserved_bytes"], "0");
}
fn request_login() -> Builder {
    request("POST", "auth/login")
}

#[tokio::test]
async fn replacing_meter_control_closes_data_plane_and_freezes_old_reservations() {
    let (rig, meter, _) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let (_, g) = metered(&mut peer, &rig, &mut m).await;
    let mut new = meter.open().await;
    assert_ne!(m.control, new.control);
    ended(&mut m.socket).await;
    ended(&mut peer).await;
    let closed = |control: v1::Control| {
        rig.data.db().query_row(
            "SELECT closed FROM meter_generations WHERE control_id=? AND relay_id=? AND instance_id=?",
            [control.control_id.to_string(),control.relay_id.to_string(),control.instance_id.to_string()],
            |r|r.get::<_,bool>(0),
        ).unwrap()
    };
    assert!(closed(m.control));
    assert!(!closed(new.control));
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    assert_eq!(usage(&rig, &rig.alice).await["reserved_bytes"], "800");
    assert_eq!(history(&rig, &rig.alice).await["frozen_bytes"], "800");
    let mut current = rig.online().await;
    let (_, another) = metered(&mut current, &rig, &mut new).await;
    assert_ne!(another.allocation.scope, g.allocation.scope);
    assert_eq!(another.allocation.high_bytes.get(), 200);
    let snapshot = history(&rig, &rig.alice).await;
    assert_eq!(snapshot["frozen_bytes"], "800");
    assert_eq!(snapshot["reserved_bytes"], "1000");
    let mut forged = another.allocation.scope;
    forged.allocation_id = g.allocation.scope.allocation_id;
    new.reject(Wire::Renew(forged)).await;
    let latest = new.control;
    drop(new);
    ended(&mut current).await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    assert_eq!(usage(&rig, &rig.alice).await["reserved_bytes"], "1000");
    assert_eq!(history(&rig, &rig.alice).await["frozen_bytes"], "1000");
    assert!(closed(latest));
}

#[tokio::test]
async fn suspension_fences_the_share_but_preserves_late_final_receipts() {
    let (rig, meter, admin) = launch().await;
    let operator = super::super::admin::Operator::login(&admin, "lead").await;
    let owner = empty(&rig.app, rig.alice.request("GET", "auth/me"), 200)
        .await
        .value["user"]["id"]
        .clone();
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let (grant, g) = metered(&mut peer, &rig, &mut m).await;
    operator
        .state(&admin, owner.as_str().unwrap(), 1, true, 204)
        .await;
    revoked(&mut peer, &grant).await;
    let stop = metering::read(&mut m.socket).await;
    assert_eq!(stop.request_id, None);
    assert_eq!(stop.body, Wire::Stop(g.allocation.scope));
    m.reject(Wire::Renew(g.allocation.scope)).await;
    m.report(&g, 1, 23, 2, true).await;
    m.settle(&g, 1, 23, 2).await;
}

#[tokio::test]
async fn startup_denies_unmatched_budgets_or_unsafe_policy_shapes() {
    let data = Data::new();
    let app = data.router();
    let (_, binding) = transport::asset(&app, "edge.example.invalid").await;
    drop(app);
    let relay = Relay::new(binding);
    let config =
        serde_json::from_slice(&fs::read(relay.dir.0.join("relay.json")).unwrap()).unwrap();
    let meter = Meter::new(&data, &config);
    for i in 0..10 {
        let mut value = meter.config.clone();
        let role = &mut value["instances"][0];
        let first = role["budgets"][0].clone();
        match i {
            0 => role["budgets"][0]["owner_id"] = json!(Uuid::new_v4()),
            1 => role["budgets"][0]["budget_ref"] = json!("unknown"),
            2 => role["instance_id"] = json!(Uuid::new_v4()),
            3 => role["budgets"] = json!([first, first]),
            4 => role["budgets"][0]["burst_bytes"] = json!("156251"),
            5 => role["budgets"][0]["overage"] = Value::Null,
            6 => role["budgets"][0]["overage"] = json!([1000, "10"]),
            7 => role["relay_id"] = json!(Uuid::new_v4()),
            8 => value["instances"] = json!([]),
            _ => value["control"] = json!("0.0.0.0:18000"),
        };
        fs::write(meter.dir.0.join("metering.json"), value.to_string()).unwrap();
        assert!(matches!(
            dn7_server::control_plane_with_metering(
                &data.0,
                ORIGIN,
                Some(&relay.dir.0),
                None,
                None,
                None,
                Some(&meter.dir.0)
            )
            .await,
            Err(dn7_server::StartupError::Metering)
        ));
    }
    fs::write(meter.dir.0.join("metering.json"), meter.config.to_string()).unwrap();
    let leaf = meter.dir.0.join(format!("{}.der", meter.role.instance_id));
    fs::copy(relay.dir.0.join("instance.der"), &leaf).unwrap();
    assert!(matches!(
        dn7_server::control_plane_with_metering(
            &data.0,
            ORIGIN,
            Some(&relay.dir.0),
            None,
            None,
            None,
            Some(&meter.dir.0)
        )
        .await,
        Err(dn7_server::StartupError::Metering)
    ));
}

#[tokio::test]
async fn metered_directories_never_fall_back_to_unmetered_data_planes() {
    let data = Data::new();
    let app = data.router();
    let (_, binding) = transport::asset(&app, "edge.example.invalid").await;
    drop(app);
    let relay = Relay::new(binding);
    let config =
        serde_json::from_slice(&fs::read(relay.dir.0.join("relay.json")).unwrap()).unwrap();
    let meter = Meter::new(&data, &config);
    let plane = || {
        dn7_server::control_plane_with_metering(
            &data.0,
            ORIGIN,
            Some(&relay.dir.0),
            None,
            None,
            None,
            Some(&meter.dir.0),
        )
    };
    drop(plane().await.unwrap());
    assert!(
        dn7_server::control_plane(&data.0, ORIGIN, Some(&relay.dir.0))
            .await
            .is_err()
    );
    drop(data.router());
    assert!(
        data.db()
            .execute("UPDATE traffic_clock SET required=0", [])
            .is_err()
    );
    drop(plane().await.unwrap());
}

async fn history(rig: &Rig, browser: &Browser) -> Value {
    let response = empty(
        &rig.app,
        browser.request("GET", "account/usage?limit=2"),
        200,
    )
    .await
    .value;
    assert_eq!(response["metering_enabled"], true);
    assert_eq!(response["periods"].as_array().unwrap().len(), 2);
    assert!(response["periods"][1]["usage"].is_null());
    response["periods"][0]["usage"].clone()
}

#[tokio::test]
async fn independently_confirmed_zero_is_distinct_from_no_metering_history() {
    let (rig, meter, _) = launch().await;
    assert!(history(&rig, &rig.alice).await.is_null());
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let (_, g) = metered(&mut peer, &rig, &mut m).await;
    m.report(&g, 1, 0, 0, true).await;
    m.settle(&g, 1, 0, 0).await;
    let current = history(&rig, &rig.alice).await;
    assert_eq!(
        current,
        json!({"uploaded_bytes":"0","downloaded_bytes":"0","high_speed_bytes":"0",
        "reserved_bytes":"0","frozen_bytes":"0"})
    );
}

#[tokio::test]
async fn authenticated_history_remains_available_during_account_only_maintenance() {
    let (mut rig, meter, _) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let (_, g) = metered(&mut peer, &rig, &mut m).await;
    m.report(&g, 1, 9, 11, false).await;
    drop(m);
    ended(&mut peer).await;
    let expected = history(&rig, &rig.alice).await;
    assert_eq!(
        expected,
        json!({"uploaded_bytes":"9","downloaded_bytes":"11","high_speed_bytes":"20",
        "reserved_bytes":"780","frozen_bytes":"780"})
    );
    let request = rig.alice.request("GET", "account/usage?limit=1");
    let data = std::mem::replace(&mut rig.data, Data::new());
    rig.service.abort();
    let _ = (&mut rig.service).await;
    drop(rig);
    let app = timeout(WAIT, async {
        loop {
            if let Ok(api) = dn7_server::application(&data.0, ORIGIN) {
                break api;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let response = empty(&app, request, 200).await.value;
    assert_eq!(response["metering_enabled"], false);
    assert_eq!(response["periods"][0]["usage"], expected);
}

pub(super) async fn metered(
    peer: &mut Socket,
    rig: &Rig,
    m: &mut metering::Channel,
) -> (Accepted, v1::Granted) {
    let session = accept(peer, &rig.issue(Uuid::new_v4()).await).await;
    advance(peer, &session, SessionState::Connecting, 1).await;
    let grant = m.acquire(&m.task(session.session_id, Kind::Terminal)).await;
    advance(peer, &session, SessionState::Ready, 2).await;
    (session, grant)
}

#[tokio::test]
async fn business_cannot_skip_acquire_or_borrow_another_task_and_can_close_after_final() {
    let (rig, meter, _) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let (one, a) = metered(&mut peer, &rig, &mut m).await;
    let two = accept(&mut peer, &rig.issue(Uuid::new_v4()).await).await;
    advance(&mut peer, &two, SessionState::Connecting, 1).await;
    denied(
        &mut peer,
        Up::Progress(progress(&two, SessionState::Ready, 2)),
    )
    .await;
    denied(&mut peer, renewal(&two, 1)).await;
    let b = m.acquire(&m.task(two.session_id, Kind::Terminal)).await;
    advance(&mut peer, &two, SessionState::Ready, 2).await;
    assert!(matches!(
        exchange(&mut peer, renewal(&one, 1)).await,
        Down::Renewed(_)
    ));
    m.report(&b, 1, 5, 10, true).await;
    denied(&mut peer, renewal(&two, 1)).await;
    denied(
        &mut peer,
        Up::Progress(progress(&two, SessionState::Ready, 2)),
    )
    .await;
    advance(&mut peer, &two, SessionState::Closing, 3).await;
    advance(&mut peer, &two, SessionState::Closed, 4).await;
    assert!(matches!(
        exchange(&mut peer, renewal(&one, 2)).await,
        Down::Renewed(_)
    ));
    advance(&mut peer, &one, SessionState::Closing, 3).await;
    advance(&mut peer, &one, SessionState::Closed, 4).await;
    m.report(&a, 1, 15, 8, true).await;
    m.settle(&a, 2, 20, 18).await;
}

#[tokio::test]
async fn budget_drain_clips_renewals_stops_pending_and_preserves_settlement() {
    let (rig, meter, admin) = configured(Some(12)).await;
    let lead = crate::admin::node::Lead::new(admin).await;
    let mut m = meter.open().await;
    let mut peer = rig.relay.open().await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    json_req(
        &rig.app,
        rig.post("sessions", Uuid::new_v4()),
        rig.request.clone(),
        503,
    )
    .await
    .error("relay_unavailable");
    lead.open().await;
    assert_eq!(rig.capabilities(&rig.alice).await.len(), 1);
    let (active, grant) = metered(&mut peer, &rig, &mut m).await;
    let key = Uuid::new_v4();
    let ticket = rig.issue(key).await;
    let unfinished = accept(&mut peer, &rig.issue(Uuid::new_v4()).await).await;
    advance(&mut peer, &unfinished, SessionState::Connecting, 1).await;
    let early = m
        .acquire(&m.task(unfinished.session_id, Kind::Terminal))
        .await;
    assert!(early.allocation.same_share(&grant.allocation));
    let state = lead.mode("drain").await;
    assert_eq!(state["mode"], "drain");
    revoked(&mut peer, &unfinished).await;
    denied(&mut peer, redeem(&ticket)).await;
    denied(
        &mut peer,
        Up::Progress(progress(&unfinished, SessionState::Ready, 2)),
    )
    .await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    json_req(
        &rig.app,
        rig.post("sessions/replace", key)
            .header("x-ticket-generation", "1"),
        rig.request.clone(),
        503,
    )
    .await
    .error("relay_unavailable");
    m.reject(Wire::Acquire(m.task(active.session_id, Kind::Terminal)))
        .await;
    let scope = grant.allocation.scope;
    let Wire::Renewed(clipped) = m.call(Wire::Renew(scope)).await else {
        panic!("draining share was lost")
    };
    assert!(clipped.ttl_ms.get() <= 12_000);
    assert!(clipped.expires_at.unix_millis() <= state["drain_until_ms"].as_i64().unwrap());
    for seq in [1, 1, 2] {
        let Down::Renewed(reply) = exchange(&mut peer, renewal(&active, seq)).await else {
            panic!("draining lease lost")
        };
        assert!(reply.payload.lease_ttl_ms.get() <= 12_000);
    }
    m.report(&early, 1, 0, 0, true).await;
    assert_eq!(lead.mode("stop").await["mode"], "locked");
    revoked(&mut peer, &active).await;
    assert_eq!(metering::read(&mut m.socket).await.body, Wire::Stop(scope));
    denied(&mut peer, renewal(&active, 3)).await;
    m.reject(Wire::Renew(scope)).await;
    m.report(&grant, 1, 18, 15, true).await;
    m.settle(&grant, 2, 18, 15).await;
    let usage = usage(&rig, &rig.alice).await;
    assert_eq!(usage["high_speed_bytes"], "33");
    assert_eq!(usage["reserved_bytes"], "0");
    lead.open().await;
    denied(&mut peer, redeem(&ticket)).await;
    denied(&mut peer, renewal(&active, 4)).await;
    assert_ne!(
        rig.issue(Uuid::new_v4()).await.session_id,
        active.session_id
    );
}

#[tokio::test]
async fn budget_low_water_drain_closes_ready_terminal_and_stops_shared_permission_on_deadline() {
    let (rig, meter, admin) = configured(Some(1)).await;
    let lead = crate::admin::node::Lead::new(admin).await;
    lead.open().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let (session, grant) = metered(&mut peer, &rig, &mut m).await;
    let low = lead.sample(796_500_000_000).await;
    assert_eq!(low["mode"], "drain");
    assert_eq!(low["reason"], "low");
    // Only the real maintenance worker can deliver these unsolicited events.
    let Down::Revoked(event) = read(&mut peer).await else {
        panic!("no drain revocation")
    };
    assert_eq!(event.session_id, session.session_id);
    assert_eq!(
        metering::read(&mut m.socket).await.body,
        Wire::Stop(grant.allocation.scope)
    );
    let state = lead.current().await;
    assert_eq!(state["mode"], "locked");
    assert_eq!(state["reason"], "deadline");
    m.report(&grant, 1, 1, 0, true).await;
    m.settle(&grant, 1, 1, 0).await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
}

#[tokio::test]
async fn budget_drain_permits_orderly_close_before_or_after_final_accounting() {
    let (rig, meter, admin) = configured(Some(12)).await;
    let lead = crate::admin::node::Lead::new(admin).await;
    lead.open().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let (one, first) = metered(&mut peer, &rig, &mut m).await;
    let (two, second) = metered(&mut peer, &rig, &mut m).await;
    assert!(first.allocation.same_share(&second.allocation));
    assert_eq!(lead.mode("drain").await["mode"], "drain");
    m.report(&second, 1, 3, 7, true).await;
    for task in [&two, &one] {
        advance(&mut peer, task, SessionState::Closing, 3).await;
        advance(&mut peer, task, SessionState::Closed, 4).await;
    }
    m.report(&first, 1, 6, 9, true).await;
    m.settle(&first, 2, 9, 16).await;
    let total = usage(&rig, &rig.alice).await;
    assert_eq!(total["high_speed_bytes"], "25");
    assert_eq!(total["reserved_bytes"], "0");
    assert!(rig.capabilities(&rig.alice).await.is_empty());
}
