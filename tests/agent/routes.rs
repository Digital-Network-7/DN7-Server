//! Two real, independently authenticated control sockets. All calls below
//! use signed-in browser sessions or the actual public Core codecs.
use super::*;
use dn7_protocol::route::v1::{self as route, Direction as Flow};

mod network;
mod placement;

const STATUS: &str = "agent/routes";

struct Standby {
    path: Data,
    control: SocketAddr,
    key: TlsConnector,
    unapproved: TlsConnector,
    config: Value,
}

impl Standby {
    fn new(agents: &Config) -> Self {
        let path = Data::new();
        fs::DirBuilder::new().mode(0o700).create(&path.0).unwrap();
        let ca = transport::authority(&path, "control-ca.der", "control");
        let key = transport::client(&ca, Some(path.0.join("instance.der")));
        let unapproved = transport::client(&ca, None);
        let control = loop {
            let addr = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            if addr != agents.listen && addr.port() != 17446 {
                break addr;
            }
        };
        let config = json!({
            "control":control,"standby":"127.0.0.1:17446",
            "relay_id":Uuid::new_v4(),"instance_id":Uuid::new_v4(),
            "peers":[{"installation_id":agents.slots[0].id,"peer_id":Uuid::new_v4()}],
        });
        fs::write(path.0.join("routes.json"), config.to_string()).unwrap();
        Self {
            path,
            control,
            key,
            unapproved,
            config,
        }
    }

    async fn start(managed: bool) -> (Self, Rig, Option<Router>) {
        let agents = Config::new();
        let standby = Self::new(&agents);
        let (rig, admin) = Rig::configured(managed, agents, Some(&standby.path)).await;
        (standby, rig, admin)
    }

    async fn open(&self) -> Socket {
        let mut socket = timeout(
            WAIT,
            transport::dial(self.control, &self.key, route::CONTROL_PATH),
        )
        .await
        .unwrap()
        .unwrap();
        // A returned upgrade precedes the owner's connect transaction.
        // A pong proves that the exact control loop is already serving.
        socket.send(Frame::Ping(Default::default())).await.unwrap();
        let response = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(response.is_pong());
        socket
    }
}

async fn status(rig: &Rig, user: &Browser) -> Value {
    empty(&rig.app, user.request("GET", STATUS), 200)
        .await
        .value
}

async fn check(rig: &Rig, binding: &Value, ready: bool) {
    let mut row = binding.clone();
    row["ready"] = json!(ready);
    assert_eq!(status(rig, &rig.owner).await, json!({"items":[row]}));
}

async fn receive(
    socket: &mut Socket,
    flow: Flow,
    response: &str,
    request: Option<&route::Message>,
) -> Value {
    let bytes = timeout(WAIT, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    let reply = route::decode(flow, bytes.as_bytes()).unwrap();
    if let Some(request) = request {
        assert!(reply.is_reply_to(request));
    } else {
        assert!(reply.request_id.is_none())
    }
    let json: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(json["type"], response);
    json["payload"].clone()
}

async fn ask(socket: &mut Socket, kind: &str, payload: Value, response: &str) -> Value {
    let (up, down) = match kind {
        "route.redeem" | "route.renew" => (Flow::RelayUp, Flow::RelayDown),
        _ => (Flow::AgentUp, Flow::AgentDown),
    };
    let raw = message(kind, payload).to_string();
    let request = route::decode(up, raw.as_bytes()).unwrap();
    socket.send(Frame::text(raw)).await.unwrap();
    receive(socket, down, response, Some(&request)).await
}

async fn notify(socket: &mut Socket, kind: &str, route: Value) {
    let raw = json!({"v":1,"type":kind,"payload":route});
    socket.send(Frame::text(raw.to_string())).await.unwrap();
}

async fn allocate(agent: &mut Socket, control: &Value, epoch: u64) -> Value {
    let issued = ask(agent, "route.allocate", control.clone(), "route.assigned").await;
    assert_eq!(&issued["route"]["control"], control);
    assert_eq!(issued["route"]["route_epoch"], epoch.to_string());
    assert_eq!(issued["ttl_ms"], 60_000);
    assert_eq!(issued["ticket_ttl_ms"], 10_000);
    assert_eq!(
        issued["relay_url"],
        "wss://127.0.0.1:17446/agent/v1/standby"
    );
    json!({"route":issued["route"],"ticket":issued["ticket"]})
}

async fn prove(relay: &mut Socket, open: &Value) -> Value {
    let granted = ask(relay, "route.redeem", open.clone(), "route.granted").await;
    json!({"route":open["route"],"challenge":granted["challenge"]})
}

async fn establish(agent: &mut Socket, relay: &mut Socket, control: &Value, epoch: u64) -> Value {
    let open = allocate(agent, control, epoch).await;
    let proof = prove(relay, &open).await;
    ask(agent, "route.confirm", proof, "route.ready").await
}

async fn expect_stop(relay: &mut Socket, allocation: &Value) {
    assert_eq!(
        &receive(relay, Flow::RelayDown, "route.stop", None).await,
        allocation
    )
}
async fn expect_revoked(agent: &mut Socket, allocation: &Value) {
    assert_eq!(
        &receive(agent, Flow::AgentDown, "route.revoked", None).await,
        allocation
    )
}

#[tokio::test]
async fn disabled_and_ineligible_agents_receive_no_standby_capability() {
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    agent
        .send(Frame::text(message("route.allocate", control).to_string()))
        .await
        .unwrap();
    closed(&mut agent).await;
    check(&rig, &binding, false).await;

    let (standby, rig, _) = Standby::start(false).await;
    empty(&rig.app, request("GET", STATUS), 401)
        .await
        .error("unauthorized");
    let binding = rig.bind(1, None).await;
    let (mut agent, control) = rig.connect(1, &binding, false).await;
    let _relay = standby.open().await;
    let wait = ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    assert_eq!(wait, json!({"retry_after_ms":5000}));
    check(&rig, &binding, false).await;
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
async fn independent_credential_pins_and_strict_policy_precede_any_route() {
    let config = Config::new();
    let standby = Standby::new(&config);
    let data = Data::new();
    let launch = |agent| {
        dn7_server::control_plane_with_routes(
            &data.0,
            ORIGIN,
            None,
            agent,
            None,
            Some(&standby.path.0),
        )
    };
    assert!(matches!(
        launch(None).await,
        Err(dn7_server::StartupError::Routes)
    ));
    let original = &standby.config;
    let positional = json!([
        original["relay_id"],
        original["instance_id"],
        original["standby"],
        original["control"],
        original["peers"]
    ]);
    fs::write(standby.path.0.join("routes.json"), positional.to_string()).unwrap();
    assert!(matches!(
        launch(Some(&config.path.0)).await,
        Err(dn7_server::StartupError::Routes)
    ));
    for (field, value) in [
        ("control", json!(config.listen)),
        ("standby", json!(standby.control)),
        ("standby", json!("192.0.2.1:17446")),
        ("standby", json!("127.0.0.1:0")),
        ("standby", json!("[0:0:0:0:0:0:0:1]:17446")),
        ("standby", json!(config.listen)),
        ("extra", json!(true)),
        ("expires_at", json!(0)),
        ("expires_at", json!(null)),
        ("expires_at", json!(253402300800_u64)),
        ("expires_at", json!(123456.5)),
        ("expires_at", json!("1800000000")),
        ("peers", json!([])),
        (
            "peers",
            json!([[config.slots[0].id, original["peers"][0]["peer_id"]]]),
        ),
        (
            "peers",
            json!([{"installation_id":Uuid::new_v4(),"peer_id":Uuid::new_v4()}]),
        ),
        (
            "peers",
            json!([original["peers"][0],{"installation_id":config.slots[0].id,"peer_id":Uuid::new_v4()}]),
        ),
        (
            "peers",
            json!([original["peers"][0],{"installation_id":config.slots[1].id,"peer_id":original["peers"][0]["peer_id"]}]),
        ),
    ] {
        let mut bad = original.clone();
        bad[field] = value;
        fs::write(standby.path.0.join("routes.json"), bad.to_string()).unwrap();
        assert!(matches!(
            launch(Some(&config.path.0)).await,
            Err(dn7_server::StartupError::Routes)
        ));
    }
    let (standby, rig, _) = Standby::start(false).await;
    for (key, path) in [
        (&standby.unapproved, route::CONTROL_PATH),
        (&standby.key, CONTROL),
        (&rig.config.slots[0].control, route::CONTROL_PATH),
        (&standby.key, "/relay/v1/routes?other=1"),
    ] {
        assert!(
            timeout(WAIT, transport::dial(standby.control, key, path))
                .await
                .unwrap()
                .is_err()
        );
    }
    let mut before = rig.config.open(0, false).await;
    before
        .send(Frame::text(
            message("route.allocate", json!({})).to_string(),
        ))
        .await
        .unwrap();
    closed(&mut before).await;
    let mut relay = standby.open().await;
    relay
        .send(Frame::text(
            message("route.allocate", json!({})).to_string(),
        ))
        .await
        .unwrap();
    closed(&mut relay).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_writer_pressure_keeps_authenticated_standby_and_agent_control() {
    exercise_writer_pressure(false, Duration::from_millis(40)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delayed_release_observer_cannot_prolong_writer_pressure() {
    exercise_writer_pressure(true, Duration::from_millis(40)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_burst_cannot_displace_standby_controls_during_slow_writer_pressure() {
    exercise_writer_pressure(false, Duration::from_millis(350)).await;
}

async fn exercise_writer_pressure(delayed: bool, hold: Duration) {
    let (standby, rig, _) = Standby::start(false).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    let route = establish(&mut agent, &mut relay, &control, 1).await;
    let first = json!({"route":route,"sequence":"1"});
    transport::congested(&rig.data, &rig.app, &rig.owner, ORIGIN, hold, async {
        tokio::join!(
            ask(&mut relay, "route.renew", first.clone(), "route.renewed"),
            ask(&mut agent, "route.refresh", first, "route.refreshed"),
        );
    })
    .await;
    transport::congested(&rig.data, &rig.app, &rig.owner, ORIGIN, hold, async {
        notify(&mut agent, "route.release", route.clone()).await;
        if delayed {
            // Deschedule only this test driver past the 250 ms admission
            // deadline. The listener workers and SQLite owner remain live.
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(350));
        }
        expect_stop(&mut relay, &route).await;
    })
    .await;
    // Losing the Agent would also stop the Relay. Require an acknowledgement
    // on the original socket and a fresh epoch on the same two controls.
    let reply = rpc(
        &mut agent,
        "agent.heartbeat",
        json!({"control":control,"seq":"1"}),
    )
    .await;
    assert_eq!(reply["type"], "agent.received");
    assert_eq!(reply["payload"], json!({"control":control,"seq":"1"}));
    establish(&mut agent, &mut relay, &control, 2).await;
}

#[tokio::test]
async fn route_needs_both_proofs_and_independent_renewals_across_authenticated_links() {
    let (standby, rig, _) = Standby::start(false).await;
    let other = register(&rig.app, "routes-other@example.invalid").await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    let mut relay = standby.open().await;
    let open = allocate(&mut agent, &control, 1).await;
    let route = &open["route"];
    assert_eq!(route["peer_id"], standby.config["peers"][0]["peer_id"]);
    assert_eq!(route["instance_id"], standby.config["instance_id"]);
    assert_eq!(route["relay_id"], standby.config["relay_id"]);
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    check(&rig, &binding, false).await;
    for field in [
        "peer_id",
        "relay_id",
        "instance_id",
        "relay_control_id",
        "route_id",
    ] {
        let mut mismatch = open.clone();
        mismatch["route"][field] = json!(Uuid::new_v4());
        ask(&mut relay, "route.redeem", mismatch, "route.denied").await;
    }
    let bogus = json!({"route":route,"ticket":format!("dn7r1_{}","A".repeat(43))});
    ask(&mut relay, "route.redeem", bogus, "route.denied").await;
    let proof = prove(&mut relay, &open).await;
    check(&rig, &binding, false).await;
    ask(&mut relay, "route.redeem", open.clone(), "route.denied").await;
    let next = json!({"route":route,"sequence":"1"});
    ask(&mut relay, "route.renew", next.clone(), "route.denied").await;
    let fake = json!({"route":route,"challenge":format!("dn7c1_{}","A".repeat(43))});
    ask(&mut agent, "route.confirm", fake, "route.unavailable").await;
    check(&rig, &binding, false).await;
    let other_binding = rig.bind(1, None).await;
    let (mut second, _) = rig.connect(1, &other_binding, false).await;
    ask(
        &mut second,
        "route.confirm",
        proof.clone(),
        "route.unavailable",
    )
    .await;
    rig.action(&rig.owner, REVOKE, other_binding, 200).await;
    assert_eq!(
        &ask(&mut agent, "route.confirm", proof.clone(), "route.ready").await,
        route
    );
    ask(&mut agent, "route.confirm", proof, "route.unavailable").await;
    check(&rig, &binding, true).await;
    assert_eq!(status(&rig, &other).await, json!({"items":[]}));
    for (socket, kind, denied, success) in [
        (
            &mut agent,
            "route.refresh",
            "route.unavailable",
            "route.refreshed",
        ),
        (&mut relay, "route.renew", "route.denied", "route.renewed"),
    ] {
        ask(socket, kind, json!({"route":route,"sequence":"2"}), denied).await;
        ask(socket, kind, next.clone(), success).await;
        ask(socket, kind, next.clone(), denied).await;
    }
    let heartbeat = json!({"control":control,"seq":"1"});
    assert_eq!(
        rpc(&mut agent, "agent.heartbeat", heartbeat).await["type"],
        "agent.received"
    );
    notify(&mut agent, "route.release", route.clone()).await;
    expect_stop(&mut relay, route).await;
    check(&rig, &binding, false).await;
    assert_eq!(rig.list(&rig.owner).await["items"][0]["online"], true);
    let second = establish(&mut agent, &mut relay, &control, 2).await;
    notify(&mut relay, "route.lost", second.clone()).await;
    expect_revoked(&mut agent, &second).await;
    check(&rig, &binding, false).await;
}

#[tokio::test]
async fn control_reconnections_and_server_restart_never_reuse_an_epoch_or_proof() {
    let (standby, mut rig, _) = Standby::start(false).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    let initial = allocate(&mut agent, &control, 1).await;
    let proof = prove(&mut relay, &initial).await;

    let mut replacement = standby.open().await;
    closed(&mut relay).await;
    expect_revoked(&mut agent, &initial["route"]).await;
    ask(&mut agent, "route.confirm", proof, "route.unavailable").await;
    ask(
        &mut replacement,
        "route.redeem",
        initial.clone(),
        "route.denied",
    )
    .await;

    let second = establish(&mut agent, &mut replacement, &control, 2).await;
    assert_ne!(
        second["relay_control_id"],
        initial["route"]["relay_control_id"]
    );
    check(&rig, &binding, true).await;
    let (mut current, new_control) = rig.connect(0, &binding, false).await;
    closed(&mut agent).await;
    expect_stop(&mut replacement, &second).await;
    check(&rig, &binding, false).await;
    ask(
        &mut current,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    let third = establish(&mut current, &mut replacement, &new_control, 3).await;
    notify(&mut replacement, "route.lost", second.clone()).await;
    notify(&mut current, "route.release", second).await;
    let renewal = json!({"route":third,"sequence":"1"});
    ask(
        &mut current,
        "route.refresh",
        renewal.clone(),
        "route.refreshed",
    )
    .await;
    ask(
        &mut replacement,
        "route.renew",
        renewal.clone(),
        "route.renewed",
    )
    .await;
    check(&rig, &binding, true).await;
    rig.restart_with(true, Some(&standby.path)).await;
    check(&rig, &binding, false).await;
    let mut after = standby.open().await;
    ask(&mut after, "route.renew", renewal, "route.denied").await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let last = establish(&mut agent, &mut after, &control, 4).await;
    assert_ne!(last["relay_control_id"], third["relay_control_id"]);
    check(&rig, &binding, true).await;
    drop(after);
    expect_revoked(&mut agent, &last).await;
    check(&rig, &binding, false).await;
    assert_eq!(rig.list(&rig.owner).await["items"][0]["online"], true);
}

#[tokio::test]
async fn admin_suspension_retires_standby_and_agent_and_invalidates_status_access() {
    let (standby, rig, admin) = Standby::start(true).await;
    let admin = admin.unwrap();
    let operator = super::super::admin::Operator::login(&admin, "lead").await;
    let info = empty(&rig.app, rig.owner.request("GET", "auth/me"), 200).await;
    let owner = info.value["user"]["id"].as_str().unwrap();
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    let route = establish(&mut agent, &mut relay, &control, 1).await;
    check(&rig, &binding, true).await;
    operator.state(&admin, owner, 1, true, 204).await;
    let revoked = read(&mut agent, Direction::ControlReply).await;
    assert_eq!(revoked["type"], "agent.revoked");
    assert_eq!(revoked["payload"], control);
    expect_stop(&mut relay, &route).await;
    empty(&rig.app, rig.owner.request("GET", STATUS), 401)
        .await
        .error("unauthorized");
    ask(
        &mut relay,
        "route.renew",
        json!({"route":route,"sequence":"1"}),
        "route.denied",
    )
    .await;
}

#[tokio::test]
async fn owner_replacement_is_atomic_and_never_transfers_standby_to_the_new_installation() {
    let (standby, rig, _) = Standby::start(false).await;
    let old = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &old, false).await;
    let mut relay = standby.open().await;
    let active = establish(&mut agent, &mut relay, &control, 1).await;
    check(&rig, &old, true).await;
    let new = rig.bind(1, Some(&old)).await;
    assert_eq!(old["device_id"], new["device_id"]);
    assert_ne!(old["agent_id"], new["agent_id"]);
    check(&rig, &new, false).await;
    expect_stop(&mut relay, &active).await;
    assert_eq!(
        read(&mut agent, Direction::ControlReply).await["type"],
        "agent.revoked"
    );
    let (mut second, control) = rig.connect(1, &new, false).await;
    ask(&mut second, "route.allocate", control, "route.unavailable").await;
}

#[tokio::test]
async fn failed_readiness_transaction_closes_both_sockets_and_preserves_the_high_water_mark() {
    let (standby, rig, _) = Standby::start(false).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    let issued = allocate(&mut agent, &control, 1).await;
    let proof = prove(&mut relay, &issued).await;
    let db = rig.data.db();
    db.execute_batch(
        "CREATE TRIGGER abort_route BEFORE UPDATE ON agent_routes
        WHEN NEW.phase='ready' BEGIN SELECT RAISE(ABORT,'injected'); END;",
    )
    .unwrap();
    agent
        .send(Frame::text(
            message("route.confirm", proof.clone()).to_string(),
        ))
        .await
        .unwrap();
    closed(&mut agent).await;
    closed(&mut relay).await;
    db.execute_batch("DROP TRIGGER abort_route").unwrap();
    check(&rig, &binding, false).await;
    let row: (String, String) = db
        .query_row("SELECT route_epoch,phase FROM agent_routes", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(row, ("1".into(), "stopped".into()));
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    ask(&mut agent, "route.confirm", proof, "route.unavailable").await;
    let second = establish(&mut agent, &mut relay, &control, 2).await;
    drop(agent);
    expect_stop(&mut relay, &second).await;
    check(&rig, &binding, false).await;
}

#[tokio::test]
async fn persistent_epoch_is_an_unsigned_decimal_and_never_wraps() {
    let (standby, rig, _) = Standby::start(false).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    let first = allocate(&mut agent, &control, 1).await;
    notify(&mut agent, "route.release", first["route"].clone()).await;
    expect_stop(&mut relay, &first["route"]).await;
    let db = rig.data.db();
    for invalid in ["0", "001", "-1", "18446744073709551616", "1.5", "1e8"] {
        assert!(
            db.execute("UPDATE agent_routes SET route_epoch=?", [invalid])
                .is_err()
        );
    }
    db.execute(
        "UPDATE agent_routes SET route_epoch=?",
        [(u64::MAX - 1).to_string()],
    )
    .unwrap();
    let last = allocate(&mut agent, &control, u64::MAX).await;
    notify(&mut agent, "route.release", last["route"].clone()).await;
    expect_stop(&mut relay, &last["route"]).await;
    ask(&mut agent, "route.allocate", control, "route.unavailable").await;
    check(&rig, &binding, false).await;
}

#[tokio::test]
async fn budget_drain_evicts_standby_without_losing_agent_control_or_reusing_an_epoch() {
    let agents = Config::new();
    let standby = Standby::new(&agents);
    let budget = crate::admin::node::policy(&standby.config, 12);
    let (rig, admin) = Rig::with_policy(true, agents, Some(&standby.path), Some(&budget)).await;
    let lead = crate::admin::node::Lead::new(admin.unwrap()).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = standby.open().await;
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    lead.open().await;
    let route = establish(&mut agent, &mut relay, &control, 1).await;
    check(&rig, &binding, true).await;
    assert_eq!(lead.mode("drain").await["mode"], "drain");
    expect_revoked(&mut agent, &route).await;
    expect_stop(&mut relay, &route).await;
    check(&rig, &binding, false).await;
    ask(
        &mut agent,
        "route.allocate",
        control.clone(),
        "route.unavailable",
    )
    .await;
    assert_eq!(lead.mode("stop").await["mode"], "locked");
    lead.open().await;
    let fresh = establish(&mut agent, &mut relay, &control, 2).await;
    assert_ne!(fresh["route_id"], route["route_id"]);
    check(&rig, &binding, true).await;
    assert_eq!(lead.mode("stop").await["mode"], "locked");
    expect_revoked(&mut agent, &fresh).await;
    expect_stop(&mut relay, &fresh).await;
    check(&rig, &binding, false).await;
}
