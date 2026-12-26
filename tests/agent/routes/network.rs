//! The network control link shares neither a listener nor keys with standby.
use super::*;
use dn7_protocol::network::v1::{
    self as wire, Action,
    Direction::{Down, Up},
    Notice,
};

struct Fixture {
    standby: Standby,
    addr: SocketAddr,
    key: TlsConnector,
    unapproved: TlsConnector,
    _dir: Data,
}

impl Fixture {
    fn new() -> (Config, Self) {
        let agents = Config::new();
        let fixture = Self::for_agents(&agents);
        (agents, fixture)
    }
    fn for_agents(agents: &Config) -> Self {
        let mut standby = Standby::new(agents);
        let dir = Data(standby.path.0.join("network"));
        fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        let ca = transport::authority(&dir, "control-ca.der", "control");
        let name = format!(
            "{}.network",
            standby.config["instance_id"].as_str().unwrap()
        );
        let key = transport::named_client(&ca, Some(dir.0.join("instance.der")), Some(&name));
        let unapproved = transport::named_client(&ca, None, Some(&name));
        let addr = loop {
            let port = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            if port != agents.listen && port != standby.control && port.port() != 17446 {
                break port;
            }
        };
        standby.config["region"] = json!("mainland");
        standby.config["network_control"] = json!(addr);
        configure(&standby.config, &standby);
        Self {
            standby,
            addr,
            key,
            unapproved,
            _dir: dir,
        }
    }
    async fn open(&self) -> Socket {
        timeout(
            WAIT,
            transport::dial(self.addr, &self.key, wire::CONTROL_PATH),
        )
        .await
        .unwrap()
        .unwrap()
    }
}

fn configure(config: &Value, standby: &Standby) {
    fs::write(standby.path.0.join("routes.json"), config.to_string()).unwrap();
}
async fn receive_notice(s: &mut Socket) -> Notice {
    let msg = timeout(WAIT, s.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    wire::decode(Down, msg.as_bytes()).unwrap()
}
async fn reply(s: &mut Socket, notice: Notice) {
    let frame = wire::encode(Up, &notice).unwrap();
    s.send(Frame::text(String::from_utf8(frame).unwrap()))
        .await
        .unwrap();
}
async fn barrier(s: &mut Socket) {
    let notice = receive_notice(s).await;
    assert!(notice.change.is_none());
    reply(s, notice).await;
}

#[tokio::test]
async fn network_role_isolated_by_authority_instance_path_partition_and_listener() {
    let (agents, f) = Fixture::new();
    let data = Data::new();
    for (k, v) in [
        ("instance_id", json!(Uuid::new_v4())),
        ("network_control", json!(f.standby.control)),
        ("network_control", json!("0.0.0.0:17000")),
        ("network_control", json!("127.0.0.1:443")),
        ("network_control", json!("[::1]:18448")),
        ("network_control", Value::Null),
        ("region", Value::Null),
    ] {
        let mut cfg = f.standby.config.clone();
        cfg[k] = v;
        configure(&cfg, &f.standby);
        assert!(matches!(
            dn7_server::control_plane_with_routes(
                &data.0,
                ORIGIN,
                None,
                Some(&agents.path.0),
                None,
                Some(&f.standby.path.0)
            )
            .await,
            Err(dn7_server::StartupError::Routes)
        ));
    }
    configure(&f.standby.config, &f.standby);
    let (_rig, _) = Rig::configured(false, agents, Some(&f.standby.path)).await;
    for (key, path) in [
        (&f.unapproved, wire::CONTROL_PATH),
        (&f.standby.key, wire::CONTROL_PATH),
        (&f.key, route::CONTROL_PATH),
        (&f.key, "/network/v1/control?debug=1"),
    ] {
        assert!(
            timeout(WAIT, transport::dial(f.addr, key, path))
                .await
                .unwrap()
                .is_err()
        );
    }
    let mut first = transport::dial(f.addr, &f.key, wire::CONTROL_PATH)
        .await
        .unwrap();
    let fresh = receive_notice(&mut first).await;
    let mut duplicate = transport::dial(f.addr, &f.key, wire::CONTROL_PATH)
        .await
        .unwrap();
    closed(&mut duplicate).await;
    let mut forged = fresh;
    forged.carrier.instance_id = Uuid::new_v4().to_string().parse().unwrap();
    reply(&mut first, forged).await;
    closed(&mut first).await;
}

async fn read_page(rig: &Rig, path: &str) -> Value {
    empty(&rig.app, rig.owner.request("GET", path), 200)
        .await
        .value
}
async fn apply(rig: &Rig, path: &str, body: &Value, version: u64, status: u16) -> Value {
    json_req(
        &rig.app,
        rig.owner.change("PUT", path, version),
        body.clone(),
        status,
    )
    .await
    .value
}

#[tokio::test]
async fn removed_carrier_retires_offline_and_only_a_proved_successor_rebinds_the_request() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let (agents, mut old) = Fixture::new();
    let new = Fixture::for_agents(&agents);
    old.standby.config["expires_at"] = json!(now() + 86_400);
    configure(&old.standby.config, &old.standby);
    let (mut rig, _) = Rig::configured(false, agents, Some(&old.standby.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = old.standby.open().await;
    establish(&mut agent, &mut relay, &control, 1).await;
    let network = json_req(
        &rig.app,
        rig.owner.change("POST", "networks", 1),
        json!({"name":"local","region":"mainland"}),
        200,
    )
    .await
    .value;
    let path = format!(
        "networks/{}/requests",
        network["items"][0]["id"].as_str().unwrap()
    );
    let mut request = binding.clone();
    request["requested"] = json!(true);
    request["confirm"] = json!(true);
    apply(&rig, &path, &request, 2, 200).await;
    let mut notices = old.open().await;
    let initial = receive_notice(&mut notices).await;
    assert_eq!(initial.change.unwrap().action, Action::Recheck);
    reply(&mut notices, initial).await;
    barrier(&mut notices).await;
    let before = read_page(&rig, &path).await;
    assert_eq!(before["items"][0]["delivery"], "acknowledged");
    drop((agent, relay, notices));

    // Advance only the stopped fixture's expiry relative to UTC. The new
    // configuration omits the old listener and the Agent remains offline.
    rig.restart_after(true, Some(&new.standby.path), |data| {
        assert_eq!(
            data.db()
                .execute(
                    "UPDATE route_retirements SET expires_at=? WHERE retired=0",
                    [now() - 1]
                )
                .unwrap(),
            1
        );
    })
    .await;
    let offline = read_page(&rig, &path).await;
    assert_eq!(offline["items"][0]["delivery"], "unassigned");
    assert_eq!(
        offline["items"][0]["requested_at"],
        before["items"][0]["requested_at"]
    );
    rig.restart_with(true, Some(&new.standby.path)).await;
    assert_eq!(read_page(&rig, &path).await, offline);

    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = new.standby.open().await;
    let open = allocate(&mut agent, &control, 2).await;
    assert_eq!(open["route"]["relay_id"], new.standby.config["relay_id"]);
    let proof = prove(&mut relay, &open).await;
    assert_eq!(read_page(&rig, &path).await, offline);
    ask(&mut agent, "route.confirm", proof, "route.ready").await;
    assert_eq!(
        read_page(&rig, &path).await["items"][0]["delivery"],
        "pending"
    );
    let mut notices = new.open().await;
    let notice = receive_notice(&mut notices).await;
    assert_eq!(notice.change.unwrap().action, Action::Recheck);
    reply(&mut notices, notice).await;
    barrier(&mut notices).await;
    let after = read_page(&rig, &path).await;
    assert_eq!(after["items"], before["items"]);
    assert_eq!(after["forwarding"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_notices_and_correlated_receipts_survive_http_writer_pressure() {
    let (agents, f) = Fixture::new();
    let (rig, _) = Rig::configured(false, agents, Some(&f.standby.path)).await;
    let binding = rig.bind(0, None).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = f.standby.open().await;
    establish(&mut agent, &mut relay, &control, 1).await;
    let created = json_req(
        &rig.app,
        rig.owner.change("POST", "networks", 1),
        json!({"name":"local","region":"mainland"}),
        200,
    )
    .await
    .value;
    let id = created["items"][0]["id"].as_str().unwrap();
    let path = format!("networks/{id}/requests");
    let mut input = binding;
    input["requested"] = json!(true);
    input["confirm"] = json!(true);
    apply(&rig, &path, &input, 2, 200).await;
    let hold = Duration::from_millis(350);
    let (mut peer, notice) =
        transport::congested(&rig.data, &rig.app, &rig.owner, ORIGIN, hold, async {
            let mut socket = f.open().await;
            let notice = receive_notice(&mut socket).await;
            (socket, notice)
        })
        .await;
    let change = notice.change.unwrap();
    assert_eq!(change.network_id.to_string(), id);
    assert_eq!(change.action, Action::Recheck);
    transport::congested(&rig.data, &rig.app, &rig.owner, ORIGIN, hold, async {
        reply(&mut peer, notice).await;
        barrier(&mut peer).await;
    })
    .await;
    let page = read_page(&rig, &path).await;
    assert_eq!(page["items"][0]["delivery"], "acknowledged");
    assert_eq!(page["forwarding"], false);
}

#[tokio::test]
async fn owner_intent_requires_ready_device_and_pinned_receipts_never_grant_membership() {
    let (agents, f) = Fixture::new();
    let (rig, _) = Rig::configured(false, agents, Some(&f.standby.path)).await;
    let rig = &rig;
    let mut first = f.open().await;
    let s = &mut first;
    barrier(s).await;
    let other = register(&rig.app, "other@example.invalid").await;
    let binding = rig.bind(0, None).await;
    let new = json_req(
        &rig.app,
        rig.owner.change("POST", "networks", 1),
        json!({"name":"local","region":"mainland"}),
        200,
    )
    .await
    .value;
    let network = &new["items"][0]["id"];
    let path = format!("networks/{}/requests", network.as_str().unwrap());
    let lookup = format!("{path}/candidates");
    empty(&rig.app, other.request("GET", &lookup), 404).await;
    assert_eq!(
        read_page(rig, &lookup).await,
        json!({"network_id":network,"revision":2,"forwarding":false,"items":[]})
    );
    let mut input = binding.clone();
    input["requested"] = json!(true);
    input["confirm"] = json!(true);
    empty(&rig.app, other.request("GET", &path), 404).await;
    json_req(&rig.app, other.change("PUT", &path, 2), input.clone(), 404).await;
    apply(rig, &path, &input, 2, 503).await;
    let (mut agent, control) = rig.connect(0, &binding, false).await;
    let mut relay = f.standby.open().await;
    establish(&mut agent, &mut relay, &control, 1).await;
    assert_eq!(
        read_page(rig, &lookup).await,
        json!({"network_id":network,"revision":2,"forwarding":false,"items":[binding]})
    );
    for (name, value, status) in [
        ("confirm", json!(false), 400),
        ("device_id", json!(Uuid::new_v4()), 404),
        ("agent_id", json!(Uuid::new_v4()), 404),
        ("relay_id", f.standby.config["relay_id"].clone(), 400),
    ] {
        let mut invalid = input.clone();
        invalid[name] = value;
        apply(rig, &path, &invalid, 2, status).await;
    }
    apply(rig, &path, &input, 1, 412).await;
    let updated = apply(rig, &path, &input, 2, 200).await;
    assert_eq!(updated["revision"], 3);
    assert_eq!(
        read_page(rig, &lookup).await,
        json!({"network_id":network,"revision":3,"forwarding":false,"items":[]})
    );
    assert_eq!(updated["forwarding"], false);
    assert_eq!(updated, apply(rig, &path, &input, 3, 200).await);
    let mut attempt = receive_notice(s).await;
    let change = attempt.change.unwrap();
    assert_eq!(change.action, Action::Recheck);
    assert_eq!(&json!(change.network_id), network);
    assert_eq!(
        read_page(rig, &path).await["items"][0]["delivery"],
        "pending"
    );
    let request = attempt.request_id;
    attempt.request_id = Uuid::new_v4().try_into().unwrap();
    reply(s, attempt).await;
    closed(s).await;
    assert_eq!(
        read_page(rig, &path).await["items"][0]["delivery"],
        "pending"
    );
    let mut retry = f.open().await;
    let sent = receive_notice(&mut retry).await;
    assert_ne!(sent.request_id, request);
    assert_eq!(sent.change, Some(change));
    reply(&mut retry, sent).await;
    barrier(&mut retry).await;
    let page = read_page(rig, &path).await;
    assert_eq!(page["items"][0]["delivery"], "acknowledged");
    assert_eq!(page["forwarding"], false);
    let after = format!("{path}?after={}", binding["agent_id"].as_str().unwrap());
    assert_eq!(read_page(rig, &after).await["items"], json!([]));
    empty(
        &rig.app,
        rig.owner.request("GET", &format!("{path}?after=bad")),
        400,
    )
    .await;
    retry.close(None).await.unwrap();
    closed(&mut retry).await;
    let mut replay = f.open().await;
    let replayed = receive_notice(&mut replay).await;
    assert_eq!(replayed.change, Some(change));
    assert_ne!(replayed.request_id, sent.request_id);
    input["requested"] = json!(false);
    let removal = apply(rig, &path, &input, 3, 200).await;
    assert_eq!(removal["revision"], 4);
    assert_eq!(
        read_page(rig, &lookup).await,
        json!({"network_id":network,"revision":4,"forwarding":false,"items":[binding]})
    );
    reply(&mut replay, replayed).await;
    let last = receive_notice(&mut replay).await;
    assert_eq!(last.change.unwrap().action, Action::Withdraw);
    assert!(last.change.unwrap().revision > change.revision);
    reply(&mut replay, last).await;
    barrier(&mut replay).await;
    assert_eq!(read_page(rig, &path).await["items"], json!([]));
    assert_eq!(
        rig.data
            .db()
            .query_row("SELECT count(*) FROM network_deliveries", [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
    check(rig, &binding, true).await;
}
