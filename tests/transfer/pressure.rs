//! Real mTLS control peers and synthetic uploads only. A full sweep can be
//! requested through DN7_METERING_PRESSURE=1. CI exercises the same path
//! with two owners to avoid registering a hundred accounts on every run.
use super::*;
use crate::{agent::Paired, metering, terminal};
use dn7_protocol::{
    metering::v1::{self as wire, Body as MeterBody, Kind},
    types::UtcTimestamp,
    v1::{control::ServerMessage as TerminalReply, http, session::SessionState},
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct MeterPeer {
    role: wire::Open,
    identity: TlsConnector,
    address: SocketAddr,
}
impl MeterPeer {
    async fn connect(&self) -> metering::Channel {
        let mut socket = transport::dial(self.address, &self.identity, wire::CONTROL_PATH)
            .await
            .unwrap();
        let open = metering::message(MeterBody::Open(self.role));
        metering::write(&mut socket, &open).await;
        let ready = metering::read(&mut socket).await;
        assert!(ready.is_reply_to(&open));
        let MeterBody::Ready(control) = ready.body else {
            panic!("meter unavailable")
        };
        metering::Channel { socket, control }
    }
}
fn meters(data: &Data, configs: [&Value; 2]) -> (Data, [MeterPeer; 2]) {
    let dir = Data::new();
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let ca = transport::authority(&dir, "control-ca.der", "control");
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let end = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        + 3_600_000;
    let mut entries = Vec::new();
    let peers = configs.map(|input| {
        let role: wire::Open = serde_json::from_value(json!({
            "relay_id": input["relay_id"], "instance_id": input["instance_id"]
        }))
        .unwrap();
        let name = format!("{}.meter", role.instance_id);
        let leaf = dir.0.join(format!("{}.der", role.instance_id));
        let identity = transport::named_client(&ca, Some(leaf), Some(&name));
        let budgets = input["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                json!({
                    "owner_id": b["owner_id"], "budget_ref": b["budget_ref"],
                    "bps": 5_000_000, "burst_bytes": "156250", "high_bytes": "10485760",
                    "expires_at": UtcTimestamp::from_unix_millis(end).unwrap()
                })
            })
            .collect::<Vec<_>>();
        entries.push(json!({
            "relay_id": role.relay_id, "instance_id": role.instance_id, "budgets": budgets
        }));
        MeterPeer {
            role,
            identity,
            address,
        }
    });
    fs::write(
        dir.0.join("metering.json"),
        json!({"control":address,"instances":entries}).to_string(),
    )
    .unwrap();
    fs::write(
        data.0.join("membership.json"),
        json!({"free":{"monthly_high_speed_bytes":"10485760"},"pro":{},"ultra":{}}).to_string(),
    )
    .unwrap();
    (dir, peers)
}

async fn issue(app: &Router, user: &Browser, resource: &str, request: Value) -> Vec<u8> {
    let post = secure(user.request("POST", resource))
        .header("idempotency-key", Uuid::new_v4().to_string());
    serde_json::to_vec(&json_req(app, post, request, 201).await.value).unwrap()
}
async fn wait_online(app: &Router, user: &Browser, resource: &str) {
    timeout(WAIT, async {
        loop {
            let req = secure(user.request("GET", &format!("{resource}/capabilities")));
            if empty(app, req, 200).await.value["items"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
            {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}
fn stats(mut micros: Vec<u128>) -> (u128, u128, u128) {
    micros.sort_unstable();
    let n = micros.len();
    (
        micros.iter().sum::<u128>() / n as u128,
        micros[(95 * n).div_ceil(100) - 1],
        micros[(99 * n).div_ceil(100) - 1],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_progress_with_live_terminal_and_agent() {
    exercise(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_writer_pressure_keeps_terminal_upload_meter_and_heartbeat() {
    exercise(Some(Duration::from_millis(40))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_burst_cannot_displace_concurrent_renewals_during_slow_writer_pressure() {
    exercise(Some(Duration::from_millis(350))).await;
}

async fn exercise(pressure: Option<Duration>) {
    let full = pressure.is_none() && std::env::var("DN7_METERING_PRESSURE").is_ok_and(|v| v == "1");
    let sizes: &[usize] = if full { &[10, 32, 64, 100] } else { &[2] };
    let paired = Paired::prepare().await;
    let data = paired.data();
    let app = data.router();
    let (operator, target) = transport::asset(&app, "edge.example.invalid").await;
    let relay = terminal::Relay::new(target.clone());
    let terminal_cfg: Value =
        serde_json::from_slice(&fs::read(relay.dir.0.join("relay.json")).unwrap()).unwrap();
    let mut owners = Vec::new();
    let mut bindings = Vec::new();
    for i in 0..*sizes.last().unwrap() {
        let (owner, mut binding) =
            transport::asset_for(&app, "127.0.0.1", &format!("upload-{i}@example.invalid")).await;
        binding["budget_ref"] = json!(format!("file-{i}"));
        binding["operations"] = json!(["upload"]);
        binding["max_bytes"] = json!("10485760");
        owners.push(owner);
        bindings.push(binding);
    }
    drop(app);
    let mut files = Files::new(bindings[0].clone(), json!(["upload"]));
    files.config["bindings"] = json!(bindings);
    approve(&mut files.config);
    fs::write(files.dir.0.join("transfer.json"), files.config.to_string()).unwrap();
    let (directory, [file_meter, term_meter]) = meters(data, [&files.config, &terminal_cfg]);
    let (app, server) = dn7_server::control_plane_with_options(
        &data.0,
        HTTPS,
        dn7_server::ControlDirectories {
            relay: Some(&relay.dir.0),
            agents: Some(&paired.config().0),
            files: Some(&files.dir.0),
            metering: Some(&directory.0),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let service = tokio::spawn(server.run());
    let mut file_meter = if let Some(hold) = pressure {
        transport::congested(data, &app, &operator, HTTPS, hold, file_meter.connect()).await
    } else {
        file_meter.connect().await
    };
    let mut term_meter = term_meter.connect().await;
    let mut upload = files.open().await;
    let mut terminal = relay.open().await;
    let (mut agent, control) = paired.connect().await;
    wait_online(&app, &owners[0], "transfers").await;
    wait_online(&app, &operator, "sessions").await;
    let request = json!({"device_id":target["device_id"],"identity_id":target["identity_id"],
        "purpose":"terminal","terminal":{"cols":137,"rows":43}});
    let ticket = http::decode_issued(&issue(&app, &operator, "sessions", request).await).unwrap();
    let grant = terminal::accept(&mut terminal, &ticket).await;
    terminal::advance(&mut terminal, &grant, SessionState::Connecting, 1).await;
    term_meter
        .acquire(&term_meter.task(grant.session_id, Kind::Terminal))
        .await;
    terminal::advance(&mut terminal, &grant, SessionState::Ready, 2).await;
    let mut active = Vec::new();
    let mut seq = 0_u64;
    for &n in sizes {
        for i in active.len()..n {
            let b = &bindings[i];
            let req = json!({"device_id":b["device_id"],"identity_id":b["identity_id"],
                "operation":"upload","path":"sample.bin","upload_bytes":"10485760"});
            let ticket = v1::decode(&issue(&app, &owners[i], "transfers", req).await).unwrap();
            let Control::Granted(g) = exchange(&mut upload, &redeem(&ticket)).await else {
                panic!("upload refused")
            };
            ack(&mut upload, &progress(&g, 1, Phase::Streaming, 0)).await;
            let mut task = file_meter.task(g.transfer_id, Kind::Upload);
            task.budget_ref = g.budget_ref.clone();
            let meter = file_meter.acquire(&task).await;
            active.push((g, meter, 1u64));
        }
        if let Some(hold) = pressure {
            seq += 1;
            let request = renewal(&active[0].0, 1);
            let scope = active[0].1.allocation.scope;
            transport::congested(data, &app, &operator, HTTPS, hold, async {
                let (upload_reply, terminal_reply, meter_reply, ()) = tokio::join!(
                    exchange(&mut upload, &request),
                    terminal::exchange(&mut terminal, terminal::renewal(&grant, seq)),
                    file_meter.call(MeterBody::Renew(scope)),
                    Paired::heartbeat(&mut agent, &control, seq)
                );
                assert!(matches!(upload_reply, Control::Renewed(_)));
                assert!(matches!(terminal_reply, TerminalReply::Renewed(_)));
                assert!(matches!(meter_reply,MeterBody::Renewed(g) if g.scope==scope));
            })
            .await;
        }
        let mut replies = Vec::new();
        let mut terminals = Vec::new();
        let mut heartbeats = Vec::new();
        let started = Instant::now();
        for _ in 0..if full { 8 } else { 1 } {
            for (i, (file, _, index)) in active.iter_mut().enumerate() {
                let bytes = *index * v1::BLOCK_BYTES as u64;
                *index += 1;
                let msg = progress(file, *index, Phase::Streaming, bytes);
                let measure = async {
                    let start = Instant::now();
                    ack(&mut upload, &msg).await;
                    replies.push(start.elapsed().as_micros());
                };
                if i % 10 == 0 {
                    seq += 1;
                    tokio::join!(
                        measure,
                        async {
                            let start = Instant::now();
                            let reply =
                                terminal::exchange(&mut terminal, terminal::renewal(&grant, seq))
                                    .await;
                            terminals.push(start.elapsed().as_micros());
                            assert!(matches!(reply, TerminalReply::Renewed(_)));
                        },
                        async {
                            let start = Instant::now();
                            Paired::heartbeat(&mut agent, &control, seq).await;
                            heartbeats.push(start.elapsed().as_micros());
                        }
                    );
                } else {
                    measure.await;
                }
            }
        }
        let rate = replies.len() as f64 / started.elapsed().as_secs_f64();
        eprintln!(
            "rpc files={n} samples={} reports_per_s={rate:.2} avg_p95_p99_us file={:?} terminal={:?} heartbeat={:?}",
            replies.len(),
            stats(replies),
            stats(terminals),
            stats(heartbeats)
        );
    }
    for (file, meter, index) in active {
        let bytes = (index - 1) * v1::BLOCK_BYTES as u64;
        ack(
            &mut upload,
            &progress(&file, index + 1, Phase::Failed, bytes),
        )
        .await;
        file_meter.report(&meter, 1, bytes, 0, true).await;
        file_meter.settle(&meter, 1, bytes, 0).await;
    }
    if let Some(hold) = pressure {
        let prior = file_meter.control.control_id.to_string();
        transport::congested(data, &app, &operator, HTTPS, hold, async move {
            drop(file_meter);
            let reader = data.db();
            while !reader
                .query_row(
                    "SELECT closed FROM meter_generations WHERE control_id=?",
                    [&prior],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap()
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        // Retiring the file generation must leave the terminal usable.
        assert!(matches!(
            terminal::exchange(&mut terminal, terminal::renewal(&grant, seq + 1)).await,
            TerminalReply::Renewed(_)
        ));
    }
    service.abort();
    let _ = service.await;
}
