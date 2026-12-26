//! Independent loopback mTLS WebSocket peers, real account and inventory
//! transactions, native Core requests and the durable file task journal.
mod admission;
mod host_keys;
mod pressure;
mod reconciliation;
mod traffic;
use super::transport::{self, Socket};
use super::*;
use dn7_protocol::{
    transfer::v1::{
        self, Body as Control, Direction, Grant, Issued, Message, Operation, Phase, Redeem, Renew,
        Report, Status, TransferId,
    },
    types::{ByteCount, SequenceNumber},
};
use futures_util::{SinkExt, StreamExt};
use std::{
    net::{SocketAddr, TcpListener},
    os::unix::fs::DirBuilderExt,
    time::Duration,
};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message as Frame;

const WAIT: Duration = Duration::from_secs(3);
const HTTPS: &str = "https://localhost:5173";

fn secure(mut builder: Builder) -> Builder {
    builder
        .headers_mut()
        .unwrap()
        .insert(header::ORIGIN, HTTPS.parse().unwrap());
    builder
}

/// Simulate the independent, trusted enrollment tool. Only the resulting
/// reference reaches Server. The fixture has neither SSH keys nor real data.
fn approve(config: &mut Value) {
    let snapshot = config.clone();
    for target in config["bindings"].as_array_mut().unwrap() {
        let ops: Vec<Operation> = serde_json::from_value(target["operations"].clone()).unwrap();
        let binding = dn7_protocol::transfer::enrollment::Binding {
            relay_id: serde_json::from_value(snapshot["relay_id"].clone()).unwrap(),
            instance_id: snapshot["instance_id"].as_str().unwrap(),
            data: snapshot["data"].as_str().unwrap().parse().unwrap(),
            control: snapshot["control"].as_str().unwrap().parse().unwrap(),
            origin: HTTPS,
            device_id: serde_json::from_value(target["device_id"].clone()).unwrap(),
            device_version: target["device_version"].as_u64().unwrap(),
            identity_id: serde_json::from_value(target["identity_id"].clone()).unwrap(),
            identity_version: target["identity_version"].as_u64().unwrap(),
            host: target["host"].as_str().unwrap(),
            port: target["port"].as_u64().unwrap().try_into().unwrap(),
            username: target["username"].as_str().unwrap(),
            kind: target["kind"].as_str().unwrap(),
            algorithm: target["algorithm"].as_str().unwrap(),
            fingerprint: target["fingerprint"].as_str().unwrap(),
            budget_ref: target["budget_ref"].as_str().unwrap(),
            operations: &ops,
            max_bytes: serde_json::from_value(target["max_bytes"].clone()).unwrap(),
        };
        target["root_ref"] = json!(
            binding
                .reference("/test-root", "ssh-ed25519 example")
                .unwrap()
        );
    }
}

struct Files {
    dir: Data,
    identity: TlsConnector,
    stranger: TlsConnector,
    control: SocketAddr,
    config: Value,
}
impl Files {
    fn new(mut binding: Value, operations: Value) -> Self {
        let dir = Data::new();
        fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        let ca = transport::authority(&dir, "control-ca.der", "control");
        let identity = transport::client(&ca, Some(dir.0.join("instance.der")));
        let stranger = transport::client(&ca, None);
        let control = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        binding["operations"] = operations;
        binding["max_bytes"] = json!("10485760");
        let mut config = json!({"control":control,"data":"127.0.0.1:17445","relay_id":Uuid::new_v4(),
            "instance_id":Uuid::new_v4(),"bindings":[binding]});
        approve(&mut config);
        fs::write(dir.0.join("transfer.json"), config.to_string()).unwrap();
        Self {
            dir,
            identity,
            stranger,
            control,
            config,
        }
    }
    async fn launch(
        &self,
        data: &Data,
    ) -> Result<(Router, dn7_server::Controller), dn7_server::StartupError> {
        dn7_server::control_plane_with_transfers(&data.0, HTTPS, None, None, Some(&self.dir.0))
            .await
    }
    async fn open(&self) -> Socket {
        timeout(
            WAIT,
            transport::dial(self.control, &self.identity, v1::CONTROL_PATH),
        )
        .await
        .unwrap()
        .unwrap()
    }
}

struct Rig {
    data: Data,
    files: Files,
    alice: Browser,
    other: Browser,
    app: Router,
    admin: Option<Router>,
    service: JoinHandle<std::io::Result<()>>,
}

#[tokio::test]
async fn service_overview_separates_file_relay_connectivity_from_terminal_control() {
    let rig = Rig::build(json!(["download"]), true).await;
    let admin = rig.admin.as_ref().unwrap();
    let lead = crate::admin::Operator::login(admin, "lead").await;
    let legacy = lead.overview(admin).await;
    assert!(legacy.get("file_relay").is_none());
    assert_eq!(legacy["relay"]["configured"], false);
    let off = lead.services(admin).await;
    assert_eq!(
        off["file_relay"],
        json!({"configured":true,"connected":false})
    );
    let peer = rig.online().await;
    let online = lead.services(admin).await;
    let summary = lead.health(admin).await;
    assert_eq!(summary["health"]["file_admission"], "legacy");
    assert!(summary["health"]["terminal_admission"].is_null());
    assert_eq!(online["relay"], legacy["relay"]);
    assert_eq!(
        online["file_relay"],
        json!({"configured":true,"connected":true})
    );
    drop(peer);
    timeout(WAIT, async {
        while lead.services(admin).await["file_relay"]["connected"] != false {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
impl Drop for Rig {
    fn drop(&mut self) {
        self.service.abort()
    }
}

impl Rig {
    async fn new() -> Self {
        Self::build(json!(["list", "download", "upload"]), false).await
    }
    async fn build(operations: Value, managed: bool) -> Self {
        Self::configured(operations, managed, false).await
    }
    async fn configured(operations: Value, managed: bool, review: bool) -> Self {
        let data = Data::new();
        if managed {
            super::admin::provision(&data, "lead", "administrator").await;
        }
        let app = data.router();
        let (alice, mut binding) = transport::asset(&app, "127.0.0.1").await;
        if review {
            binding["require_owner_confirmation"] = json!(true);
        }
        let other = register(&app, "other@example.invalid").await;
        drop(app);
        let files = Files::new(binding, operations);
        let (app, controller) = files.launch(&data).await.unwrap();
        let admin = if managed {
            Some(super::admin::management(&controller).await)
        } else {
            None
        };
        let service = tokio::spawn(controller.run());
        Self {
            data,
            files,
            alice,
            other,
            app,
            admin,
            service,
        }
    }
    fn binding(&self) -> &Value {
        &self.files.config["bindings"][0]
    }
    fn request(&self, op: &str) -> Value {
        let binding = self.binding();
        let mut body = json!({"device_id":binding["device_id"],"identity_id":binding["identity_id"],
            "operation":op,"path":"资料/report%20.log"});
        if op == "list" {
            body["path"] = json!("");
        }
        if op == "upload" {
            body["upload_bytes"] = json!("19");
        }
        body
    }
    async fn capabilities(&self, user: &Browser) -> Value {
        empty(
            &self.app,
            secure(user.request("GET", "transfers/capabilities")),
            200,
        )
        .await
        .value["items"]
            .clone()
    }
    async fn online(&self) -> Socket {
        let socket = self.files.open().await;
        timeout(WAIT, async {
            while self.capabilities(&self.alice).await == json!([]) {
                sleep(Duration::from_millis(5)).await
            }
        })
        .await
        .unwrap();
        socket
    }
    fn post(&self, user: &Browser, path: &str, key: Uuid) -> Builder {
        secure(user.request("POST", path)).header("idempotency-key", key.to_string())
    }
    async fn create(&self, key: Uuid, request: Value) -> Issued {
        let result = json_req(
            &self.app,
            self.post(&self.alice, "transfers", key),
            request,
            201,
        )
        .await;
        v1::decode(&serde_json::to_vec(&result.value).unwrap()).unwrap()
    }
    async fn issue(&self, op: &str) -> Issued {
        self.create(Uuid::new_v4(), self.request(op)).await
    }
    async fn status(&self, id: TransferId, method: &str) -> Status {
        let reply = empty(
            &self.app,
            secure(self.alice.request(method, &format!("transfers/{id}"))),
            200,
        )
        .await;
        v1::decode(&serde_json::to_vec(&reply.value).unwrap()).unwrap()
    }
    async fn get(&self, id: TransferId) -> Status {
        self.status(id, "GET").await
    }
    async fn cancel(&self, id: TransferId) -> Status {
        self.status(id, "DELETE").await
    }
}

fn packet(body: Control) -> Message {
    Message {
        request_id: Some(Uuid::new_v4().try_into().unwrap()),
        body,
    }
}
fn redeem(issued: &Issued) -> Message {
    packet(Control::Redeem(Redeem {
        transfer_id: issued.transfer_id,
        operation: issued.operation,
        ticket: issued.ticket.expose().parse().unwrap(),
    }))
}
async fn write(socket: &mut Socket, message: &Message) {
    let data = v1::encode_control(Direction::Up, message).unwrap();
    socket
        .send(Frame::text(String::from_utf8(data).unwrap()))
        .await
        .unwrap();
}
async fn read(socket: &mut Socket) -> Message {
    let frame = timeout(WAIT, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Frame::Text(bytes) = frame else {
        panic!("unexpected frame")
    };
    v1::decode_control(Direction::Down, bytes.as_bytes()).unwrap()
}
async fn exchange(socket: &mut Socket, request: &Message) -> Control {
    write(socket, request).await;
    let reply = read(socket).await;
    assert!(reply.is_reply_to(request));
    reply.body
}
async fn deny(socket: &mut Socket, request: &Message) {
    assert!(matches!(
        exchange(socket, request).await,
        Control::Denied(_)
    ))
}
async fn accept(socket: &mut Socket, issued: &Issued) -> Grant {
    let Control::Granted(g) = exchange(socket, &redeem(issued)).await else {
        panic!("grant rejected")
    };
    assert!(g.root_ref.starts_with("f1."));
    assert_eq!(g.budget_ref, "example-budget");
    assert_eq!(g.device_version.get(), 1);
    assert_eq!(g.identity_version.get(), 1);
    assert_eq!(g.lease_ttl_ms.get(), 60_000);
    g
}
fn progress(g: &Grant, sequence: u64, phase: Phase, bytes: u64) -> Message {
    packet(Control::Report(Report {
        transfer_id: g.transfer_id,
        lease_id: g.lease_id,
        sequence: SequenceNumber::new(sequence),
        phase,
        confirmed_bytes: ByteCount::new(bytes),
        cleanup_pending: false,
    }))
}
fn renewal(g: &Grant, sequence: u64) -> Message {
    packet(Control::Renew(Renew {
        transfer_id: g.transfer_id,
        lease_id: g.lease_id,
        renewal_sequence: SequenceNumber::new(sequence),
    }))
}
async fn ack(socket: &mut Socket, message: &Message) {
    assert!(matches!(
        exchange(socket, message).await,
        Control::Recorded(_)
    ))
}
async fn streaming(socket: &mut Socket, rig: &Rig, op: &str) -> Grant {
    let g = accept(socket, &rig.issue(op).await).await;
    ack(socket, &progress(&g, 1, Phase::Streaming, 0)).await;
    g
}
async fn revoked(socket: &mut Socket, g: &Grant) {
    let message = read(socket).await;
    assert!(message.request_id.is_none());
    let Control::Revoked(event) = message.body else {
        panic!("expected revocation")
    };
    assert_eq!(event.transfer_id, g.transfer_id);
    assert_eq!(event.lease_id, g.lease_id);
}

#[tokio::test]
async fn scoped_tls_admission_recovery_and_upload() {
    let rig = Rig::new().await;
    assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers", Uuid::new_v4()),
        rig.request("upload"),
        503,
    )
    .await
    .error("relay_unavailable");
    assert!(
        transport::dial(rig.files.control, &rig.files.stranger, v1::CONTROL_PATH)
            .await
            .is_err()
    );
    assert!(
        transport::dial(rig.files.control, &rig.files.identity, "/relay/v1/control")
            .await
            .is_err()
    );
    let mut peer = rig.online().await;
    let binding = rig.binding();
    assert_eq!(
        rig.capabilities(&rig.alice).await,
        json!([{
            "device_id":binding["device_id"],"identity_id":binding["identity_id"],
            "device_version":1,"identity_version":1,"relay_origin":"https://127.0.0.1:17445",
            "operations":["list","download","upload"],"max_bytes":"10485760"
        }])
    );
    assert_eq!(rig.capabilities(&rig.other).await, json!([]));

    let key = Uuid::new_v4();
    let upload = rig.request("upload");
    let issued = rig.create(key, upload.clone()).await;
    assert_eq!(issued.operation, Operation::Upload);
    assert_eq!(
        issued.relay_url,
        format!(
            "https://127.0.0.1:17445/transfer/v1/upload/{}",
            issued.transfer_id
        )
    );
    let status = json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers/status", key),
        upload.clone(),
        200,
    )
    .await;
    assert_eq!(
        status.value,
        serde_json::to_value(rig.get(issued.transfer_id).await).unwrap()
    );
    assert!(status.value.get("ticket").is_none());
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers", key),
        upload,
        409,
    )
    .await
    .error("operation_conflict");
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers/status", key),
        rig.request("list"),
        409,
    )
    .await
    .error("operation_conflict");

    let mut wrong = redeem(&issued);
    if let Control::Redeem(r) = &mut wrong.body {
        r.operation = Operation::Download
    }
    deny(&mut peer, &wrong).await;
    let grant = accept(&mut peer, &issued).await;
    deny(&mut peer, &redeem(&issued)).await;
    assert_eq!(grant.root_ref, binding["root_ref"]);
    assert_eq!(grant.path.as_str(), "资料/report%20.log");
    assert_eq!(grant.max_bytes.get(), 19);
    deny(&mut peer, &progress(&grant, 1, Phase::Committing, 19)).await;
    let first = progress(&grant, 1, Phase::Streaming, 0);
    ack(&mut peer, &first).await;
    ack(&mut peer, &first).await;
    deny(&mut peer, &progress(&grant, 1, Phase::Streaming, 1)).await;
    deny(&mut peer, &progress(&grant, 3, Phase::Streaming, 5)).await;
    deny(&mut peer, &progress(&grant, 2, Phase::Committing, 18)).await;
    deny(&mut peer, &progress(&grant, 2, Phase::Succeeded, 19)).await;
    let commit = progress(&grant, 2, Phase::Committing, 19);
    ack(&mut peer, &commit).await;
    assert_eq!(rig.get(grant.transfer_id).await.phase, Phase::Committing);
    let complete = progress(&grant, 3, Phase::Succeeded, 19);
    ack(&mut peer, &complete).await;
    ack(&mut peer, &complete).await;
    deny(&mut peer, &commit).await;
    let result = rig.cancel(grant.transfer_id).await;
    assert_eq!(result.phase, Phase::Succeeded);
    assert_eq!(result.confirmed_bytes.get(), 19);
    assert_eq!(result.sequence.get(), 3);
    assert!(!result.cleanup_pending);
}

mod authorization;
mod lifecycle;
mod policy;

#[tokio::test]
async fn budget_rejects_missing_role_or_mixed_relay_ids_and_survives_offline_tool_access() {
    use dn7_server::{ControlDirectories, StartupError, control_plane_with_options};
    let data = Data::new();
    let app = data.router();
    let (_, binding) = transport::asset(&app, "127.0.0.1").await;
    drop(app);
    let files = Files::new(binding.clone(), json!(["download"]));
    let relay = crate::terminal::Relay::new(binding);
    let policy = crate::admin::node::policy(&files.config, 15);
    let mut options = ControlDirectories {
        node_budget: Some(&policy.0),
        ..Default::default()
    };
    assert!(matches!(
        control_plane_with_options(&data.0, HTTPS, options).await,
        Err(StartupError::NodeBudget)
    ));
    options.relay = Some(&relay.dir.0);
    assert!(matches!(
        control_plane_with_options(&data.0, HTTPS, options).await,
        Err(StartupError::NodeBudget)
    ));
    options.files = Some(&files.dir.0);
    assert!(matches!(
        control_plane_with_options(&data.0, HTTPS, options).await,
        Err(StartupError::NodeBudget)
    ));
    let path = relay.dir.0.join("relay.json");
    let mut role: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    role["relay_id"] = files.config["relay_id"].clone();
    fs::write(&path, role.to_string()).unwrap();
    drop(
        control_plane_with_options(&data.0, HTTPS, options)
            .await
            .unwrap(),
    );
    crate::admin::provision(&data, "lead", "administrator").await;
    options.node_budget = None;
    assert!(matches!(
        control_plane_with_options(&data.0, HTTPS, options).await,
        Err(StartupError::Storage)
    ));
    options.node_budget = Some(&policy.0);
    let (_, controller) = control_plane_with_options(&data.0, HTTPS, options)
        .await
        .unwrap();
    let lead = crate::admin::node::Lead::new(crate::admin::management(&controller).await).await;
    assert_eq!(lead.current().await["version"], 2);
}
