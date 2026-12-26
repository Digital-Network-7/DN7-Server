//! Test the Agent V1 control protocol against local mTLS and browser sessions.

use super::{
    transport::{self, Socket},
    *,
};
use dn7_protocol::agent::v1::{self, Direction};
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

mod directory;
mod monitoring;
mod revocation;
mod routes;

const ENROLL: &str = "/agent/v1/enrollment";
const CONTROL: &str = "/agent/v1/control";
const PREVIEW: &str = "agent/pairing/preview";
const CONFIRM: &str = "agent/pairing/confirm";
const REVOKE: &str = "agent/revoke";
const WAIT: Duration = Duration::from_secs(3);
const OWNER: &str = "agent-owner@example.invalid";

/// Tests may export synthetic response bodies to the local interoperability
/// harness. Never include headers, cookies, credentials or raw user requests.
fn export_fixture(variable: &str, value: &Value) {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(path) = std::env::var_os(variable) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        serde_json::to_writer(file, value).unwrap();
    }
}

struct Slot {
    id: Uuid,
    enrollment: TlsConnector,
    control: TlsConnector,
}

struct Config {
    path: Data,
    listen: SocketAddr,
    slots: [Slot; 2],
    unpinned: TlsConnector,
}

impl Config {
    fn new() -> Self {
        let path = Data::new();
        fs::DirBuilder::new().mode(0o700).create(&path.0).unwrap();
        let ca = transport::authority(&path, "agent-ca.der", "server");
        let slots = std::array::from_fn(|_| {
            let id = Uuid::new_v4();
            let enrollment =
                transport::client(&ca, Some(path.0.join(format!("{id}.enrollment.der"))));
            let control = transport::client(&ca, Some(path.0.join(format!("{id}.control.der"))));
            Slot {
                id,
                enrollment,
                control,
            }
        });
        let unpinned = transport::client(&ca, None);
        let listen = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let value = json!({"listen":listen,"installations":[slots[0].id,slots[1].id]});
        fs::write(path.0.join("agent.json"), value.to_string()).unwrap();
        Self {
            path,
            listen,
            slots,
            unpinned,
        }
    }
    async fn open(&self, slot: usize, enroll: bool) -> Socket {
        let slot = &self.slots[slot];
        let (credential, path) = if enroll {
            (&slot.enrollment, ENROLL)
        } else {
            (&slot.control, CONTROL)
        };
        timeout(WAIT, transport::dial(self.listen, credential, path))
            .await
            .unwrap()
            .unwrap()
    }
}

struct Rig {
    data: Data,
    config: Config,
    app: Router,
    service: JoinHandle<std::io::Result<()>>,
    owner: Browser,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.service.abort()
    }
}

impl Rig {
    async fn new() -> Self {
        Self::build(false).await.0
    }

    async fn build(managed: bool) -> (Self, Option<Router>) {
        Self::configured(managed, Config::new(), None).await
    }

    async fn configured(
        managed: bool,
        config: Config,
        routes: Option<&Data>,
    ) -> (Self, Option<Router>) {
        Self::with_policy(managed, config, routes, None).await
    }

    async fn with_policy(
        managed: bool,
        config: Config,
        routes: Option<&Data>,
        policy: Option<&Data>,
    ) -> (Self, Option<Router>) {
        let data = Data::new();
        if managed {
            super::admin::provision(&data, "lead", "administrator").await;
        }
        let (app, server) = dn7_server::control_plane_with_options(
            &data.0,
            ORIGIN,
            dn7_server::ControlDirectories {
                agents: Some(&config.path.0),
                routes: routes.map(|d| d.0.as_path()),
                node_budget: policy.map(|p| p.0.as_path()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let admin = if managed {
            Some(super::admin::management(&server).await)
        } else {
            None
        };
        let service = tokio::spawn(server.run());
        let owner = register(&app, OWNER).await;
        (
            Self {
                data,
                config,
                app,
                service,
                owner,
            },
            admin,
        )
    }

    async fn stop(&mut self) {
        self.service.abort();
        let stopped = (&mut self.service)
            .await
            .expect_err("control service exited before shutdown");
        assert!(stopped.is_cancelled(), "control service failed: {stopped}");
        self.app = Router::new();
        self.data.wait_for_authority(WAIT).await;
    }

    async fn restart(&mut self, enabled: bool) {
        self.restart_with(enabled, None).await
    }
    async fn restart_with(&mut self, enabled: bool, routes: Option<&Data>) {
        self.restart_after(enabled, routes, |_| {}).await
    }
    async fn restart_after(
        &mut self,
        enabled: bool,
        routes: Option<&Data>,
        stopped: impl FnOnce(&Data),
    ) {
        self.stop().await;
        stopped(&self.data);
        let path = enabled.then_some(self.config.path.0.as_path());
        let (app, server) = timeout(
            WAIT,
            dn7_server::control_plane_with_routes(
                &self.data.0,
                ORIGIN,
                None,
                path,
                None,
                routes.map(|d| d.0.as_path()),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        self.app = app;
        self.service = tokio::spawn(server.run());
    }

    async fn list(&self, user: &Browser) -> Value {
        empty(&self.app, user.request("GET", "agent/devices"), 200)
            .await
            .value
    }

    async fn start(&self, index: usize) -> (Socket, Value) {
        let mut peer = self.config.open(index, true).await;
        let response = rpc(
            &mut peer,
            "pairing.start",
            json!({"device_name":format!("Fixture {index}")}),
        )
        .await;
        assert_eq!(response["type"], "pairing.pending");
        (peer, response["payload"].clone())
    }

    async fn action(&self, user: &Browser, path: &str, payload: Value, status: u16) -> Value {
        let request = owner_message(path, payload);
        let result = json_req(
            &self.app,
            user.request("POST", path),
            request.clone(),
            status,
        )
        .await
        .value;
        v1::decode(Direction::OwnerReply, result.to_string().as_bytes()).unwrap();
        assert_eq!(result["request_id"], request["request_id"]);
        if status != 200 {
            assert_eq!(result["type"], "owner.error")
        }
        result["payload"].clone()
    }

    async fn preview(&self, pending: &Value, replace: Option<&Value>) -> Value {
        let mut value = json!({"code":pending["code"]});
        if let Some(binding) = replace {
            value["replace"] = binding.clone()
        }
        let preview = self.action(&self.owner, PREVIEW, value, 200).await;
        assert_eq!(preview["pairing_id"], pending["pairing_id"]);
        assert_ne!(preview["preview_id"], preview["pairing_id"]);
        assert_eq!(preview.get("replace"), replace);
        assert!(preview["expires_at"].as_str().unwrap() <= pending["expires_at"].as_str().unwrap());
        preview
    }

    async fn bind(&self, index: usize, replace: Option<&Value>) -> Value {
        let (mut peer, pending) = self.start(index).await;
        let preview = self.preview(&pending, replace).await;
        let response = self
            .action(&self.owner, CONFIRM, confirmation(&preview), 200)
            .await;
        let bound = read(&mut peer, Direction::EnrollmentReply).await;
        assert_eq!(bound["type"], "pairing.bound");
        assert_eq!(bound["payload"], response);
        response["binding"].clone()
    }

    async fn connect(&self, index: usize, binding: &Value, metrics: bool) -> (Socket, Value) {
        let mut peer = self.config.open(index, false).await;
        let registration = registration(binding, metrics);
        let response = rpc(&mut peer, "agent.register", registration.clone()).await;
        assert_eq!(response["type"], "agent.registered");
        assert_eq!(response["payload"]["heartbeat_ms"], 30_000);
        let control = &response["payload"]["control"];
        assert_eq!(control["boot_id"], registration["boot_id"]);
        assert_eq!(&control["binding"], binding);
        (peer, control.clone())
    }
}

fn message(kind: &str, payload: Value) -> Value {
    json!({"v":1,"type":kind,"request_id":Uuid::new_v4(),"payload":payload})
}

/// Preserve a real pairing when the test restarts with the file and terminal roles.
pub(super) struct Paired(Rig, Value);
impl Paired {
    pub async fn prepare() -> Self {
        let mut rig = Rig::new().await;
        let binding = rig.bind(0, None).await;
        rig.stop().await;
        Self(rig, binding)
    }
    pub fn data(&self) -> &Data {
        &self.0.data
    }
    pub fn config(&self) -> &Data {
        &self.0.config.path
    }
    pub async fn connect(&self) -> (Socket, Value) {
        self.0.connect(0, &self.1, false).await
    }
    pub async fn heartbeat(peer: &mut Socket, control: &Value, seq: u64) {
        let reply = rpc(
            peer,
            "agent.heartbeat",
            json!({"control":control,"seq":seq.to_string()}),
        )
        .await;
        assert_eq!(reply["type"], "agent.received");
    }
}

#[tokio::test]
async fn paired_restart_waits_for_the_last_store_owner() {
    let mut rig = Rig::new().await;
    let worker = rig.app.clone();
    let service = rig.service.abort_handle();
    let path = rig.data.0.clone();
    {
        let mut stop = std::pin::pin!(rig.stop());
        assert!(futures_util::poll!(&mut stop).is_pending());
        timeout(WAIT, async {
            while !service.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // A child still owns the directory even after the listener exits.
        assert!(matches!(
            dn7_server::application(&path, ORIGIN),
            Err(dn7_server::StartupError::Storage)
        ));
        assert!(futures_util::poll!(&mut stop).is_pending());
        drop(worker);
        timeout(WAIT, stop).await.unwrap();
    }
    let _reopened = rig.data.router();
}

fn owner_message(path: &str, payload: Value) -> Value {
    message(
        match path {
            PREVIEW => "pairing.preview",
            CONFIRM => "pairing.confirm",
            REVOKE => "agent.revoke",
            _ => unreachable!(),
        },
        payload,
    )
}

fn confirmation(preview: &Value) -> Value {
    json!({"pairing_id":preview["pairing_id"],"preview_id":preview["preview_id"],"confirm":true})
}

fn registration(binding: &Value, metrics: bool) -> Value {
    json!({"binding":binding,"boot_id":Uuid::new_v4(),"software_version":"0.1.0","supports_metrics":metrics})
}

async fn read(peer: &mut Socket, direction: Direction) -> Value {
    let text = timeout(WAIT, peer.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    v1::decode(direction, text.as_bytes()).unwrap();
    serde_json::from_str(&text).unwrap()
}

async fn closed(peer: &mut Socket) {
    let frame = timeout(WAIT, peer.next()).await.unwrap();
    assert!(matches!(
        frame,
        None | Some(Err(_)) | Some(Ok(Frame::Close(_)))
    ));
}

async fn rpc(peer: &mut Socket, kind: &str, payload: Value) -> Value {
    let request = message(kind, payload);
    peer.send(Frame::text(request.to_string())).await.unwrap();
    let direction = if kind == "pairing.start" {
        Direction::EnrollmentReply
    } else {
        Direction::ControlReply
    };
    let reply = read(peer, direction).await;
    assert_eq!(reply["request_id"], request["request_id"]);
    reply
}

#[tokio::test(flavor = "current_thread")]
async fn agent_control_survives_descriptor_pressure() {
    if !transport::limited_child("agent::agent_control_survives_descriptor_pressure") {
        return;
    }
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let (mut peer, control) = rig.connect(0, &binding, false).await;
    Paired::heartbeat(&mut peer, &control, 1).await;
    let pending = std::net::TcpStream::connect(rig.config.listen).unwrap();
    transport::exhaust_descriptors().await;
    drop(pending);
    assert!(!rig.service.is_finished());
    Paired::heartbeat(&mut peer, &control, 2).await;
    let (_applicant, _pending) = rig.start(1).await;
    Paired::heartbeat(&mut peer, &control, 3).await;
}

#[tokio::test]
async fn enrollment_and_control_are_certificate_pinned_and_independent() {
    let rig = Rig::new().await;
    let c = &rig.config;
    let slot = &c.slots[0];
    for (client, path) in [
        (&c.unpinned, ENROLL),
        (&slot.control, ENROLL),
        (&slot.enrollment, CONTROL),
        (&slot.enrollment, "/agent/v1/enrollment?x"),
        (&slot.control, "/relay/v1/control"),
    ] {
        assert!(
            timeout(WAIT, transport::dial(c.listen, client, path))
                .await
                .unwrap()
                .is_err()
        );
    }
    let mut premature = c.open(0, false).await;
    let unknown = json!({"device_id":Uuid::new_v4(),"agent_id":Uuid::new_v4()});
    let reply = rpc(
        &mut premature,
        "agent.register",
        registration(&unknown, false),
    )
    .await;
    assert_eq!(reply["type"], "agent.error");
    assert_eq!(reply["payload"]["code"], "denied");
    closed(&mut premature).await;
    let (mut pending, _) = rig.start(0).await;
    let mut duplicate = c.open(0, true).await;
    let conflict = rpc(
        &mut duplicate,
        "pairing.start",
        json!({"device_name":"different"}),
    )
    .await;
    assert_eq!(conflict["payload"]["code"], "conflict");
    pending
        .send(Frame::text(
            message("agent.register", registration(&unknown, false)).to_string(),
        ))
        .await
        .unwrap();
    closed(&mut pending).await;
    let mut too_big = c.open(0, true).await;
    too_big
        .send(Frame::text(" ".repeat(v1::MAX_BYTES + 1)))
        .await
        .unwrap();
    closed(&mut too_big).await;
    assert_eq!(
        rig.list(&rig.owner).await,
        json!({"enabled":true,"items":[]})
    );
}

#[tokio::test]
async fn confirmation_requires_same_login_csrf_and_an_explicit_current_preview() {
    let rig = Rig::new().await;
    let other = register(&rig.app, "other@example.invalid").await;
    let parallel = json_req(
        &rig.app,
        request("POST", "auth/login"),
        credentials(OWNER),
        200,
    )
    .await
    .browser();
    let (mut socket, pending) = rig.start(0).await;
    let preview = rig.preview(&pending, None).await;
    assert_eq!(preview["device_name"], "Fixture 0");
    let confirm = confirmation(&preview);
    for user in [&other, &parallel] {
        assert_eq!(
            rig.action(user, CONFIRM, confirm.clone(), 403).await["code"],
            "denied"
        );
    }
    let raw = owner_message(CONFIRM, confirm.clone());
    let unauthenticated = request("POST", CONFIRM).header(header::COOKIE, &rig.owner.cookie);
    json_req(&rig.app, unauthenticated, raw.clone(), 403)
        .await
        .error("csrf_invalid");
    json_req(
        &rig.app,
        rig.owner.request("POST", REVOKE),
        raw.clone(),
        400,
    )
    .await
    .error("invalid_input");
    let mut declined = raw.clone();
    declined["payload"]["confirm"] = json!(false);
    json_req(&rig.app, rig.owner.request("POST", CONFIRM), declined, 400)
        .await
        .error("invalid_input");
    let duplicate = raw.to_string().replacen("{", "{\"v\":1,", 1);
    send(
        &rig.app,
        rig.owner
            .request("POST", CONFIRM)
            .header(header::CONTENT_TYPE, "application/json"),
        duplicate,
        400,
    )
    .await
    .error("invalid_input");
    let mut wrong = confirm.clone();
    wrong["pairing_id"] = json!(Uuid::new_v4());
    rig.action(&rig.owner, CONFIRM, wrong, 403).await;

    let approved = rig.action(&rig.owner, CONFIRM, confirm.clone(), 200).await;
    assert_eq!(
        read(&mut socket, Direction::EnrollmentReply).await["payload"],
        approved
    );
    rig.action(&rig.owner, CONFIRM, confirm, 403).await;
    rig.action(&rig.owner, PREVIEW, json!({"code":pending["code"]}), 403)
        .await;
    assert_eq!(rig.list(&other).await["items"], json!([]));
    assert_eq!(rig.list(&rig.owner).await["items"][0]["online"], false);
    let binding = &approved["binding"];
    rig.action(&other, REVOKE, binding.clone(), 403).await;
    let mut wrong_slot = rig.config.open(1, false).await;
    assert_eq!(
        rpc(
            &mut wrong_slot,
            "agent.register",
            registration(binding, true)
        )
        .await["payload"]["code"],
        "denied"
    );
    let saved = rig.data.db();
    assert_eq!(
        saved
            .query_row(
                "SELECT COUNT(*) FROM agent_bindings WHERE revoked_at IS NULL",
                [],
                |r| r.get::<_, usize>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        saved
            .query_row("SELECT COUNT(*) FROM agent_keys", [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        saved
            .query_row("SELECT COUNT(*) FROM devices", [], |r| r.get::<_, usize>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn simultaneous_previews_have_one_winner_and_no_replay() {
    let rig = Rig::new().await;
    let (mut socket, pending) = rig.start(0).await;
    let first = rig.preview(&pending, None).await;
    let second = rig.preview(&pending, None).await;
    assert_ne!(first["preview_id"], second["preview_id"]);
    let attempt = |preview: &Value| {
        let value = owner_message(CONFIRM, confirmation(preview));
        rig.app.clone().oneshot(
            rig.owner
                .request("POST", CONFIRM)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(value.to_string()))
                .unwrap(),
        )
    };
    let (first, second) = tokio::join!(attempt(&first), attempt(&second));
    let statuses = (
        first.unwrap().status().as_u16(),
        second.unwrap().status().as_u16(),
    );
    assert!(matches!(statuses, (200, 403) | (403, 200)));
    let result = read(&mut socket, Direction::EnrollmentReply).await;
    assert_eq!(result["type"], "pairing.bound");
    assert_eq!(
        rig.list(&rig.owner).await["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    closed(&mut socket).await;
}

#[tokio::test]
async fn control_generation_and_metric_sequence_are_independent_of_heartbeats_on_old_sockets() {
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let (mut first, prior) = rig.connect(0, &binding, true).await;
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/",
        env!("DN7_VERIFIED_CORE"),
        "/contracts/agent/v1/fixtures/valid/control-request.metrics.json"
    )))
    .unwrap();
    let metrics = &fixture["payload"]["metrics"];
    let sample = json!({"control":prior,"seq":"1","metrics":metrics});
    assert_eq!(
        rpc(&mut first, "agent.heartbeat", sample.clone()).await["type"],
        "agent.received"
    );
    let list = rig.list(&rig.owner).await;
    assert_eq!(list["items"][0]["online"], true);
    assert_eq!(&list["items"][0]["metrics"], metrics);
    assert_eq!(
        rpc(&mut first, "agent.heartbeat", sample).await["payload"]["code"],
        "conflict"
    );
    let bare = json!({"control":prior,"seq":"2"});
    assert_eq!(
        rpc(&mut first, "agent.heartbeat", bare.clone()).await["type"],
        "agent.received"
    );
    assert!(
        rig.list(&rig.owner).await["items"][0]
            .get("metrics")
            .is_none()
    );
    let (mut second, current) = rig.connect(0, &binding, false).await;
    assert_ne!(current["control_id"], prior["control_id"]);
    closed(&mut first).await;
    assert_eq!(
        rpc(&mut second, "agent.heartbeat", bare).await["payload"]["code"],
        "denied"
    );
    let refused = json!({"control":current,"seq":"1","metrics":metrics});
    assert_eq!(
        rpc(&mut second, "agent.heartbeat", refused).await["payload"]["code"],
        "conflict"
    );
    let ok = json!({"control":current,"seq":"1"});
    assert_eq!(
        rpc(&mut second, "agent.heartbeat", ok).await["type"],
        "agent.received"
    );
    drop(second);
    timeout(WAIT, async {
        while rig.list(&rig.owner).await["items"][0]["online"] == true {
            sleep(Duration::from_millis(3)).await
        }
    })
    .await
    .unwrap();
    let empty_capabilities = empty(
        &rig.app,
        rig.owner.request("GET", "sessions/capabilities"),
        200,
    )
    .await;
    assert_eq!(empty_capabilities.value, json!({"items":[]}));
}

#[tokio::test]
async fn explicit_replacement_keeps_device_and_retires_installed_keys_across_restarts() {
    let mut rig = Rig::new().await;
    let old = rig.bind(0, None).await;
    let (mut peer, old_control) = rig.connect(0, &old, false).await;
    let (mut applicant, pending) = rig.start(1).await;
    let other = register(&rig.app, "attack@example.invalid").await;
    let query = json!({"code":pending["code"],"replace":old});
    rig.action(&other, PREVIEW, query, 403).await;
    let preview = rig.preview(&pending, Some(&old)).await;
    let approved = rig
        .action(&rig.owner, CONFIRM, confirmation(&preview), 200)
        .await;
    let current = &approved["binding"];
    assert_eq!(old["device_id"], current["device_id"]);
    assert_ne!(old["agent_id"], current["agent_id"]);
    let revoked = read(&mut peer, Direction::ControlReply).await;
    assert_eq!(revoked["type"], "agent.revoked");
    assert_eq!(revoked["payload"], old_control);
    assert_eq!(
        read(&mut applicant, Direction::EnrollmentReply).await["payload"],
        approved
    );
    rig.action(&rig.owner, REVOKE, old.clone(), 403).await;
    let (mut socket, _) = rig.connect(1, current, true).await;
    assert_eq!(rig.list(&rig.owner).await["items"][0]["online"], true);
    rig.restart(true).await;
    closed(&mut socket).await;
    assert_eq!(rig.list(&rig.owner).await["items"][0]["online"], false);
    let mut stale = rig.config.open(0, false).await;
    assert_eq!(
        rpc(&mut stale, "agent.register", registration(&old, false)).await["payload"]["code"],
        "denied"
    );
    let mut resubmitted = rig.config.open(0, true).await;
    assert_eq!(
        rpc(
            &mut resubmitted,
            "pairing.start",
            json!({"device_name":"again"})
        )
        .await["payload"]["code"],
        "denied"
    );
    let (mut new_socket, control) = rig.connect(1, current, true).await;
    let result = rig.action(&rig.owner, REVOKE, current.clone(), 200).await;
    assert_eq!(&result, current);
    assert_eq!(
        read(&mut new_socket, Direction::ControlReply).await["payload"],
        control
    );
    rig.restart(true).await;
    let mut stale = rig.config.open(1, false).await;
    assert_eq!(
        rpc(&mut stale, "agent.register", registration(current, false)).await["payload"]["code"],
        "denied"
    );
    assert_eq!(rig.list(&rig.owner).await["items"], json!([]));
}

#[tokio::test]
async fn stale_replacement_and_disconnected_enrollment_cannot_be_confirmed() {
    let rig = Rig::new().await;
    let old = rig.bind(0, None).await;
    let (peer, pending) = rig.start(1).await;
    let replace = rig.preview(&pending, Some(&old)).await;
    rig.action(&rig.owner, REVOKE, old, 200).await;
    rig.action(&rig.owner, CONFIRM, confirmation(&replace), 403)
        .await;
    let fresh = rig.preview(&pending, None).await;
    drop(peer);
    // Acquire a new enrollment on the same authenticated slot. The old preview
    // cannot transfer to it even when both endpoints use the same key.
    let mut next = timeout(WAIT, async {
        loop {
            let mut candidate = rig.config.open(1, true).await;
            let result = rpc(
                &mut candidate,
                "pairing.start",
                json!({"device_name":"Fixture 1"}),
            )
            .await;
            if result["type"] == "pairing.pending" {
                break candidate;
            }
            assert_eq!(result["payload"]["code"], "conflict");
            sleep(Duration::from_millis(3)).await;
        }
    })
    .await
    .unwrap();
    rig.action(&rig.owner, CONFIRM, confirmation(&fresh), 403)
        .await;
    assert_eq!(rig.list(&rig.owner).await["items"], json!([]));
    next.close(None).await.unwrap();
}

#[tokio::test]
async fn discarded_browser_sessions_never_reacquire_approval() {
    let rig = Rig::new().await;
    let (_peer, pending) = rig.start(0).await;
    let preview = rig.preview(&pending, None).await;
    let confirm = confirmation(&preview);
    empty(&rig.app, rig.owner.request("POST", "auth/logout"), 204).await;
    json_req(
        &rig.app,
        rig.owner.request("POST", CONFIRM),
        owner_message(CONFIRM, confirm.clone()),
        401,
    )
    .await
    .error("unauthorized");
    assert_eq!(
        rig.data
            .db()
            .query_row("SELECT COUNT(*) FROM agent_logins", [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
    let user = json_req(
        &rig.app,
        request("POST", "auth/login"),
        credentials(OWNER),
        200,
    )
    .await
    .browser();
    rig.action(&user, CONFIRM, confirm, 403).await;
    assert_eq!(rig.list(&user).await["items"], json!([]));
}

#[tokio::test]
async fn revoked_and_bound_notifications_wait_for_the_replacement_transaction_to_commit() {
    let rig = Rig::new().await;
    let old = rig.bind(0, None).await;
    let (mut existing, _) = rig.connect(0, &old, false).await;
    let (mut applicant, pending) = rig.start(1).await;
    let preview = rig.preview(&pending, Some(&old)).await;
    // Force COMMIT (not INSERT) to fail through a deferred foreign key.
    let db = rig.data.db();
    db.execute_batch("CREATE TABLE fail_agent_commit (owner TEXT REFERENCES accounts(id) DEFERRABLE INITIALLY DEFERRED);
    CREATE TRIGGER fail_binding AFTER INSERT ON agent_bindings BEGIN
      INSERT INTO fail_agent_commit VALUES('missing');
    END;").unwrap();
    json_req(
        &rig.app,
        rig.owner.request("POST", CONFIRM),
        owner_message(CONFIRM, confirmation(&preview)),
        503,
    )
    .await
    .error("unavailable");
    closed(&mut applicant).await;
    closed(&mut existing).await;
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM agent_bindings", [], |r| r
            .get::<_, usize>(0))
            .unwrap(),
        1
    );
    let list = rig.list(&rig.owner).await;
    assert_eq!(list["items"][0]["agent_id"], old["agent_id"]);
    assert_eq!(list["items"][0]["online"], false);
    rig.connect(0, &old, false).await;
}

#[tokio::test]
async fn lookup_limits_survive_restart_and_disabled_devices_can_still_be_revoked() {
    let mut rig = Rig::new().await;
    let existing = rig.bind(0, None).await;
    let unknown = json!({"code":"00000000"});
    for _ in 1..8 {
        rig.action(&rig.owner, PREVIEW, unknown.clone(), 403).await;
    }
    let busy = rig.action(&rig.owner, PREVIEW, unknown.clone(), 429).await;
    assert_eq!(busy, json!({"code":"busy","retry_after_ms":60000}));
    rig.restart(true).await;
    rig.action(&rig.owner, PREVIEW, unknown.clone(), 429).await;
    rig.restart(false).await;
    let list = rig.list(&rig.owner).await;
    assert_eq!(list["enabled"], false);
    assert_eq!(list["items"][0]["online"], false);
    rig.action(&rig.owner, REVOKE, existing, 200).await;
    assert_eq!(
        rig.list(&rig.owner).await,
        json!({"enabled":false,"items":[]})
    );
    rig.action(&rig.owner, PREVIEW, unknown, 403).await;
}

#[tokio::test]
async fn duplicate_or_reassigned_credentials_do_not_restore_access() {
    let config = Config::new();
    let data = Data::new();
    let a = config.slots[0].id;
    let dir = &config.path.0;
    fs::copy(
        dir.join(format!("{a}.enrollment.der")),
        dir.join(format!("{a}.control.der")),
    )
    .unwrap();
    assert!(matches!(
        dn7_server::control_plane_with_agents(&data.0, ORIGIN, None, Some(dir)).await,
        Err(dn7_server::StartupError::Agent)
    ));
    assert!(!data.0.exists());

    let mut rig = Rig::new().await;
    let original = rig.bind(0, None).await;
    let a = rig.config.slots[0].id;
    let b = rig.config.slots[1].id;
    let dir = &rig.config.path.0;
    let first = dir.join(format!("{a}.control.der"));
    let second = dir.join(format!("{b}.control.der"));
    let saved = fs::read(&first).unwrap();
    fs::copy(&second, &first).unwrap();
    fs::write(&second, saved).unwrap();
    rig.restart(true).await;
    for slot in &rig.config.slots {
        let mut socket = transport::dial(rig.config.listen, &slot.control, CONTROL)
            .await
            .unwrap();
        assert_eq!(
            rpc(
                &mut socket,
                "agent.register",
                registration(&original, false)
            )
            .await["payload"]["code"],
            "denied"
        );
    }
    let mut recycled = rig.config.open(1, true).await;
    assert_eq!(
        rpc(
            &mut recycled,
            "pairing.start",
            json!({"device_name":"reused"})
        )
        .await["payload"]["code"],
        "denied"
    );
}

#[tokio::test]
async fn service_overview_distinguishes_live_control_from_capacity_for_new_pairing() {
    let config = Config::new();
    fs::write(
        config.path.0.join("agent.json"),
        json!({"listen":config.listen,"installations":[config.slots[0].id]}).to_string(),
    )
    .unwrap();
    let (rig, admin) = Rig::configured(true, config, None).await;
    let admin = admin.unwrap();
    let operator = crate::admin::Operator::login(&admin, "lead").await;
    assert_eq!(
        operator.services(&admin).await["agents"],
        json!({"configured":true,"bound":0,"online":0,"pairing_available":true})
    );
    let (mut peer, pending) = rig.start(0).await;
    assert_eq!(
        operator.services(&admin).await["agents"]["pairing_available"],
        false
    );
    let preview = rig.preview(&pending, None).await;
    let result = rig
        .action(&rig.owner, CONFIRM, confirmation(&preview), 200)
        .await;
    assert_eq!(
        read(&mut peer, Direction::EnrollmentReply).await["type"],
        "pairing.bound"
    );
    let binding = &result["binding"];
    let (_socket, _) = rig.connect(0, binding, false).await;
    assert_eq!(
        operator.services(&admin).await["agents"],
        json!({"configured":true,"bound":1,"online":1,"pairing_available":false})
    );
    assert_eq!(
        operator.overview(&admin).await["agents"],
        json!({"configured":true,"bound":1,"online":1})
    );
    let info = empty(&rig.app, rig.owner.request("GET", "auth/me"), 200).await;
    operator
        .state(
            &admin,
            info.value["user"]["id"].as_str().unwrap(),
            1,
            true,
            204,
        )
        .await;
    assert_eq!(
        operator.services(&admin).await["agents"],
        json!({"configured":true,"bound":0,"online":0,"pairing_available":false})
    );
}

#[tokio::test]
async fn admin_suspension_retires_agent_and_resuming_needs_a_new_credential() {
    let (rig, admin) = Rig::build(true).await;
    let admin = admin.unwrap();
    let operator = super::admin::Operator::login(&admin, "lead").await;
    let info = empty(&rig.app, rig.owner.request("GET", "auth/me"), 200).await;
    let owner = info.value["user"]["id"].as_str().unwrap();
    let binding = rig.bind(0, None).await;
    let (mut socket, control) = rig.connect(0, &binding, true).await;
    let before = operator.overview(&admin).await;
    assert_eq!(
        before["agents"],
        json!({"configured":true,"bound":1,"online":1})
    );
    operator.state(&admin, owner, 1, true, 204).await;
    let terminal = read(&mut socket, Direction::ControlReply).await;
    assert_eq!(terminal["type"], "agent.revoked");
    assert_eq!(terminal["payload"], control);
    assert_eq!(operator.overview(&admin).await["agents"]["bound"], 0);
    for resume in [false, true] {
        if resume {
            operator.state(&admin, owner, 2, false, 204).await
        }
        let mut stale = rig.config.open(0, false).await;
        assert_eq!(
            rpc(&mut stale, "agent.register", registration(&binding, false)).await["payload"]["code"],
            "denied"
        );
        empty(&rig.app, rig.owner.request("GET", "agent/devices"), 401)
            .await
            .error("unauthorized");
    }
}
