//! Real mTLS and WebSocket Relay peers coupled to the same-origin API.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use dn7_protocol::{
    ErrorCode,
    types::{SequenceNumber, SessionLeaseId},
    v1::{
        Correlated, Reason,
        control::{
            self, Accepted, Progress, Redeem, RelayMessage as Up, Renew, ServerMessage as Down,
        },
        http,
        session::SessionState,
    },
};
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, RootCertStore, crypto::aws_lc_rs::default_provider,
        pki_types::PrivatePkcs8KeyDer,
    },
};
use tokio_tungstenite::{WebSocketStream, client_async, tungstenite::Message};

type Socket = WebSocketStream<TlsStream<TcpStream>>;
type Failure = Box<dyn std::error::Error + Send + Sync>;
const WAIT: Duration = Duration::from_secs(3);

struct Relay {
    dir: Data,
    control: SocketAddr,
    identity: TlsConnector,
    stranger: TlsConnector,
}

fn client(ca: &CertifiedIssuer<'_, KeyPair>, enroll: Option<&Data>) -> TlsConnector {
    let mut params = CertificateParams::new(vec![]).unwrap();
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let key = KeyPair::generate().unwrap();
    let leaf = params.signed_by(&key, ca).unwrap();
    if let Some(dir) = enroll {
        fs::write(dir.0.join("instance.der"), leaf.der()).unwrap();
    }
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tls = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    TlsConnector::from(Arc::new(tls))
}

impl Relay {
    fn new(binding: Value) -> Self {
        let dir = Data::new();
        fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        fs::write(dir.0.join("control-ca.der"), ca.der()).unwrap();
        let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca).unwrap();
        fs::write(dir.0.join("control.der"), cert.der()).unwrap();
        fs::write(dir.0.join("control.key"), key.serialize_der()).unwrap();
        fs::set_permissions(dir.0.join("control.key"), fs::Permissions::from_mode(0o600)).unwrap();
        let identity = client(&ca, Some(&dir));
        let stranger = client(&ca, None);
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let control = free.local_addr().unwrap();
        let config = json!({"control":control.to_string(),"terminal":"127.0.0.1:17443",
            "relay_id":Uuid::new_v4(),"instance_id":Uuid::new_v4(),"bindings":[binding]});
        fs::write(dir.0.join("relay.json"), config.to_string()).unwrap();
        Self {
            dir,
            control,
            identity,
            stranger,
        }
    }

    async fn dial(&self, identity: &TlsConnector, path: &str) -> Result<Socket, Failure> {
        let stream = TcpStream::connect(self.control).await?;
        let tls = identity.connect(Ipv4Addr::LOCALHOST.into(), stream).await?;
        let (socket, _) = client_async(format!("wss://{}{path}", self.control), tls).await?;
        Ok(socket)
    }

    async fn open(&self) -> Socket {
        timeout(WAIT, self.dial(&self.identity, "/relay/v1/control"))
            .await
            .unwrap()
            .unwrap()
    }
}

struct Rig {
    data: Data,
    relay: Relay,
    app: Router,
    service: JoinHandle<std::io::Result<()>>,
    alice: Browser,
    request: Value,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.service.abort()
    }
}

impl Rig {
    async fn launch() -> Self {
        let data = Data::new();
        let app = data.router();
        let alice = register(&app, "owner@example.invalid").await;
        let owner = empty(&app, alice.request("GET", "auth/me"), 200)
            .await
            .value["user"]["id"]
            .clone();
        let name = json_req(&app, alice.request("POST", "identities"), identity(), 201)
            .await
            .value;
        let target = device(name["id"].as_str());
        let host = json_req(&app, alice.request("POST", "devices"), target, 201)
            .await
            .value;
        let request = json!({"device_id":host["id"],"identity_id":name["id"],
            "purpose":"terminal","terminal":{"cols":137,"rows":43}});
        let binding = json!({
            "owner_id":owner,"device_id":host["id"],"device_version":1,"identity_id":name["id"],
            "identity_version":1,"host":host["host"],"port":host["port"],"username":name["username"],
            "kind":name["kind"],"algorithm":"ssh-ed25519","budget_ref":"example-budget",
            "fingerprint":format!("SHA256:{}",STANDARD_NO_PAD.encode([3;32])),
        });
        drop(app);
        let relay = Relay::new(binding);
        let (app, controller) = dn7_server::control_plane(&data.0, ORIGIN, Some(&relay.dir.0))
            .await
            .unwrap();
        let service = tokio::spawn(controller.run());
        Self {
            data,
            relay,
            app,
            service,
            alice,
            request,
        }
    }

    async fn capabilities(&self, browser: &Browser) -> Vec<Value> {
        empty(
            &self.app,
            browser.request("GET", "sessions/capabilities"),
            200,
        )
        .await
        .value["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn online(&self) -> Socket {
        let socket = self.relay.open().await;
        timeout(WAIT, async {
            while self.capabilities(&self.alice).await.is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        socket
    }

    fn post(&self, path: &str, key: Uuid) -> Builder {
        self.alice
            .request("POST", path)
            .header("idempotency-key", key.to_string())
    }

    async fn issue(&self, key: Uuid) -> http::Issued {
        let reply = json_req(
            &self.app,
            self.post("sessions", key),
            self.request.clone(),
            201,
        )
        .await;
        http::decode_issued(&serde_json::to_vec(&reply.value).unwrap()).unwrap()
    }

    async fn status(&self, key: Uuid) -> Value {
        json_req(
            &self.app,
            self.post("sessions/status", key),
            self.request.clone(),
            200,
        )
        .await
        .value
    }
}

async fn read(peer: &mut Socket) -> Down {
    let message = timeout(WAIT, peer.next()).await.unwrap().unwrap().unwrap();
    let Message::Text(text) = message else {
        panic!("unexpected frame")
    };
    control::decode_server(text.as_bytes()).unwrap()
}

async fn exchange(peer: &mut Socket, up: Up) -> Down {
    let packet = control::encode_relay(&up).unwrap();
    peer.send(Message::text(String::from_utf8(packet).unwrap()))
        .await
        .unwrap();
    read(peer).await
}

fn message<T>(payload: T) -> Correlated<T> {
    Correlated {
        request_id: Uuid::new_v4().try_into().unwrap(),
        payload,
    }
}

fn redeem(issued: &http::Issued) -> Up {
    Up::Redeem(message(Redeem {
        session_id: issued.session_id,
        ticket: issued.ticket.expose_secret().parse().unwrap(),
    }))
}

async fn accept(peer: &mut Socket, issued: &http::Issued) -> Accepted {
    let up = redeem(issued);
    let Up::Redeem(ref r) = up else {
        unreachable!()
    };
    let id = r.request_id;
    let Down::Accepted(grant) = exchange(peer, up).await else {
        panic!("grant not accepted")
    };
    assert_eq!(grant.request_id, id);
    assert_eq!(grant.payload.session_id, issued.session_id);
    assert_eq!(grant.payload.terminal.cols(), 137);
    assert_eq!(grant.payload.terminal.rows(), 43);
    assert_eq!(grant.payload.lease_ttl_ms.get(), 60000);
    grant.payload
}

async fn denied(peer: &mut Socket, up: Up) {
    let id = match &up {
        Up::Redeem(m) => m.request_id,
        Up::Renew(m) => m.request_id,
        Up::Progress(m) => m.request_id,
    };
    let Down::Error(error) = exchange(peer, up).await else {
        panic!("expected request rejection")
    };
    assert_eq!(error.request_id, Some(id));
    assert!(!error.payload.fatal());
    assert!(!error.payload.retryable());
    assert!(matches!(
        error.payload.code(),
        ErrorCode::AuthInvalidGrant | ErrorCode::ProtocolInvalidState
    ));
}

fn progress(grant: &Accepted, state: SessionState, seq: u64) -> Correlated<Progress> {
    message(Progress {
        session_id: grant.session_id,
        session_lease_id: grant.session_lease_id,
        state,
        seq: SequenceNumber::new(seq),
    })
}

fn renewal(grant: &Accepted, seq: u64) -> Up {
    Up::Renew(message(Renew {
        session_id: grant.session_id,
        session_lease_id: grant.session_lease_id,
        renew_seq: SequenceNumber::new(seq),
    }))
}

async fn advance(peer: &mut Socket, grant: &Accepted, state: SessionState, seq: u64) {
    let p = progress(grant, state, seq);
    assert_eq!(exchange(peer, Up::Progress(p)).await, Down::Progressed(p));
}

async fn ready(peer: &mut Socket, rig: &Rig, key: Uuid) -> Accepted {
    let issued = rig.issue(key).await;
    let grant = accept(peer, &issued).await;
    advance(peer, &grant, SessionState::Connecting, 1).await;
    advance(peer, &grant, SessionState::Ready, 2).await;
    grant
}

async fn revoked(peer: &mut Socket, grant: &Accepted) {
    let Down::Revoked(event) = read(peer).await else {
        panic!("expected revocation")
    };
    assert_eq!(event.session_id, grant.session_id);
    assert_eq!(event.session_lease_id, grant.session_lease_id);
    assert_eq!(event.reason, Reason::Revoked);
}

#[tokio::test]
async fn authentication_fences_wrong_certificates_origins_and_offline_assignments() {
    let rig = Rig::launch().await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    let key = Uuid::new_v4();
    json_req(
        &rig.app,
        rig.post("sessions", key),
        rig.request.clone(),
        503,
    )
    .await
    .error("relay_unavailable");
    assert!(
        timeout(
            WAIT,
            rig.relay.dial(&rig.relay.stranger, "/relay/v1/control")
        )
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        timeout(
            WAIT,
            rig.relay
                .dial(&rig.relay.identity, "/relay/v1/control?key=1")
        )
        .await
        .unwrap()
        .is_err()
    );
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    let mut peer = rig.online().await;
    let caps = rig.capabilities(&rig.alice).await;
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0]["device_id"], rig.request["device_id"]);
    assert_eq!(caps[0]["identity_id"], rig.request["identity_id"]);
    assert_eq!(caps[0]["relay_url"], "wss://127.0.0.1:17443/ws/v1/terminal");
    let bob = register(&rig.app, "bob@example.invalid").await;
    assert!(rig.capabilities(&bob).await.is_empty());
    let req = bob
        .request("POST", "sessions")
        .header("idempotency-key", key.to_string());
    json_req(&rig.app, req, rig.request.clone(), 403)
        .await
        .error("session_denied");
    let grant = ready(&mut peer, &rig, key).await;
    let path = format!("sessions/{}", grant.session_id);
    empty(&rig.app, bob.request("DELETE", &path), 404)
        .await
        .error("not_found");
    assert_eq!(rig.status(key).await["state"], "ready");
}

#[tokio::test]
async fn one_time_exchange_recovery_and_normal_closure() {
    let rig = Rig::launch().await;
    let mut peer = rig.online().await;
    let key = Uuid::new_v4();
    let first = rig.issue(key).await;
    json_req(
        &rig.app,
        rig.post("sessions", key),
        rig.request.clone(),
        409,
    )
    .await
    .error("operation_conflict");
    let status = rig.status(key).await;
    assert_eq!(
        status,
        json!({"session_id":first.session_id,"generation":"1","state":"issued"})
    );
    let mut changed = rig.request.clone();
    changed["terminal"]["rows"] = json!(80);
    json_req(&rig.app, rig.post("sessions/status", key), changed, 409)
        .await
        .error("operation_conflict");
    let replace = |n: &str| {
        rig.post("sessions/replace", key)
            .header("x-ticket-generation", n)
    };
    let replaced = json_req(&rig.app, replace("1"), rig.request.clone(), 200).await;
    let second = http::decode_issued(&serde_json::to_vec(&replaced.value).unwrap()).unwrap();
    assert_eq!(first.session_id, second.session_id);
    assert!(first.ticket.expose_secret() != second.ticket.expose_secret());
    assert_eq!(rig.status(key).await["generation"], "2");
    for old in ["1", "2"] {
        json_req(&rig.app, replace(old), rig.request.clone(), 409)
            .await
            .error("operation_conflict");
    }
    denied(&mut peer, redeem(&first)).await;
    let grant = accept(&mut peer, &second).await;
    denied(&mut peer, redeem(&second)).await;
    denied(
        &mut peer,
        Up::Progress(progress(&grant, SessionState::Ready, 1)),
    )
    .await;
    let mut wrong = progress(&grant, SessionState::Connecting, 1);
    wrong.payload.session_lease_id = SessionLeaseId::try_from(Uuid::new_v4()).unwrap();
    denied(&mut peer, Up::Progress(wrong)).await;
    advance(&mut peer, &grant, SessionState::Connecting, 1).await;
    advance(&mut peer, &grant, SessionState::Ready, 2).await;
    let Down::Renewed(renewed) = exchange(&mut peer, renewal(&grant, 1)).await else {
        panic!()
    };
    assert_eq!(renewed.payload.lease_ttl_ms.get(), 60000);
    sleep(Duration::from_millis(8)).await;
    let Down::Renewed(replay) = exchange(&mut peer, renewal(&grant, 1)).await else {
        panic!()
    };
    assert!(replay.payload.lease_ttl_ms < renewed.payload.lease_ttl_ms);
    denied(&mut peer, renewal(&grant, 0)).await;
    advance(&mut peer, &grant, SessionState::Closing, 3).await;
    denied(&mut peer, renewal(&grant, 2)).await;
    advance(&mut peer, &grant, SessionState::Closed, 4).await;
    advance(&mut peer, &grant, SessionState::Closed, 4).await;
    denied(
        &mut peer,
        Up::Progress(progress(&grant, SessionState::Closed, 5)),
    )
    .await;
    assert_eq!(rig.status(key).await["state"], "closed");
    let stored: Vec<u8> = rig
        .data
        .db()
        .query_row("SELECT request FROM terminal_intents", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&stored).unwrap(),
        rig.request
    );
}

#[tokio::test]
async fn explicit_cancel_pushes_revocation_and_invalidates_unconsumed_tickets() {
    let rig = Rig::launch().await;
    let mut peer = rig.online().await;
    let pending_key = Uuid::new_v4();
    let pending = rig.issue(pending_key).await;
    let cancel = |id| rig.alice.request("DELETE", &format!("sessions/{id}"));
    empty(&rig.app, cancel(pending.session_id), 204).await;
    denied(&mut peer, redeem(&pending)).await;
    assert_eq!(rig.status(pending_key).await["state"], "failed");
    let key = Uuid::new_v4();
    let grant = ready(&mut peer, &rig, key).await;
    empty(&rig.app, cancel(grant.session_id), 204).await;
    revoked(&mut peer, &grant).await;
    empty(&rig.app, cancel(grant.session_id), 204).await;
    assert_eq!(rig.status(key).await["state"], "closing");
    denied(&mut peer, renewal(&grant, 1)).await;
    advance(&mut peer, &grant, SessionState::Closed, 3).await;
    assert_eq!(rig.status(key).await["state"], "closed");
}

#[tokio::test]
async fn asset_change_revokes_active_and_pending_grants_and_hides_capabilities() {
    for update_device in [true, false] {
        let rig = Rig::launch().await;
        let mut peer = rig.online().await;
        let grant = ready(&mut peer, &rig, Uuid::new_v4()).await;
        let key = Uuid::new_v4();
        let pending = rig.issue(key).await;
        let (path, payload) = if update_device {
            (
                format!("devices/{}", grant.device_id),
                device(Some(&grant.identity_id.to_string())),
            )
        } else {
            (format!("identities/{}", grant.identity_id), identity())
        };
        json_req(&rig.app, rig.alice.change("PUT", &path, 1), payload, 200).await;
        revoked(&mut peer, &grant).await;
        denied(&mut peer, renewal(&grant, 1)).await;
        denied(&mut peer, redeem(&pending)).await;
        assert!(rig.capabilities(&rig.alice).await.is_empty());
        assert_eq!(rig.status(key).await["state"], "failed");
        json_req(
            &rig.app,
            rig.post("sessions", Uuid::new_v4()),
            rig.request.clone(),
            403,
        )
        .await
        .error("session_denied");
    }
}

#[tokio::test]
async fn logout_is_bound_to_a_single_login_and_cannot_restore_pending_access() {
    let rig = Rig::launch().await;
    let mut peer = rig.online().await;
    let key = Uuid::new_v4();
    let grant = ready(&mut peer, &rig, key).await;
    let pending = rig.issue(Uuid::new_v4()).await;
    let other = json_req(
        &rig.app,
        request("POST", "auth/login"),
        credentials("owner@example.invalid"),
        200,
    )
    .await
    .browser();
    let status = other
        .request("POST", "sessions/status")
        .header("idempotency-key", key.to_string());
    json_req(&rig.app, status, rig.request.clone(), 404)
        .await
        .error("not_found");
    empty(&rig.app, rig.alice.request("POST", "auth/logout"), 204).await;
    revoked(&mut peer, &grant).await;
    denied(&mut peer, renewal(&grant, 1)).await;
    denied(&mut peer, redeem(&pending)).await;
    assert_eq!(rig.capabilities(&other).await.len(), 1);
}

#[tokio::test]
async fn replacement_control_epoch_never_accepts_old_tickets_or_leases() {
    let rig = Rig::launch().await;
    let mut previous = rig.online().await;
    let key = Uuid::new_v4();
    let grant = ready(&mut previous, &rig, key).await;
    let pending = rig.issue(Uuid::new_v4()).await;
    let mut current = rig.relay.open().await;
    let _ = timeout(WAIT, previous.next()).await.unwrap();
    assert_eq!(rig.status(key).await["state"], "failed");
    denied(&mut current, renewal(&grant, 1)).await;
    denied(&mut current, redeem(&pending)).await;
    let fresh = ready(&mut current, &rig, Uuid::new_v4()).await;
    assert_ne!(grant.session_id, fresh.session_id);
}

#[tokio::test]
async fn concurrent_browser_retries_create_only_one_durable_intent() {
    let rig = Rig::launch().await;
    let _peer = rig.online().await;
    let key = Uuid::new_v4();
    let request = || {
        rig.post("sessions", key)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(rig.request.to_string()))
            .unwrap()
    };
    let (first, second) = tokio::join!(
        rig.app.clone().oneshot(request()),
        rig.app.clone().oneshot(request())
    );
    let statuses = (
        first.unwrap().status().as_u16(),
        second.unwrap().status().as_u16(),
    );
    assert!(matches!(statuses, (201, 409) | (409, 201)));
    let count = rig
        .data
        .db()
        .query_row("SELECT COUNT(*) FROM terminal_intents", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    let strict = rig
        .request
        .to_string()
        .replacen('{', r#"{"purpose":"terminal","#, 1);
    send(
        &rig.app,
        rig.post("sessions", Uuid::new_v4())
            .header(header::CONTENT_TYPE, "application/json"),
        strict,
        400,
    )
    .await
    .error("invalid_input");
    for header in ["idempotency-key", "content-type"] {
        let req = rig
            .post("sessions", Uuid::new_v4())
            .header(header, "duplicate");
        json_req(&rig.app, req, rig.request.clone(), 400)
            .await
            .error("invalid_input");
    }
    let no_csrf = request_no_csrf(&rig.alice);
    json_req(&rig.app, no_csrf, rig.request.clone(), 403)
        .await
        .error("csrf_invalid");
}

fn request_no_csrf(user: &Browser) -> Builder {
    request("POST", "sessions")
        .header(header::COOKIE, &user.cookie)
        .header("idempotency-key", Uuid::new_v4().to_string())
}

#[tokio::test]
async fn storage_failure_fences_the_transport_before_the_acceptance_is_sent() {
    let rig = Rig::launch().await;
    let mut peer = rig.online().await;
    let key = Uuid::new_v4();
    let pending = rig.issue(key).await;
    let db = rig.data.db();
    db.execute_batch(
        "CREATE TRIGGER injected_failure BEFORE UPDATE ON terminal_intents
        WHEN NEW.phase='attaching' BEGIN SELECT RAISE(ABORT,'simulated disk failure'); END;",
    )
    .unwrap();
    let bytes = control::encode_relay(&redeem(&pending)).unwrap();
    peer.send(Message::text(String::from_utf8(bytes).unwrap()))
        .await
        .unwrap();
    assert!(!matches!(
        timeout(WAIT, peer.next()).await.unwrap(),
        Some(Ok(Message::Text(_)))
    ));
    db.execute_batch("DROP TRIGGER injected_failure").unwrap();
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    assert_eq!(rig.status(key).await["state"], "failed");
    let mut next = rig.online().await;
    denied(&mut next, redeem(&pending)).await;
}

#[tokio::test]
async fn exclusive_boot_lock_and_restart_preserve_outcomes_without_recreating_access() {
    let mut rig = Rig::launch().await;
    assert!(matches!(
        dn7_server::control_plane(&rig.data.0, ORIGIN, None).await,
        Err(dn7_server::StartupError::Storage)
    ));
    let mut peer = rig.online().await;
    let current = Uuid::new_v4();
    let prior = ready(&mut peer, &rig, current).await;
    let key = Uuid::new_v4();
    let pending = rig.issue(key).await;
    drop(peer);
    rig.service.abort();
    let _ = (&mut rig.service).await;
    rig.app = Router::new();
    let cfg: Value =
        serde_json::from_slice(&fs::read(rig.relay.dir.0.join("relay.json")).unwrap()).unwrap();
    let fresh = Relay::new(cfg["bindings"][0].clone());
    let (app, server) = timeout(WAIT, async {
        loop {
            match dn7_server::control_plane(&rig.data.0, ORIGIN, Some(&fresh.dir.0)).await {
                Ok(r) => break r,
                Err(dn7_server::StartupError::Storage) => sleep(Duration::from_millis(10)).await,
                Err(e) => panic!("{e:?}"),
            }
        }
    })
    .await
    .unwrap();
    rig.app = app;
    rig.relay = fresh;
    rig.service = tokio::spawn(server.run());
    assert_eq!(rig.status(key).await["state"], "failed");
    assert_eq!(rig.status(current).await["state"], "failed");
    let mut link = rig.online().await;
    denied(&mut link, redeem(&pending)).await;
    denied(&mut link, renewal(&prior, 1)).await;
    json_req(
        &rig.app,
        rig.post("sessions", key),
        rig.request.clone(),
        409,
    )
    .await
    .error("operation_conflict");
    ready(&mut link, &rig, Uuid::new_v4()).await;
}

#[tokio::test]
async fn invalid_or_shared_mapping_never_activates_authorization() {
    let data = Data::new();
    let cfg = Relay::new(json!({
        "owner_id":Uuid::new_v4(),"device_id":Uuid::new_v4(),"device_version":1,
        "identity_id":Uuid::new_v4(),"identity_version":1,"host":"test.invalid",
        "port":22,"username":"u","kind":"private_key","algorithm":"ssh-ed25519",
        "fingerprint":format!("SHA256:{}",STANDARD_NO_PAD.encode([0u8;32])),"budget_ref":"test"
    }));
    let file = cfg.dir.0.join("relay.json");
    let original: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    for (path, value) in [
        ("/terminal", json!("0.0.0.0:17443")),
        ("/control", json!("203.0.113.1:18443")),
        ("/bindings/0/port", json!(0)),
        ("/bindings/0/device_version", json!(0)),
        ("/bindings/0/fingerprint", json!("unverified")),
        ("/bindings/0/identity_version", json!(-1)),
        ("/instance_id", json!("not-an-instance")),
        (
            "/bindings",
            json!([original["bindings"][0], original["bindings"][0]]),
        ),
    ] {
        let mut broken = original.clone();
        *broken.pointer_mut(path).unwrap() = value;
        fs::write(&file, broken.to_string()).unwrap();
        assert!(matches!(
            dn7_server::control_plane(&data.0, ORIGIN, Some(&cfg.dir.0)).await,
            Err(dn7_server::StartupError::Relay)
        ));
    }
    fs::write(&file, original.to_string()).unwrap();
    fs::set_permissions(
        cfg.dir.0.join("control.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(matches!(
        dn7_server::control_plane(&data.0, ORIGIN, Some(&cfg.dir.0)).await,
        Err(dn7_server::StartupError::Relay)
    ));
    fs::set_permissions(
        cfg.dir.0.join("control.key"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(cfg.dir.0.join("instance.der"), "invalid").unwrap();
    assert!(matches!(
        dn7_server::control_plane(&data.0, ORIGIN, Some(&cfg.dir.0)).await,
        Err(dn7_server::StartupError::Relay)
    ));
    assert!(!data.0.exists());
}
