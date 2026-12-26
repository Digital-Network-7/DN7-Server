//! Synthetic business controls. A Pong on the same socket confirms that
//! the server consumed the preceding admission frame before any HTTP check.
use super::*;
use dn7_protocol::handshake::CONTROL_PATH;
use dn7_protocol::metering::v1::Body as Wire;
use std::net::Ipv4Addr;
use tokio::net::TcpStream;
use tokio_tungstenite::{client_async, tungstenite::client::IntoClientRequest};

pub(crate) const READY: &str = r#"{"type":"admission.v1","state":"ready"}"#;
pub(crate) const STOPPED: &str = r#"{"type":"admission.v1","state":"stopped"}"#;

pub(crate) async fn signal(peer: &mut Socket, state: &'static str) {
    peer.send(Message::text(state)).await.unwrap();
    peer.send(Message::Ping(Default::default())).await.unwrap();
    assert_eq!(
        timeout(WAIT, peer.next()).await.unwrap().unwrap().unwrap(),
        Message::Pong(Default::default())
    );
}

async fn upgrade(addr: SocketAddr, identity: &TlsConnector, path: &str) -> Socket {
    timeout(WAIT, async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = identity
            .connect(Ipv4Addr::LOCALHOST.into(), tcp)
            .await
            .unwrap();
        let mut req = format!("wss://{addr}{path}").into_client_request().unwrap();
        req.headers_mut()
            .insert("x-dn7-admission", "1".parse().unwrap());
        let (peer, response) = client_async(req, tls).await.unwrap();
        assert_eq!(response.headers()["x-dn7-admission"], "1");
        peer
    })
    .await
    .unwrap()
}

pub(crate) async fn open(
    addr: SocketAddr,
    identity: &TlsConnector,
    path: &str,
    first: &'static str,
) -> Socket {
    let mut peer = upgrade(addr, identity, path).await;
    signal(&mut peer, first).await;
    peer
}

impl Relay {
    pub(crate) async fn negotiated(&self, first: &'static str) -> Socket {
        open(self.control, &self.identity, CONTROL_PATH, first).await
    }
}

#[tokio::test]
async fn malformed_or_missing_initial_status_never_displaces_a_live_generation() {
    let rig = Rig::launch().await;
    let mut peer = rig.relay.negotiated(READY).await;
    let grant = ready(&mut peer, &rig, Uuid::new_v4()).await;
    let pending = rig.issue(Uuid::new_v4()).await;
    let candidate = || upgrade(rig.relay.control, &rig.relay.identity, CONTROL_PATH);

    // A business request cannot replace the required first status.
    let mut invalid = candidate().await;
    let body = control::encode_relay(&redeem(&pending)).unwrap();
    invalid
        .send(Message::text(String::from_utf8(body).unwrap()))
        .await
        .unwrap();
    assert!(matches!(
        timeout(WAIT, invalid.next()).await.unwrap(),
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
    let mut silent = candidate().await;
    assert!(matches!(
        exchange(&mut peer, renewal(&grant, 1)).await,
        Down::Renewed(_)
    ));
    assert!(matches!(
        timeout(Duration::from_secs(5) + WAIT, silent.next())
            .await
            .unwrap(),
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
    assert_eq!(rig.capabilities(&rig.alice).await.len(), 1);
    accept(&mut peer, &pending).await;
    assert!(matches!(
        exchange(&mut peer, renewal(&grant, 2)).await,
        Down::Renewed(_)
    ));
}

#[tokio::test]
async fn stopping_blocks_new_tickets_and_replacement_but_retains_the_active_lease() {
    let (rig, meter, _) = traffic::launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.relay.negotiated(READY).await;
    let (grant, metered) = traffic::metered(&mut peer, &rig, &mut m).await;
    let key = Uuid::new_v4();
    let pending = rig.issue(key).await;
    let replaced = Uuid::new_v4();
    rig.issue(replaced).await;
    let replace = |id, generation: &str| {
        rig.post("sessions/replace", id)
            .header("x-ticket-generation", generation)
    };
    json_req(&rig.app, replace(replaced, "1"), rig.request.clone(), 200).await;

    signal(&mut peer, STOPPED).await;
    signal(&mut peer, READY).await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    for request in [rig.post("sessions", Uuid::new_v4()), replace(key, "1")] {
        json_req(&rig.app, request, rig.request.clone(), 503)
            .await
            .error("relay_unavailable");
    }
    for request in [
        rig.post("sessions", key),
        replace(key, "2"),
        replace(replaced, "2"),
    ] {
        json_req(&rig.app, request, rig.request.clone(), 409)
            .await
            .error("operation_conflict");
    }
    denied(&mut peer, redeem(&pending)).await;
    assert_eq!(
        rig.status(key).await,
        json!({"session_id":pending.session_id,"generation":"1","state":"issued"})
    );
    empty(
        &rig.app,
        rig.alice
            .request("DELETE", &format!("sessions/{}", pending.session_id)),
        204,
    )
    .await;
    assert_eq!(rig.status(key).await["state"], "failed");
    assert!(matches!(
        m.call(Wire::Renew(metered.allocation.scope)).await,
        Wire::Renewed(_)
    ));
    assert!(matches!(
        exchange(&mut peer, renewal(&grant, 1)).await,
        Down::Renewed(_)
    ));
    advance(&mut peer, &grant, SessionState::Closing, 3).await;
    advance(&mut peer, &grant, SessionState::Closed, 4).await;
    advance(&mut peer, &grant, SessionState::Closed, 4).await;
    m.report(&metered, 1, 5, 10, true).await;
    m.settle(&metered, 1, 5, 10).await;

    // A legacy peer retains its original behavior on a fresh generation.
    let mut legacy = rig.online().await;
    denied(&mut legacy, renewal(&grant, 2)).await;
    traffic::metered(&mut legacy, &rig, &mut m).await;
}
