//! File admission is scoped to its own control generation.
use super::*;
use crate::terminal::{
    Relay,
    admission::{self, READY, STOPPED, signal},
};
use dn7_protocol::metering::v1::{Body as Wire, Kind};

impl Files {
    async fn negotiated(&self, first: &'static str) -> Socket {
        admission::open(self.control, &self.identity, v1::CONTROL_PATH, first).await
    }
}

#[tokio::test]
async fn stopping_retains_reconciliation_and_metering_for_authorized_transfers() {
    let (rig, meter) = traffic::launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.files.negotiated(READY).await;
    let list = streaming(&mut peer, &rig, "list").await;
    let upload = streaming(&mut peer, &rig, "upload").await;
    let key = Uuid::new_v4();
    let pending = rig.create(key, rig.request("download")).await;
    let status = rig.get(pending.transfer_id).await;

    signal(&mut peer, STOPPED).await;
    assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
    let post = |id| rig.post(&rig.alice, "transfers", id);
    for op in ["list", "download", "upload"] {
        json_req(&rig.app, post(Uuid::new_v4()), rig.request(op), 503)
            .await
            .error("relay_unavailable");
    }
    deny(&mut peer, &redeem(&pending)).await;
    assert_eq!(rig.get(pending.transfer_id).await, status);
    let absent = Uuid::new_v4();
    for (id, expected) in [
        (key, json!({"created":true,"status":status})),
        (absent, json!({"created":false})),
    ] {
        let result = json_req(
            &rig.app,
            rig.post(&rig.alice, "transfers/reconcile", id),
            rig.request("download"),
            200,
        )
        .await;
        assert_eq!(result.value, expected);
        json_req(&rig.app, post(id), rig.request("download"), 409)
            .await
            .error("operation_conflict");
    }
    assert_eq!(
        rig.cancel(pending.transfer_id).await.phase,
        Phase::Cancelled
    );
    ack(&mut peer, &progress(&list, 2, Phase::Succeeded, 0)).await;

    // Streaming can precede the first metering request on the other socket.
    let grant = m.acquire(&m.task(upload.transfer_id, Kind::Upload)).await;
    assert!(matches!(
        m.call(Wire::Renew(grant.allocation.scope)).await,
        Wire::Renewed(_)
    ));
    assert!(matches!(
        exchange(&mut peer, &renewal(&upload, 1)).await,
        Control::Renewed(_)
    ));
    ack(&mut peer, &progress(&upload, 2, Phase::Committing, 19)).await;
    m.report(&grant, 1, 19, 0, true).await;
    m.settle(&grant, 1, 19, 0).await;
    let done = progress(&upload, 3, Phase::Succeeded, 19);
    ack(&mut peer, &done).await;
    ack(&mut peer, &done).await;
    assert_eq!(rig.get(upload.transfer_id).await.phase, Phase::Succeeded);
}

#[tokio::test]
async fn local_stop_preserves_connected_status_and_the_other_service() {
    let data = Data::new();
    crate::admin::provision(&data, "lead", "administrator").await;
    let app = data.router();
    let (alice, target) = transport::asset(&app, "127.0.0.1").await;
    drop(app);
    let relay = Relay::new(target.clone());
    let files = Files::new(target, json!(["list"]));
    let path = relay.dir.0.join("relay.json");
    let mut role: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    role["relay_id"] = files.config["relay_id"].clone();
    fs::write(path, role.to_string()).unwrap();
    let (app, controller) = dn7_server::control_plane_with_transfers(
        &data.0,
        HTTPS,
        Some(&relay.dir.0),
        None,
        Some(&files.dir.0),
    )
    .await
    .unwrap();
    let admin = crate::admin::management(&controller).await;
    let service = tokio::spawn(controller.run());
    let lead = crate::admin::Operator::login(&admin, "lead").await;
    let _terminal = relay.negotiated(STOPPED).await;
    let mut file = files.negotiated(READY).await;
    let check = async |sessions, transfers| {
        let services = lead.services(&admin).await;
        assert_eq!(services["relay"]["connected"], true);
        assert_eq!(services["file_relay"]["connected"], true);
        assert!(services.get("health").is_none());
        let summary = lead.health(&admin).await;
        let state = |count: usize| if count > 0 { "ready" } else { "stopped" };
        assert_eq!(summary["health"]["terminal_admission"], state(sessions));
        assert_eq!(summary["health"]["file_admission"], state(transfers));
        for (path, count) in [("sessions", sessions), ("transfers", transfers)] {
            let resp = empty(
                &app,
                secure(alice.request("GET", &format!("{path}/capabilities"))),
                200,
            )
            .await;
            assert_eq!(resp.value["items"].as_array().unwrap().len(), count);
        }
    };
    check(0, 1).await;
    let _next = relay.negotiated(READY).await;
    check(1, 1).await;
    signal(&mut file, STOPPED).await;
    check(1, 0).await;
    service.abort();
}
