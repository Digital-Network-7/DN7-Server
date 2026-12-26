use super::super::metering::Meter;
use super::*;
use dn7_protocol::metering::v1::{Body as Wire, Kind};

pub(super) async fn launch() -> (Rig, Meter) {
    configured(None).await
}
async fn configured(drain: Option<u32>) -> (Rig, Meter) {
    let data = Data::new();
    if drain.is_some() {
        crate::admin::provision(&data, "lead", "administrator").await;
    }
    let app = data.router();
    let (alice, binding) = transport::asset(&app, "127.0.0.1").await;
    let other = register(&app, "other@example.invalid").await;
    drop(app);
    let files = Files::new(binding, json!(["list", "download", "upload"]));
    let meter = Meter::new(&data, &files.config);
    let policy = drain.map(|duration| crate::admin::node::policy(&files.config, duration));
    let (app, controller) = dn7_server::control_plane_with_options(
        &data.0,
        HTTPS,
        dn7_server::ControlDirectories {
            files: Some(&files.dir.0),
            metering: Some(&meter.dir.0),
            node_budget: policy.as_ref().map(|p| p.0.as_path()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let admin = if drain.is_some() {
        Some(crate::admin::management(&controller).await)
    } else {
        None
    };
    let service = tokio::spawn(controller.run());
    let rig = Rig {
        data,
        files,
        alice,
        other,
        app,
        admin,
        service,
    };
    (rig, meter)
}

#[tokio::test(flavor = "current_thread")]
async fn file_and_metering_control_survive_descriptor_pressure() {
    if !transport::limited_listeners_child(
        "transfer::traffic::file_and_metering_control_survive_descriptor_pressure",
        2,
    ) {
        return;
    }
    let (rig, meter) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let up = streaming(&mut peer, &rig, "upload").await;
    let granted = m.acquire(&m.task(up.transfer_id, Kind::Upload)).await;
    let pending = [meter.address, rig.files.control]
        .map(|address| std::net::TcpStream::connect(address).unwrap());
    transport::exhaust_descriptors().await;
    drop(pending);

    // Keep both original control generations through committing and return.
    ack(&mut peer, &progress(&up, 2, Phase::Streaming, 5)).await;
    assert!(matches!(
        m.call(Wire::Renew(granted.allocation.scope)).await,
        Wire::Renewed(_)
    ));
    ack(&mut peer, &progress(&up, 3, Phase::Committing, 19)).await;
    m.report(&granted, 1, 19, 0, true).await;
    m.settle(&granted, 1, 19, 0).await;
    ack(&mut peer, &progress(&up, 4, Phase::Succeeded, 19)).await;
    assert_eq!(rig.get(up.transfer_id).await.phase, Phase::Succeeded);

    // Make fresh accepts observable even on kernels that drop queued peers.
    timeout(WAIT, meter.dial()).await.unwrap();
    rig.files.open().await;
}

#[tokio::test]
async fn upload_failure_after_intent_does_not_refund_confirmed_staging_writes() {
    let (rig, meter) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let grant = streaming(&mut peer, &rig, "upload").await;
    let task = m.task(grant.transfer_id, Kind::Upload);
    let paid = m.acquire(&task).await;
    ack(&mut peer, &progress(&grant, 2, Phase::Committing, 19)).await;
    ack(&mut peer, &progress(&grant, 3, Phase::Failed, 19)).await;
    m.reject(Wire::Acquire(task)).await;
    m.report(&paid, 1, 19, 0, true).await;
    m.settle(&paid, 1, 19, 0).await;
    let status = rig.get(grant.transfer_id).await;
    assert_eq!(status.phase, Phase::Failed);
    assert_eq!(status.confirmed_bytes.get(), 19);
    let state = empty(
        &rig.app,
        secure(rig.alice.request("GET", "account/membership")),
        200,
    )
    .await
    .value;
    assert_eq!(state["usage"]["uploaded_bytes"], "19");
    assert_eq!(state["usage"]["reserved_bytes"], "0");
}

#[tokio::test]
async fn files_require_matching_streams_and_share_one_aggregate_allocation() {
    let (rig, meter) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let up = accept(&mut peer, &rig.issue("upload").await).await;
    m.reject(Wire::Acquire(m.task(up.transfer_id, Kind::Upload)))
        .await;
    ack(&mut peer, &progress(&up, 1, Phase::Streaming, 0)).await;
    m.reject(Wire::Acquire(m.task(up.transfer_id, Kind::Download)))
        .await;
    let send = m.acquire(&m.task(up.transfer_id, Kind::Upload)).await;
    let down = streaming(&mut peer, &rig, "download").await;
    let recv = m.acquire(&m.task(down.transfer_id, Kind::Download)).await;
    assert!(send.allocation.same_share(&recv.allocation));
    assert_eq!(send.allocation.expires_at, recv.allocation.expires_at);
    rig.cancel(up.transfer_id).await;
    revoked(&mut peer, &up).await;
    m.reject(Wire::Acquire(m.task(up.transfer_id, Kind::Upload)))
        .await;
    m.report(&send, 1, 15, 0, true).await;
    assert!(matches!(
        m.call(Wire::Renew(recv.allocation.scope)).await,
        Wire::Renewed(_)
    ));
    rig.cancel(down.transfer_id).await;
    revoked(&mut peer, &down).await;
    m.reject(Wire::Renew(recv.allocation.scope)).await;
    m.report(&recv, 1, 0, 40, true).await;
    m.settle(&recv, 2, 15, 40).await;
    let state = empty(
        &rig.app,
        secure(rig.alice.request("GET", "account/membership")),
        200,
    )
    .await
    .value;
    assert_eq!(state["usage"]["uploaded_bytes"], "15");
    assert_eq!(state["usage"]["downloaded_bytes"], "40");
    assert_eq!(state["usage"]["reserved_bytes"], "0");
}

#[tokio::test]
async fn business_commit_and_progress_need_live_task_but_final_ack_can_cross_settlement() {
    let (rig, meter) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let up = streaming(&mut peer, &rig, "upload").await;
    deny(&mut peer, &progress(&up, 2, Phase::Streaming, 1)).await;
    deny(&mut peer, &progress(&up, 2, Phase::Committing, 19)).await;
    deny(&mut peer, &renewal(&up, 1)).await;
    let granted = m.acquire(&m.task(up.transfer_id, Kind::Upload)).await;
    ack(&mut peer, &progress(&up, 2, Phase::Streaming, 5)).await;
    assert!(matches!(
        exchange(&mut peer, &renewal(&up, 1)).await,
        Control::Renewed(_)
    ));
    ack(&mut peer, &progress(&up, 3, Phase::Committing, 19)).await;
    m.report(&granted, 1, 19, 0, true).await;
    m.settle(&granted, 1, 19, 0).await;
    deny(&mut peer, &renewal(&up, 2)).await;
    let done = progress(&up, 4, Phase::Succeeded, 19);
    ack(&mut peer, &done).await;
    ack(&mut peer, &done).await;
    assert_eq!(rig.get(up.transfer_id).await.phase, Phase::Succeeded);
}

#[tokio::test]
async fn list_metadata_is_unmetered_and_rejected_data_tasks_allow_zero_byte_cleanup() {
    let (rig, meter) = launch().await;
    let _m = meter.open().await;
    let mut peer = rig.online().await;
    let list = streaming(&mut peer, &rig, "list").await;
    ack(&mut peer, &progress(&list, 2, Phase::Succeeded, 0)).await;
    let down = streaming(&mut peer, &rig, "download").await;
    deny(&mut peer, &progress(&down, 2, Phase::Succeeded, 0)).await;
    deny(&mut peer, &progress(&down, 2, Phase::Succeeded, 58)).await;
    deny(&mut peer, &progress(&down, 2, Phase::Failed, 54)).await;
    ack(&mut peer, &progress(&down, 2, Phase::Failed, 0)).await;
    assert_eq!(rig.get(down.transfer_id).await.phase, Phase::Failed);
    assert_eq!(
        rig.data
            .db()
            .query_row("SELECT count(*) FROM traffic_allocations", [], |r| r
                .get::<_, u32>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn zero_length_upload_grant_cannot_create_billed_bytes() {
    use dn7_protocol::metering::v1::{Report as Evidence, Task};
    let (rig, meter) = launch().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let mut request = rig.request("upload");
    request["upload_bytes"] = json!("0");
    let issued = rig.create(Uuid::new_v4(), request).await;
    let up = accept(&mut peer, &issued).await;
    ack(&mut peer, &progress(&up, 1, Phase::Streaming, 0)).await;
    deny(&mut peer, &progress(&up, 2, Phase::Committing, 0)).await;
    let granted = m.acquire(&m.task(up.transfer_id, Kind::Upload)).await;
    let evidence = Evidence {
        task: Task {
            scope: granted.allocation.scope,
            kind: granted.kind,
            task_id: granted.task_id,
        },
        sequence: SequenceNumber::new(1),
        final_report: true,
        up: ByteCount::new(1),
        down: ByteCount::new(0),
        high: ByteCount::new(1),
        unknown_up: ByteCount::new(0),
        unknown_down: ByteCount::new(0),
        unknown_high: ByteCount::new(0),
    };
    m.reject(Wire::Report(evidence)).await;
    deny(&mut peer, &progress(&up, 2, Phase::Committing, 0)).await;
    let history = empty(
        &rig.app,
        secure(rig.alice.request("GET", "account/usage?limit=1")),
        200,
    )
    .await
    .value;
    assert_eq!(history["periods"][0]["usage"]["uploaded_bytes"], "0");
    assert_eq!(history["periods"][0]["usage"]["frozen_bytes"], "800");
}

#[tokio::test]
async fn budget_drain_stops_unmetered_pending_files_and_hard_stop_preserves_commit_uncertainty() {
    let (rig, meter) = configured(Some(12)).await;
    let lead = crate::admin::node::Lead::new(rig.admin.clone().unwrap()).await;
    lead.open().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let ticket = rig.issue("list").await;
    let up = streaming(&mut peer, &rig, "upload").await;
    let paid = m.acquire(&m.task(up.transfer_id, Kind::Upload)).await;
    let original = renewal(&up, 1);
    let Control::Renewed(normal) = exchange(&mut peer, &original).await else {
        panic!("missing renewal")
    };
    assert!(normal.lease_ttl_ms.get() > 12_000);
    let early = streaming(&mut peer, &rig, "download").await;
    assert_eq!(lead.mode("drain").await["mode"], "drain");
    revoked(&mut peer, &early).await;
    deny(&mut peer, &redeem(&ticket)).await;
    m.reject(Wire::Acquire(m.task(early.transfer_id, Kind::Download)))
        .await;
    assert_eq!(rig.get(early.transfer_id).await.phase, Phase::Failed);
    assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers", Uuid::new_v4()),
        rig.request("list"),
        503,
    )
    .await
    .error("relay_unavailable");
    for request in [original, renewal(&up, 2)] {
        let Control::Renewed(short) = exchange(&mut peer, &request).await else {
            panic!("missing bounded renewal")
        };
        assert!(short.lease_ttl_ms.get() <= 12_000);
    }
    let intent = progress(&up, 2, Phase::Committing, 19);
    ack(&mut peer, &intent).await;
    let stop = lead.sample(798_000_000_000).await;
    assert_eq!(stop["mode"], "locked");
    assert_eq!(stop["reason"], "exhausted");
    revoked(&mut peer, &up).await;
    assert_eq!(
        crate::metering::read(&mut m.socket).await.body,
        Wire::Stop(paid.allocation.scope)
    );
    deny(&mut peer, &intent).await;
    deny(&mut peer, &renewal(&up, 3)).await;
    let status = rig.get(up.transfer_id).await;
    assert_eq!(status.phase, Phase::Uncertain);
    assert!(status.cleanup_pending);
    assert_eq!(status.confirmed_bytes.get(), 19);
    m.report(&paid, 1, 19, 0, true).await;
    m.settle(&paid, 1, 19, 0).await;
    assert_eq!(rig.get(up.transfer_id).await.phase, Phase::Uncertain);
}

#[tokio::test]
async fn budget_drain_allows_success_and_its_final_receipt_after_meter_return() {
    let (rig, meter) = configured(Some(12)).await;
    let lead = crate::admin::node::Lead::new(rig.admin.clone().unwrap()).await;
    lead.open().await;
    let mut m = meter.open().await;
    let mut peer = rig.online().await;
    let upload = streaming(&mut peer, &rig, "upload").await;
    let paid = m.acquire(&m.task(upload.transfer_id, Kind::Upload)).await;
    assert_eq!(lead.mode("drain").await["mode"], "drain");
    ack(&mut peer, &progress(&upload, 2, Phase::Committing, 19)).await;
    m.report(&paid, 1, 19, 0, true).await;
    m.settle(&paid, 1, 19, 0).await;
    deny(&mut peer, &renewal(&upload, 1)).await;
    let result = progress(&upload, 3, Phase::Succeeded, 19);
    ack(&mut peer, &result).await;
    assert_eq!(lead.mode("stop").await["mode"], "locked");
    ack(&mut peer, &result).await;
    assert_eq!(rig.get(upload.transfer_id).await.phase, Phase::Succeeded);
}
