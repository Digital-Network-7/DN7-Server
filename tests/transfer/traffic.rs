use super::super::metering::Meter;
use super::*;
use dn7_protocol::metering::v1::{Body as Wire, Kind};

#[tokio::test]
async fn files_require_matching_streams_and_share_one_aggregate_allocation() {
    let data = Data::new();
    let app = data.router();
    let (alice, binding) = transport::asset(&app, "127.0.0.1").await;
    let other = register(&app, "other@example.invalid").await;
    drop(app);
    let files = Files::new(binding, json!(["list", "download", "upload"]));
    let meter = Meter::new(&data, &files.config);
    let (app, controller) = dn7_server::control_plane_with_metering(
        &data.0,
        HTTPS,
        None,
        None,
        Some(&files.dir.0),
        None,
        Some(&meter.dir.0),
    )
    .await
    .unwrap();
    let service = tokio::spawn(controller.run());
    let rig = Rig {
        data,
        files,
        alice,
        other,
        app,
        admin: None,
        service,
    };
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
