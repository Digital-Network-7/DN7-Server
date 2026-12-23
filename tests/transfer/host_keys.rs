//! File approval remains independent of terminal and directory policy.
use super::*;

#[tokio::test]
async fn host_keys_file_only_policy_retires_tickets_and_preserves_uncertain_uploads() {
    for committing in [false, true] {
        let rig = Rig::configured(json!(["download", "upload"]), false, true).await;
        let path = &format!("host-keys/{}", rig.binding()["device_id"].as_str().unwrap());
        let mut peer = rig.files.open().await;
        let first = empty(&rig.app, secure(rig.alice.request("GET", path)), 200)
            .await
            .value;
        assert_eq!(first["state"], "pending");
        let permit = |action| json!({"target":first["target"],"action":action});
        json_req(
            &rig.app,
            secure(rig.other.change("PUT", path, 1)),
            permit("confirm"),
            404,
        )
        .await
        .error("not_found");
        assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
        json_req(
            &rig.app,
            rig.post(&rig.alice, "transfers", Uuid::new_v4()),
            rig.request("download"),
            403,
        )
        .await
        .error("transfer_denied");
        json_req(
            &rig.app,
            secure(rig.alice.change("PUT", path, 1)),
            permit("confirm"),
            200,
        )
        .await;
        assert_eq!(
            rig.capabilities(&rig.alice).await.as_array().unwrap().len(),
            1
        );
        json_req(
            &rig.app,
            rig.post(&rig.alice, "transfers", Uuid::new_v4()),
            rig.request("list"),
            403,
        )
        .await
        .error("transfer_denied");
        let pending = rig.issue("download").await;
        let upload = streaming(&mut peer, &rig, "upload").await;
        if committing {
            ack(&mut peer, &progress(&upload, 2, Phase::Committing, 19)).await;
        }
        let pulled = json_req(
            &rig.app,
            secure(rig.alice.change("PUT", path, 2)),
            permit("revoke"),
            200,
        )
        .await;
        assert_eq!(pulled.value["state"], "revoked");
        revoked(&mut peer, &upload).await;
        assert_eq!(rig.get(pending.transfer_id).await.phase, Phase::Cancelled);
        let end = if committing {
            Phase::Uncertain
        } else {
            Phase::Cancelled
        };
        assert_eq!(rig.get(upload.transfer_id).await.phase, end);
        assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
        json_req(
            &rig.app,
            secure(rig.alice.change("PUT", path, 3)),
            permit("confirm"),
            200,
        )
        .await;
        deny(&mut peer, &redeem(&pending)).await;
        deny(&mut peer, &renewal(&upload, 1)).await;
        deny(&mut peer, &progress(&upload, 3, Phase::Succeeded, 19)).await;
        assert_eq!(rig.get(upload.transfer_id).await.phase, end);
        streaming(&mut peer, &rig, "download").await;
    }
}

#[tokio::test]
async fn host_keys_roles_must_agree_and_share_exactly_one_enrollment() {
    use dn7_server::{ControlDirectories, StartupError, control_plane_with_options};
    let data = Data::new();
    let app = data.router();
    let (alice, mut binding) = transport::asset(&app, "127.0.0.1").await;
    drop(app);
    let relay = crate::terminal::Relay::new(binding.clone());
    binding["require_owner_confirmation"] = json!(true);
    let files = Files::new(binding.clone(), json!(["download"]));
    let mut options = ControlDirectories {
        relay: Some(&relay.dir.0),
        files: Some(&files.dir.0),
        ..Default::default()
    };
    assert!(matches!(
        control_plane_with_options(&data.0, HTTPS, options).await,
        Err(StartupError::Transfer)
    ));
    let terminal = crate::terminal::Relay::new(binding.clone());
    options.relay = Some(&terminal.dir.0);
    let (app, _controller) = control_plane_with_options(&data.0, HTTPS, options)
        .await
        .unwrap();
    let path = format!("host-keys/{}", binding["device_id"].as_str().unwrap());
    let record = empty(&app, secure(alice.request("GET", &path)), 200)
        .await
        .value;
    assert_eq!(record["version"], 1);
    assert_eq!(record["state"], "pending");
    let approved = json_req(
        &app,
        secure(alice.change("PUT", &path, 1)),
        json!({"action":"confirm","target":record["target"]}),
        200,
    )
    .await;
    assert_eq!(approved.value["version"], 2);
    assert_eq!(
        data.db()
            .query_row(
                "SELECT COUNT(*) FROM host_key_reviews WHERE state='trusted' AND version=2",
                [],
                |r| r.get::<_, usize>(0)
            )
            .unwrap(),
        1
    );
}
