//! Revocation and crash recovery on a private SQLite database.
use super::*;

async fn committing(peer: &mut Socket, rig: &Rig) -> Grant {
    let grant = streaming(peer, rig, "upload").await;
    ack(peer, &progress(&grant, 2, Phase::Committing, 19)).await;
    grant
}
async fn closed(peer: &mut Socket) {
    assert!(!matches!(
        timeout(WAIT, peer.next()).await.unwrap(),
        Some(Ok(Frame::Text(_)))
    ));
}

async fn restart_without_files(rig: &mut Rig, peer: Socket) {
    rig.service.abort();
    let _ = (&mut rig.service).await;
    rig.app = Router::new();
    drop(peer);
    // The new process deliberately boots without any control credentials.
    rig.app = timeout(WAIT, async {
        loop {
            match dn7_server::application(&rig.data.0, HTTPS) {
                Ok(app) => break app,
                Err(dn7_server::StartupError::Storage) => sleep(Duration::from_millis(10)).await,
                Err(other) => panic!("{other:?}"),
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn definitive_failure_after_intent_keeps_progress_and_cleanup_evidence_across_restart() {
    let mut rig = Rig::new().await;
    let mut peer = rig.online().await;
    let mut recorded = Vec::new();
    for cleanup_pending in [false, true] {
        let grant = streaming(&mut peer, &rig, "upload").await;
        let mut intent = progress(&grant, 2, Phase::Committing, 19);
        let Control::Report(report) = &mut intent.body else {
            unreachable!()
        };
        report.cleanup_pending = true;
        ack(&mut peer, &intent).await;
        let mut failed = progress(&grant, 3, Phase::Failed, 19);
        let Control::Report(report) = &mut failed.body else {
            unreachable!()
        };
        report.cleanup_pending = cleanup_pending;
        ack(&mut peer, &failed).await;
        ack(&mut peer, &failed).await;
        deny(&mut peer, &intent).await;
        deny(&mut peer, &progress(&grant, 3, Phase::Succeeded, 19)).await;
        deny(&mut peer, &renewal(&grant, 1)).await;
        let status = rig.get(grant.transfer_id).await;
        assert_eq!(status.phase, Phase::Failed);
        assert_eq!(status.sequence.get(), 3);
        assert_eq!(status.confirmed_bytes.get(), 19);
        assert_eq!(status.cleanup_pending, cleanup_pending);
        recorded.push(status);
    }
    restart_without_files(&mut rig, peer).await;
    for status in recorded {
        assert_eq!(rig.get(status.transfer_id).await, status);
        assert_eq!(rig.cancel(status.transfer_id).await, status);
    }
}

#[tokio::test]
async fn cancellation_after_commit_intent_never_replays_a_commit_ack() {
    let rig = Rig::new().await;
    let mut peer = rig.online().await;
    let grant = committing(&mut peer, &rig).await;
    let status = rig.cancel(grant.transfer_id).await;
    assert_eq!(status.phase, Phase::Uncertain);
    assert_eq!(status.confirmed_bytes.get(), 19);
    assert!(status.cleanup_pending);
    revoked(&mut peer, &grant).await;
    deny(&mut peer, &progress(&grant, 2, Phase::Committing, 19)).await;
    deny(&mut peer, &progress(&grant, 3, Phase::Succeeded, 19)).await;
    deny(&mut peer, &progress(&grant, 3, Phase::Failed, 19)).await;
    deny(&mut peer, &renewal(&grant, 1)).await;
    assert_eq!(rig.cancel(grant.transfer_id).await, status);
    assert_eq!(rig.get(grant.transfer_id).await, status);
}

#[tokio::test]
async fn identity_and_target_changes_retire_pending_and_redeemed_tasks() {
    for resource in ["identities", "devices"] {
        let rig = Rig::new().await;
        let mut peer = rig.online().await;
        let grant = streaming(&mut peer, &rig, "upload").await;
        let pending = rig.issue("download").await;
        let identity_id = rig.binding()["identity_id"].as_str().unwrap();
        let (id, mut change) = if resource == "identities" {
            (identity_id, identity())
        } else {
            (
                rig.binding()["device_id"].as_str().unwrap(),
                device(Some(identity_id)),
            )
        };
        change["name"] = json!("Revised");
        let edit = secure(rig.alice.change("PUT", &format!("{resource}/{id}"), 1));
        json_req(&rig.app, edit, change, 200).await;
        assert_eq!(rig.get(pending.transfer_id).await.phase, Phase::Cancelled);
        assert_eq!(rig.get(grant.transfer_id).await.phase, Phase::Cancelled);
        assert!(rig.get(grant.transfer_id).await.cleanup_pending);
        assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
        revoked(&mut peer, &grant).await;
        deny(&mut peer, &redeem(&pending)).await;
        deny(&mut peer, &renewal(&grant, 1)).await;
        json_req(
            &rig.app,
            rig.post(&rig.alice, "transfers", Uuid::new_v4()),
            rig.request("list"),
            403,
        )
        .await
        .error("transfer_denied");
    }
}

#[tokio::test]
async fn suspension_fences_commit_and_pending_ticket_before_restore() {
    let rig = Rig::build(json!(["upload", "download"]), true).await;
    let admin = rig.admin.as_ref().unwrap();
    let operator = super::super::admin::Operator::login(admin, "lead").await;
    let owner = rig.binding()["owner_id"].as_str().unwrap();
    let mut peer = rig.online().await;
    let committing = committing(&mut peer, &rig).await;
    let pending = rig.issue("download").await;
    operator.state(admin, owner, 1, true, 204).await;
    revoked(&mut peer, &committing).await;
    deny(&mut peer, &redeem(&pending)).await;
    operator.state(admin, owner, 2, false, 204).await;
    deny(&mut peer, &progress(&committing, 2, Phase::Committing, 19)).await;
    empty(
        &rig.app,
        secure(rig.alice.request("GET", "transfers/capabilities")),
        401,
    )
    .await
    .error("unauthorized");
    let fresh = json_req(
        &rig.app,
        secure(request("POST", "auth/login")),
        credentials("owner@example.invalid"),
        200,
    )
    .await
    .browser();
    for (id, phase) in [
        (committing.transfer_id, "uncertain"),
        (pending.transfer_id, "cancelled"),
    ] {
        let status = empty(
            &rig.app,
            secure(fresh.request("GET", &format!("transfers/{id}"))),
            200,
        )
        .await;
        assert_eq!(status.value["phase"], phase);
    }
}

#[tokio::test]
async fn reconnect_even_with_the_same_certificate_invalidates_the_old_generation() {
    let rig = Rig::new().await;
    let mut old = rig.online().await;
    let running = streaming(&mut old, &rig, "download").await;
    let published = committing(&mut old, &rig).await;
    let pending = rig.issue("list").await;
    let mut new = rig.files.open().await;
    closed(&mut old).await;
    assert_eq!(rig.get(published.transfer_id).await.phase, Phase::Uncertain);
    assert_eq!(rig.get(running.transfer_id).await.phase, Phase::Failed);
    assert_eq!(rig.get(pending.transfer_id).await.phase, Phase::Failed);
    deny(&mut new, &redeem(&pending)).await;
    deny(&mut new, &renewal(&running, 1)).await;
    deny(&mut new, &progress(&published, 2, Phase::Committing, 19)).await;
    let fresh = streaming(&mut new, &rig, "list").await;
    assert_eq!(rig.get(fresh.transfer_id).await.phase, Phase::Streaming);
    drop(new);
    timeout(WAIT, async {
        while rig.get(fresh.transfer_id).await.phase == Phase::Streaming {
            sleep(Duration::from_millis(5)).await
        }
    })
    .await
    .unwrap();
    assert_eq!(rig.get(fresh.transfer_id).await.phase, Phase::Failed);
    assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
}

#[tokio::test]
async fn restart_without_transport_persists_uncertainty_and_never_revives_authority() {
    let mut rig = Rig::new().await;
    let mut peer = rig.online().await;
    let key = Uuid::new_v4();
    let request = rig.request("upload");
    let issued = rig.create(key, request.clone()).await;
    let grant = accept(&mut peer, &issued).await;
    ack(&mut peer, &progress(&grant, 1, Phase::Streaming, 0)).await;
    ack(&mut peer, &progress(&grant, 2, Phase::Committing, 19)).await;
    let running = streaming(&mut peer, &rig, "upload").await;
    let waiting = rig.issue("list").await;
    restart_without_files(&mut rig, peer).await;
    let result = rig.get(grant.transfer_id).await;
    assert_eq!(result.phase, Phase::Uncertain);
    assert!(result.cleanup_pending);
    let failed = rig.get(running.transfer_id).await;
    assert_eq!(failed.phase, Phase::Failed);
    assert!(failed.cleanup_pending);
    assert_eq!(rig.get(waiting.transfer_id).await.phase, Phase::Failed);
    let recovered = json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers/status", key),
        request.clone(),
        200,
    )
    .await;
    assert_eq!(recovered.value, serde_json::to_value(result).unwrap());
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers", key),
        request,
        409,
    )
    .await
    .error("operation_conflict");
    assert_eq!(rig.cancel(grant.transfer_id).await, result);
    assert_eq!(
        rig.data
            .db()
            .query_row(
                "SELECT COUNT(*) FROM transfer_tasks WHERE allocation IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn failed_sql_commit_cannot_acknowledge_publication() {
    let rig = Rig::new().await;
    let mut peer = rig.online().await;
    let grant = streaming(&mut peer, &rig, "upload").await;
    let db = rig.data.db();
    db.execute_batch("CREATE TABLE fail_commit (owner TEXT REFERENCES accounts(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fail_publish AFTER UPDATE OF status ON transfer_tasks
        WHEN instr(CAST(NEW.status AS TEXT),'committing')>0 BEGIN
            INSERT INTO fail_commit VALUES('missing');
        END;").unwrap();
    write(&mut peer, &progress(&grant, 2, Phase::Committing, 19)).await;
    closed(&mut peer).await;
    assert_eq!(rig.capabilities(&rig.alice).await, json!([]));
    let result = rig.get(grant.transfer_id).await;
    assert_eq!(result.phase, Phase::Failed);
    assert_eq!(result.sequence.get(), 1);
    assert!(result.cleanup_pending);
    let mut fresh = rig.online().await;
    deny(&mut fresh, &progress(&grant, 2, Phase::Committing, 19)).await;
    let grant = streaming(&mut fresh, &rig, "list").await;
    ack(&mut fresh, &progress(&grant, 2, Phase::Succeeded, 0)).await;
}

#[tokio::test]
async fn malformed_or_wrong_direction_frame_terminates_all_pending_work() {
    let rig = Rig::new().await;
    for raw in [r#"{"v":1,"v":1}"#.to_owned(), " ".repeat(v1::MAX_BYTES + 1)] {
        let mut peer = rig.online().await;
        let pending = rig.issue("upload").await;
        peer.send(Frame::text(raw)).await.unwrap();
        closed(&mut peer).await;
        assert_eq!(rig.get(pending.transfer_id).await.phase, Phase::Failed);
    }
}

#[tokio::test]
async fn login_expiry_caps_ticket_and_lease_and_retires_an_active_task() {
    let rig = Rig::new().await;
    let mut peer = rig.online().await;
    let db = rig.data.db();
    let owner = rig.binding()["owner_id"].as_str().unwrap();
    db.execute(
        "UPDATE browser_sessions SET expires_at=unixepoch()+15 WHERE owner_id=?",
        [owner],
    )
    .unwrap();
    let end: i64 = db
        .query_row(
            "SELECT expires_at FROM browser_sessions WHERE owner_id=?",
            [owner],
            |row| row.get(0),
        )
        .unwrap();
    let issued = rig.issue("download").await;
    assert_eq!(issued.expires_at.unix_millis(), end * 1000);
    let Control::Granted(grant) = exchange(&mut peer, &redeem(&issued)).await else {
        panic!("no lease")
    };
    assert!(grant.lease_ttl_ms.get() <= 15_000);
    let raw: Vec<u8> = db
        .query_row(
            "SELECT allocation FROM transfer_tasks WHERE redeemed_at IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(serde_json::from_slice::<Grant>(&raw).unwrap(), grant);
    let Control::Renewed(renewed) = exchange(&mut peer, &renewal(&grant, 1)).await else {
        panic!("no renewal")
    };
    assert!(renewed.lease_ttl_ms <= grant.lease_ttl_ms);
    db.execute("UPDATE browser_sessions SET issued_at=unixepoch()-30,expires_at=unixepoch()-1 WHERE owner_id=?",[owner]).unwrap();
    revoked(&mut peer, &grant).await;
    deny(&mut peer, &renewal(&grant, 2)).await;
    empty(
        &rig.app,
        secure(rig.alice.request("GET", "transfers/capabilities")),
        401,
    )
    .await
    .error("unauthorized");
}
