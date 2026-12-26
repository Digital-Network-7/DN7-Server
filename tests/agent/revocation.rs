use super::*;

// Hold the SQLite writer while the owner request enters the FIFO. Deliver
// a real mTLS heartbeat while the terminal event is still uncommitted.
async fn before_heartbeat<T>(
    rig: &Rig,
    peer: &mut Socket,
    control: &Value,
    decision: impl Future<Output = T>,
) -> T {
    let blocker = rig.data.db();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    tokio::pin!(decision);
    assert!(
        timeout(Duration::from_millis(20), &mut decision)
            .await
            .is_err()
    );
    let ping = message("agent.heartbeat", json!({"control": control, "seq":"1"}));
    peer.send(Frame::text(ping.to_string())).await.unwrap();
    assert!(
        timeout(Duration::from_millis(40), peer.next())
            .await
            .is_err()
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    timeout(WAIT, decision).await.unwrap()
}

async fn expect_revoked(peer: &mut Socket, control: &Value) {
    let event = read(peer, Direction::ControlReply).await;
    assert_eq!(event["type"], "agent.revoked");
    assert_eq!(event["payload"], *control);
    assert!(event.get("request_id").is_none());
    closed(peer).await;
}

#[tokio::test]
async fn owner_revocation_precedes_a_waiting_heartbeat_rejection() {
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let (mut peer, control) = rig.connect(0, &binding, false).await;
    let decision = rig.action(&rig.owner, REVOKE, binding.clone(), 200);
    assert_eq!(
        before_heartbeat(&rig, &mut peer, &control, decision).await,
        binding
    );
    expect_revoked(&mut peer, &control).await;
    assert_eq!(rig.list(&rig.owner).await["items"], json!([]));
    let mut stale = rig.config.open(0, false).await;
    let denied = rpc(&mut stale, "agent.register", registration(&binding, false)).await;
    assert_eq!(denied["type"], "agent.error");
    assert_eq!(denied["payload"]["code"], "denied");
}

#[tokio::test]
async fn replacement_precedes_old_heartbeat_but_does_not_retire_its_successor() {
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let (mut peer, control) = rig.connect(0, &binding, false).await;
    let (mut applicant, pending) = rig.start(1).await;
    let preview = rig.preview(&pending, Some(&binding)).await;
    let decision = rig.action(&rig.owner, CONFIRM, confirmation(&preview), 200);
    let approved = before_heartbeat(&rig, &mut peer, &control, decision).await;
    expect_revoked(&mut peer, &control).await;
    assert_eq!(
        read(&mut applicant, Direction::EnrollmentReply).await["payload"],
        approved
    );
    let next = &approved["binding"];
    assert_eq!(next["device_id"], binding["device_id"]);
    assert_ne!(next["agent_id"], binding["agent_id"]);
    let (mut successor, current) = rig.connect(1, next, false).await;
    Paired::heartbeat(&mut successor, &current, 1).await;
}

#[tokio::test]
async fn same_installation_reconnect_closes_a_waiting_link_without_revocation() {
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let (mut prior, control) = rig.connect(0, &binding, false).await;
    let mut next = rig.config.open(0, false).await;
    let reconnect = rpc(&mut next, "agent.register", registration(&binding, false));
    let reply = before_heartbeat(&rig, &mut prior, &control, reconnect).await;
    closed(&mut prior).await;
    assert_eq!(reply["type"], "agent.registered");
    let current = &reply["payload"]["control"];
    assert_ne!(current["control_id"], control["control_id"]);
    Paired::heartbeat(&mut next, current, 1).await;
}

#[tokio::test]
async fn failed_commit_cannot_revoke_a_waiting_link() {
    let rig = Rig::new().await;
    let binding = rig.bind(0, None).await;
    let (mut peer, control) = rig.connect(0, &binding, false).await;
    let db = rig.data.db();
    db.execute_batch("CREATE TABLE broken_commit (owner TEXT REFERENCES accounts(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER break_revoke AFTER UPDATE OF revoked_at ON agent_bindings BEGIN
          INSERT INTO broken_commit VALUES('missing');
        END;").unwrap();
    let revoke = json_req(
        &rig.app,
        rig.owner.request("POST", REVOKE),
        owner_message(REVOKE, binding.clone()),
        503,
    );
    before_heartbeat(&rig, &mut peer, &control, revoke)
        .await
        .error("unavailable");
    closed(&mut peer).await;
    let (mut restored, current) = rig.connect(0, &binding, false).await;
    Paired::heartbeat(&mut restored, &current, 1).await;
}
