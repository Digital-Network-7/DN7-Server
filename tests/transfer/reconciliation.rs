use super::*;

const ENDPOINT: &str = "transfers/reconcile";

#[tokio::test]
async fn a_negative_status_is_not_a_fence_but_an_explicit_reconciliation_is() {
    let rig = Rig::new().await;
    let key = Uuid::new_v4();
    let request = rig.request("upload");
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers", key),
        request.clone(),
        503,
    )
    .await;
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers/status", key),
        request.clone(),
        404,
    )
    .await;
    let mut missing = rig.post(&rig.alice, ENDPOINT, key);
    missing.headers_mut().unwrap().remove("X-CSRF-Token");
    json_req(&rig.app, missing, request.clone(), 403)
        .await
        .error("csrf_invalid");
    for _ in 0..2 {
        let res = json_req(
            &rig.app,
            rig.post(&rig.alice, ENDPOINT, key),
            request.clone(),
            200,
        )
        .await;
        assert_eq!(res.value, json!({"created":false}));
    }
    let mut changed = request.clone();
    changed["path"] = "different".into();
    json_req(&rig.app, rig.post(&rig.alice, ENDPOINT, key), changed, 409)
        .await
        .error("operation_conflict");
    let _socket = rig.online().await;
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers", key),
        request.clone(),
        409,
    )
    .await
    .error("operation_conflict");
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers/status", key),
        request.clone(),
        404,
    )
    .await;
    // A plain 404 on another key must still permit an in-flight creation.
    let ok = Uuid::new_v4();
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers/status", ok),
        request.clone(),
        404,
    )
    .await;
    let issued = rig.create(ok, request.clone()).await;
    let res = json_req(
        &rig.app,
        rig.post(&rig.alice, ENDPOINT, ok),
        request.clone(),
        200,
    )
    .await;
    assert_eq!(
        res.value,
        json!({"created":true,"status":rig.get(issued.transfer_id).await})
    );
    let another = json_req(
        &rig.app,
        secure(super::super::request("POST", "auth/login")),
        credentials("owner@example.invalid"),
        200,
    )
    .await
    .browser();
    json_req(&rig.app, rig.post(&another, ENDPOINT, ok), request, 409)
        .await
        .error("operation_conflict");
    empty(
        &rig.app,
        secure(rig.alice.request("POST", "auth/logout")),
        204,
    )
    .await;
    assert_eq!(
        rig.data
            .db()
            .query_row("SELECT count(*) FROM transfer_fences", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn a_late_create_and_reconciliation_cannot_both_win() {
    let rig = Rig::new().await;
    let _socket = rig.online().await;
    for first in [false, true] {
        let key = Uuid::new_v4();
        let body = rig.request("download");
        let send = |route: &str| {
            let req = rig
                .post(&rig.alice, route, key)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            rig.app.clone().oneshot(req)
        };
        let (create, decision) = if first {
            tokio::join!(biased;send("transfers"),send(ENDPOINT))
        } else {
            let (b, a) = tokio::join!(biased;send(ENDPOINT),send("transfers"));
            (a, b)
        };
        let (create, decision) = (create.unwrap(), decision.unwrap());
        assert_eq!(decision.status(), 200);
        let reply: Value =
            serde_json::from_slice(&to_bytes(decision.into_body(), v1::MAX_BYTES).await.unwrap())
                .unwrap();
        match create.status().as_u16() {
            201 => {
                let raw = to_bytes(create.into_body(), v1::MAX_BYTES).await.unwrap();
                let issued: Issued = v1::decode(&raw).unwrap();
                assert_eq!(
                    reply,
                    json!({"created":true,"status":rig.get(issued.transfer_id).await})
                );
            }
            409 => assert_eq!(reply, json!({"created":false})),
            code => panic!("unexpected create status {code}"),
        }
        let second = json_req(&rig.app, rig.post(&rig.alice, ENDPOINT, key), body, 200).await;
        assert_eq!(reply, second.value);
    }
}

#[tokio::test]
async fn a_fence_is_bounded_per_login_and_survives_storage_failure_without_a_false_ack() {
    let rig = Rig::new().await;
    let db = rig.data.db();
    let body = rig.request("upload");
    let blocked = Uuid::new_v4();
    db.execute_batch(
        "CREATE TRIGGER simulate_full BEFORE INSERT ON transfer_fences
        BEGIN SELECT RAISE(ABORT,'no space'); END;",
    )
    .unwrap();
    json_req(
        &rig.app,
        rig.post(&rig.alice, ENDPOINT, blocked),
        body.clone(),
        503,
    )
    .await;
    assert_eq!(
        db.query_row("SELECT count(*) FROM transfer_fences", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute_batch("DROP TRIGGER simulate_full").unwrap();
    let result = json_req(
        &rig.app,
        rig.post(&rig.alice, ENDPOINT, blocked),
        body.clone(),
        200,
    )
    .await;
    assert_eq!(result.value, json!({"created":false}));
    db.execute_batch(
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<255)
        INSERT INTO transfer_fences SELECT owner_id,login_hash,randomblob(32),request_digest
        FROM (SELECT * FROM transfer_fences LIMIT 1),n;",
    )
    .unwrap();
    json_req(
        &rig.app,
        rig.post(&rig.alice, ENDPOINT, Uuid::new_v4()),
        body.clone(),
        429,
    )
    .await
    .error("rate_limited");
    let again = json_req(
        &rig.app,
        rig.post(&rig.alice, ENDPOINT, blocked),
        body.clone(),
        200,
    )
    .await;
    assert_eq!(again.value, result.value);
    let other = json_req(&rig.app, rig.post(&rig.other, ENDPOINT, blocked), body, 200).await;
    assert_eq!(other.value, json!({"created":false}));
    assert_eq!(
        db.query_row("SELECT count(*) FROM transfer_fences", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        257
    );
}
