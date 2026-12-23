use super::*;

#[tokio::test]
async fn browser_boundary_enforces_owner_login_key_and_original_request() {
    let rig = Rig::new().await;
    let _socket = rig.online().await;
    let key = Uuid::new_v4();
    let request = rig.request("upload");
    let issued = rig.create(key, request.clone()).await;
    let path = format!("transfers/{}", issued.transfer_id);
    for method in ["GET", "DELETE"] {
        empty(&rig.app, secure(rig.other.request(method, &path)), 404)
            .await
            .error("not_found");
    }
    json_req(
        &rig.app,
        rig.post(&rig.other, "transfers/status", key),
        request.clone(),
        404,
    )
    .await
    .error("not_found");
    json_req(
        &rig.app,
        rig.post(&rig.other, "transfers", Uuid::new_v4()),
        request.clone(),
        403,
    )
    .await
    .error("transfer_denied");
    json_req(
        &rig.app,
        secure(rig.alice.request("POST", "transfers")),
        request.clone(),
        400,
    )
    .await
    .error("invalid_input");
    json_req(
        &rig.app,
        rig.post(&rig.alice, "transfers", key)
            .header("Idempotency-Key", key.to_string()),
        request.clone(),
        400,
    )
    .await
    .error("invalid_input");
    json_req(
        &rig.app,
        rig.alice
            .request("POST", "transfers")
            .header("Idempotency-Key", key.to_string()),
        request.clone(),
        403,
    )
    .await
    .error("origin_denied");
    let mut missing = rig.post(&rig.alice, "transfers/status", key);
    missing.headers_mut().unwrap().remove("X-CSRF-Token");
    json_req(&rig.app, missing, request.clone(), 403)
        .await
        .error("csrf_invalid");
    let mut missing = secure(rig.alice.request("DELETE", &path));
    missing.headers_mut().unwrap().remove("X-CSRF-Token");
    empty(&rig.app, missing, 403).await.error("csrf_invalid");
    json_req(
        &rig.app,
        secure(rig.alice.request("DELETE", &path)),
        json!({}),
        400,
    )
    .await
    .error("invalid_input");
    let duplicate = request
        .to_string()
        .replacen('{', r#"{"operation":"upload","#, 1);
    send(
        &rig.app,
        rig.post(&rig.alice, "transfers", Uuid::new_v4())
            .header(header::CONTENT_TYPE, "application/json"),
        duplicate,
        400,
    )
    .await
    .error("invalid_input");
    for corrupt in [
        json!("../secret"),
        json!("bad//name"),
        json!("/root"),
        json!(".dn7-upload-test"),
    ] {
        let mut invalid = request.clone();
        invalid["path"] = corrupt;
        json_req(
            &rig.app,
            rig.post(&rig.alice, "transfers", Uuid::new_v4()),
            invalid,
            400,
        )
        .await
        .error("invalid_input");
    }
    let another = json_req(
        &rig.app,
        secure(super::super::request("POST", "auth/login")),
        credentials("owner@example.invalid"),
        200,
    )
    .await
    .browser();
    json_req(
        &rig.app,
        rig.post(&another, "transfers/status", key),
        request.clone(),
        404,
    )
    .await
    .error("not_found");
    json_req(&rig.app, rig.post(&another, "transfers", key), request, 409)
        .await
        .error("operation_conflict");
    empty(&rig.app, secure(another.request("GET", &path)), 200).await;
    assert_eq!(rig.get(issued.transfer_id).await.phase, Phase::Pending);
    empty(
        &rig.app,
        secure(rig.alice.request("POST", "auth/logout")),
        204,
    )
    .await;
    let status = empty(&rig.app, secure(another.request("GET", &path)), 200).await;
    assert_eq!(status.value["phase"], "cancelled");
}

#[tokio::test]
async fn each_operation_has_its_own_approval_even_without_a_listing() {
    for allowed in ["list", "download", "upload"] {
        let rig = Rig::build(json!([allowed]), false).await;
        let mut socket = rig.online().await;
        assert_eq!(
            rig.capabilities(&rig.alice).await[0]["operations"],
            json!([allowed])
        );
        for forbidden in ["list", "download", "upload"]
            .into_iter()
            .filter(|op| *op != allowed)
        {
            json_req(
                &rig.app,
                rig.post(&rig.alice, "transfers", Uuid::new_v4()),
                rig.request(forbidden),
                403,
            )
            .await
            .error("transfer_denied");
        }
        if allowed == "upload" {
            for size in ["10485761", "18446744073709551615"] {
                let mut request = rig.request("upload");
                request["upload_bytes"] = json!(size);
                json_req(
                    &rig.app,
                    rig.post(&rig.alice, "transfers", Uuid::new_v4()),
                    request,
                    403,
                )
                .await
                .error("transfer_denied");
            }
            let mut empty = rig.request("upload");
            empty["upload_bytes"] = json!("0");
            let g = accept(&mut socket, &rig.create(Uuid::new_v4(), empty).await).await;
            assert_eq!(g.max_bytes.get(), 0);
            ack(&mut socket, &progress(&g, 1, Phase::Streaming, 0)).await;
            ack(&mut socket, &progress(&g, 2, Phase::Committing, 0)).await;
            ack(&mut socket, &progress(&g, 3, Phase::Succeeded, 0)).await;
        } else {
            let g = streaming(&mut socket, &rig, allowed).await;
            let bytes = if allowed == "list" { 0 } else { 10_485_760 };
            assert_eq!(g.max_bytes.get(), bytes);
            deny(&mut socket, &progress(&g, 2, Phase::Committing, bytes)).await;
            deny(&mut socket, &progress(&g, 2, Phase::Streaming, bytes + 1)).await;
            ack(&mut socket, &progress(&g, 2, Phase::Succeeded, bytes)).await;
            assert_eq!(rig.get(g.transfer_id).await.phase, Phase::Succeeded);
        }
    }
}

#[tokio::test]
async fn concurrent_create_is_unique_and_disk_contains_no_ticket() {
    let rig = Rig::new().await;
    let _socket = rig.online().await;
    let key = Uuid::new_v4();
    let body = rig.request("upload");
    let create = || {
        let request = rig
            .post(&rig.alice, "transfers", key)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        rig.app.clone().oneshot(request)
    };
    let (one, two) = tokio::join!(create(), create());
    let mut replies = [one.unwrap(), two.unwrap()];
    replies.sort_by_key(|r| r.status());
    assert_eq!(replies[0].status(), 201);
    assert_eq!(replies[1].status(), 409);
    let raw = to_bytes(
        replies.into_iter().next().unwrap().into_body(),
        v1::MAX_BYTES,
    )
    .await
    .unwrap();
    let issued: Issued = v1::decode(&raw).unwrap();
    let secret = issued.ticket.expose().as_bytes();
    let db = rig.data.db();
    assert_eq!(
        db.query_row("SELECT count(*) FROM transfer_tasks", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    for path in fs::read_dir(&rig.data.0).unwrap() {
        let bytes = fs::read(path.unwrap().path()).unwrap();
        assert!(!bytes.windows(secret.len()).any(|w| w == secret));
    }
    let old = rig.cancel(issued.transfer_id).await;
    assert_eq!(old.phase, Phase::Cancelled);
    assert_eq!(rig.cancel(issued.transfer_id).await, old);
    assert!(
        db.query_row("SELECT allocation IS NULL FROM transfer_tasks", [], |r| {
            r.get::<_, bool>(0)
        })
        .unwrap()
    );
}

#[tokio::test]
async fn exact_renewal_replay_returns_only_remaining_ttl_and_cannot_cross_tasks() {
    let rig = Rig::new().await;
    let mut socket = rig.online().await;
    let a = streaming(&mut socket, &rig, "download").await;
    let b = streaming(&mut socket, &rig, "upload").await;
    let mut crossed = renewal(&a, 1);
    if let Control::Renew(x) = &mut crossed.body {
        x.lease_id = b.lease_id
    }
    deny(&mut socket, &crossed).await;
    deny(&mut socket, &renewal(&a, 2)).await;
    let first = renewal(&a, 1);
    let Control::Renewed(initial) = exchange(&mut socket, &first).await else {
        panic!("renewal refused")
    };
    assert_eq!(initial.lease_ttl_ms.get(), 60_000);
    sleep(Duration::from_millis(5)).await;
    let Control::Renewed(replay) = exchange(&mut socket, &first).await else {
        panic!("replay refused")
    };
    assert!(replay.lease_ttl_ms < initial.lease_ttl_ms);
    deny(&mut socket, &renewal(&a, 1)).await;
    let mut reused = renewal(&a, 2);
    reused.request_id = first.request_id;
    deny(&mut socket, &reused).await;
    assert!(matches!(
        exchange(&mut socket, &renewal(&a, 2)).await,
        Control::Renewed(_)
    ));
    deny(&mut socket, &first).await;
    ack(&mut socket, &progress(&b, 2, Phase::Streaming, 5)).await;
    deny(&mut socket, &progress(&b, 3, Phase::Streaming, 4)).await;
    let cancelled = rig.cancel(b.transfer_id).await;
    assert_eq!(cancelled.phase, Phase::Cancelled);
    assert!(cancelled.cleanup_pending);
    assert_eq!(cancelled.confirmed_bytes.get(), 5);
    revoked(&mut socket, &b).await;
    deny(&mut socket, &renewal(&b, 1)).await;
    deny(&mut socket, &progress(&b, 3, Phase::Committing, 19)).await;
    ack(&mut socket, &progress(&a, 2, Phase::Succeeded, 20)).await;
}

#[tokio::test]
async fn browser_password_rotation_stops_uploads_without_reviving_prior_tickets() {
    let rig = Rig::new().await;
    let mut socket = rig.online().await;
    let upload = streaming(&mut socket, &rig, "upload").await;
    let pending = rig.issue("download").await;
    let owner = "owner@example.invalid";
    let second = json_req(
        &rig.app,
        secure(super::super::request("POST", "auth/login")),
        credentials(owner),
        200,
    )
    .await
    .browser();
    let replacement = "replacement fixture only";
    json_req(
        &rig.app,
        secure(second.request("PUT", "account/password")),
        json!({"current_password":credentials(owner)["password"],"new_password":replacement}),
        204,
    )
    .await;
    revoked(&mut socket, &upload).await;
    deny(&mut socket, &renewal(&upload, 1)).await;
    for old in [&second, &rig.alice] {
        empty(&rig.app, secure(old.request("GET", "auth/me")), 401).await;
    }
    let fresh = json_req(
        &rig.app,
        secure(super::super::request("POST", "auth/login")),
        json!({"email":owner,"password":replacement}),
        200,
    )
    .await
    .browser();
    deny(&mut socket, &redeem(&pending)).await;
    for id in [upload.transfer_id, pending.transfer_id] {
        let status = empty(
            &rig.app,
            secure(fresh.request("GET", &format!("transfers/{id}"))),
            200,
        )
        .await;
        assert_eq!(status.value["phase"], "cancelled");
    }
    assert_eq!(rig.capabilities(&fresh).await.as_array().unwrap().len(), 1);
}
