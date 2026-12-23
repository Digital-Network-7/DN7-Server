//! Owner confirmation and durable retirement across browser and control paths.
use super::*;

impl Rig {
    fn key_path(&self) -> String {
        format!("host-keys/{}", self.request["device_id"].as_str().unwrap())
    }

    async fn profile(&self, state: &str, version: u64) -> Value {
        let reply = empty(&self.app, self.alice.request("GET", &self.key_path()), 200).await;
        assert_eq!(reply.headers[header::ETAG], format!("\"{version}\""));
        let item = reply.value;
        assert_eq!(item["state"], state);
        assert_eq!(item["version"], version);
        assert_eq!(item["source"], "operator");
        assert_eq!(item["previous"].is_null(), state != "changed");
        assert_eq!(item["target"]["device_id"], self.request["device_id"]);
        assert_eq!(item["target"]["identity_id"], self.request["identity_id"]);
        assert_eq!(item["target"].as_object().unwrap().len(), 8);
        assert_eq!(item.as_object().unwrap().len(), 5);
        item
    }

    async fn decide(&self, record: &Value, action: &str, status: u16) -> Reply {
        let reply = json_req(
            &self.app,
            self.alice
                .change("PUT", &self.key_path(), record["version"].as_u64().unwrap()),
            json!({"target":record["target"],"action":action}),
            status,
        )
        .await;
        if status == 200 {
            let expected = record["version"].as_u64().unwrap() + 1;
            assert_eq!(reply.headers[header::ETAG], format!("\"{expected}\""));
            assert_eq!(reply.value["version"], expected);
            assert_eq!(reply.value["target"], record["target"]);
            assert!(reply.value["previous"].is_null());
        }
        reply
    }

    async fn restart_with(&mut self, change: impl FnOnce(&mut Value)) {
        self.service.abort();
        let _ = (&mut self.service).await;
        self.app = Router::new();
        let mut cfg: Value =
            serde_json::from_slice(&fs::read(self.relay.dir.0.join("relay.json")).unwrap())
                .unwrap();
        change(&mut cfg["bindings"][0]);
        let fresh = Relay::new(cfg["bindings"][0].clone());
        let (app, server) = timeout(WAIT, async {
            loop {
                match dn7_server::control_plane(&self.data.0, ORIGIN, Some(&fresh.dir.0)).await {
                    Ok(r) => break r,
                    Err(dn7_server::StartupError::Storage) => {
                        sleep(Duration::from_millis(10)).await
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
        })
        .await
        .unwrap();
        self.relay = fresh;
        self.app = app;
        self.service = tokio::spawn(server.run());
    }
}

#[tokio::test]
async fn host_keys_only_the_current_owner_can_act_on_a_current_exact_target() {
    let (rig, _) = Rig::configured(false, true).await;
    let alice = &rig.alice;
    let app = &rig.app;
    let path = &rig.key_path();
    let bob = register(app, "viewer@example.invalid").await;
    empty(app, request("GET", path), 401)
        .await
        .error("unauthorized");
    empty(app, bob.request("GET", path), 404)
        .await
        .error("not_found");
    let first = rig.profile("pending", 1).await;
    let confirm = json!({"action":"confirm","target":first["target"]});
    json_req(app, bob.change("PUT", path, 1), confirm.clone(), 404)
        .await
        .error("not_found");
    json_req(
        app,
        request("PUT", path)
            .header(header::COOKIE, &alice.cookie)
            .header(header::IF_MATCH, "\"1\""),
        confirm.clone(),
        403,
    )
    .await
    .error("csrf_invalid");
    json_req(
        app,
        alice
            .change("PUT", path, 1)
            .header("sec-fetch-site", "cross-site"),
        confirm.clone(),
        403,
    )
    .await
    .error("origin_denied");
    json_req(app, alice.request("PUT", path), confirm.clone(), 428)
        .await
        .error("precondition_required");
    for tag in ["*", "W/\"1\"", "1", "\"01\"", "\"0\"", "\"1\",\"2\""] {
        json_req(
            app,
            alice.request("PUT", path).header(header::IF_MATCH, tag),
            confirm.clone(),
            400,
        )
        .await
        .error("invalid_input");
    }
    json_req(
        app,
        alice
            .change("PUT", path, 1)
            .header(header::IF_MATCH, "\"1\""),
        confirm.clone(),
        400,
    )
    .await
    .error("invalid_input");
    let mut wrong = first.clone();
    wrong["target"]["port"] = json!(2222);
    rig.decide(&wrong, "confirm", 412)
        .await
        .error("version_conflict");
    wrong["target"]["device_id"] = json!(Uuid::new_v4());
    rig.decide(&wrong, "confirm", 412)
        .await
        .error("version_conflict");
    rig.decide(&first, "revoke", 409)
        .await
        .error("operation_conflict");
    let raw = confirm.to_string();
    let duplicate = raw.replacen("\"port\":22", "\"port\":1,\"p\\u006frt\":22", 1);
    assert_ne!(duplicate, raw);
    let change = || {
        alice
            .change("PUT", path, 1)
            .header(header::CONTENT_TYPE, "application/json")
    };
    send(app, change(), duplicate, 400)
        .await
        .error("invalid_input");
    send(app, change(), format!("{raw:<4097}"), 413)
        .await
        .error("payload_too_large");
    assert_eq!(rig.profile("pending", 1).await, first);
    let submit = || {
        app.clone()
            .oneshot(change().body(Body::from(format!("{raw:<4096}"))).unwrap())
    };
    let (a, b) = tokio::join!(submit(), submit());
    let mut codes = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    codes.sort();
    assert_eq!(codes, [200, 412]);
    let trusted = rig.profile("trusted", 2).await;
    rig.decide(&first, "confirm", 412)
        .await
        .error("version_conflict");
    rig.decide(&trusted, "confirm", 409)
        .await
        .error("operation_conflict");
    assert_eq!(rig.profile("trusted", 2).await, trusted);
}

#[tokio::test]
async fn host_keys_withdrawal_retires_outstanding_and_active_terminal_authority() {
    let (rig, _) = Rig::configured(false, true).await;
    let mut peer = rig.relay.open().await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    json_req(
        &rig.app,
        rig.post("sessions", Uuid::new_v4()),
        rig.request.clone(),
        403,
    )
    .await
    .error("session_denied");
    let first = rig.profile("pending", 1).await;
    let stored = rig.decide(&first, "confirm", 200).await.value;
    assert_eq!(stored, rig.profile("trusted", 2).await);
    assert_eq!(rig.capabilities(&rig.alice).await.len(), 1);
    let active = ready(&mut peer, &rig, Uuid::new_v4()).await;
    let key = Uuid::new_v4();
    let issued = rig.issue(key).await;
    let withdrawn = rig.decide(&stored, "revoke", 200).await.value;
    assert_eq!(withdrawn["state"], "revoked");
    revoked(&mut peer, &active).await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    assert_eq!(rig.status(key).await["state"], "failed");
    denied(&mut peer, renewal(&active, 1)).await;
    rig.decide(&withdrawn, "confirm", 200).await;
    denied(&mut peer, redeem(&issued)).await;
    denied(&mut peer, renewal(&active, 2)).await;
    ready(&mut peer, &rig, Uuid::new_v4()).await;
}

#[tokio::test]
async fn host_keys_unchanged_boot_rotation_reversion_and_flag_removal_are_distinct() {
    let mut rig = Rig::launch().await;
    empty(&rig.app, rig.alice.request("GET", &rig.key_path()), 404)
        .await
        .error("not_found");
    rig.restart_with(|b| b["require_owner_confirmation"] = json!(true))
        .await;
    let pending = rig.profile("pending", 1).await;
    let trusted = rig.decide(&pending, "confirm", 200).await.value;
    rig.restart_with(|_| {}).await;
    assert_eq!(trusted, rig.profile("trusted", 2).await);
    let withdrawn = rig.decide(&trusted, "revoke", 200).await.value;
    rig.restart_with(|b| {
        b.as_object_mut()
            .unwrap()
            .remove("require_owner_confirmation");
    })
    .await;
    assert_eq!(withdrawn, rig.profile("revoked", 3).await);
    let socket = rig.relay.open().await;
    assert!(rig.capabilities(&rig.alice).await.is_empty());
    json_req(
        &rig.app,
        rig.post("sessions", Uuid::new_v4()),
        rig.request.clone(),
        403,
    )
    .await
    .error("session_denied");
    drop(socket);
    let fp = |byte| json!(format!("SHA256:{}", STANDARD_NO_PAD.encode([byte; 32])));
    rig.restart_with(|b| b["fingerprint"] = fp(4)).await;
    let changed = rig.profile("changed", 4).await;
    assert_eq!(changed["previous"], trusted["target"]);
    rig.decide(&trusted, "revoke", 412)
        .await
        .error("version_conflict");
    rig.restart_with(|b| b["fingerprint"] = fp(5)).await;
    let latest = rig.profile("changed", 5).await;
    assert_eq!(latest["previous"], trusted["target"]);
    rig.restart_with(|b| b["fingerprint"] = fp(3)).await;
    let back = rig.profile("pending", 6).await;
    assert_eq!(back["target"], trusted["target"]);
    rig.decide(&pending, "confirm", 412)
        .await
        .error("version_conflict");
    rig.restart_with(|b| b["fingerprint"] = fp(6)).await;
    let revised = rig.profile("changed", 7).await;
    assert_eq!(revised["previous"], trusted["target"]);
    rig.decide(&revised, "confirm", 200).await;
    let mut peer = rig.online().await;
    let active = ready(&mut peer, &rig, Uuid::new_v4()).await;
    json_req(
        &rig.app,
        rig.alice
            .change("PUT", &format!("identities/{}", active.identity_id), 1),
        identity(),
        200,
    )
    .await;
    revoked(&mut peer, &active).await;
    empty(&rig.app, rig.alice.request("GET", &rig.key_path()), 404)
        .await
        .error("not_found");
    rig.restart_with(|b| b["identity_version"] = json!(2)).await;
    let identity_change = rig.profile("changed", 9).await;
    assert_eq!(identity_change["previous"], revised["target"]);
    assert_eq!(identity_change["target"]["identity_version"], 2);
}

#[tokio::test]
async fn host_keys_future_assignment_activates_in_the_asset_transaction_and_cannot_be_downgraded() {
    for on_device in [true, false] {
        let mut rig = Rig::launch().await;
        rig.restart_with(|b| {
            b["require_owner_confirmation"] = json!(true);
            b[if on_device {
                "device_version"
            } else {
                "identity_version"
            }] = json!(2);
        })
        .await;
        empty(&rig.app, rig.alice.request("GET", &rig.key_path()), 404)
            .await
            .error("not_found");
        let d = rig.request["device_id"].as_str().unwrap();
        let i = rig.request["identity_id"].as_str().unwrap();
        let (path, body) = if on_device {
            (format!("devices/{d}"), device(Some(i)))
        } else {
            (format!("identities/{i}"), identity())
        };
        json_req(&rig.app, rig.alice.change("PUT", &path, 1), body, 200).await;
        let pending = rig.profile("pending", 1).await;
        rig.restart_with(|b| {
            b.as_object_mut()
                .unwrap()
                .remove("require_owner_confirmation");
        })
        .await;
        assert_eq!(rig.profile("pending", 1).await, pending);
        let _peer = rig.relay.open().await;
        assert!(rig.capabilities(&rig.alice).await.is_empty());
        json_req(
            &rig.app,
            rig.post("sessions", Uuid::new_v4()),
            rig.request.clone(),
            403,
        )
        .await
        .error("session_denied");
        rig.decide(&pending, "confirm", 200).await;
        assert_eq!(rig.capabilities(&rig.alice).await.len(), 1);
    }
}

#[tokio::test]
async fn host_keys_gate_checks_future_algorithm_before_accepting_any_asset_writes() {
    let (mut rig, _) = Rig::configured(false, true).await;
    let pending = rig.profile("pending", 1).await;
    let config: Value =
        serde_json::from_slice(&fs::read(rig.relay.dir.0.join("relay.json")).unwrap()).unwrap();
    let mut future = config["bindings"][0].clone();
    future
        .as_object_mut()
        .unwrap()
        .remove("require_owner_confirmation");
    future["algorithm"] = json!("rsa-sha2-256");
    future["identity_version"] = json!(2);
    let relay = Relay::new(future);
    rig.service.abort();
    let _ = (&mut rig.service).await;
    rig.app = Router::new();

    // Distinguish a policy error from a stale process still owning the store.
    timeout(WAIT, async {
        let authority = fs::OpenOptions::new()
            .write(true)
            .open(rig.data.0.join("authority.lock"))
            .unwrap();
        while authority.try_lock().is_err() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    assert!(matches!(
        dn7_server::control_plane(&rig.data.0, ORIGIN, Some(&relay.dir.0)).await,
        Err(dn7_server::StartupError::Storage)
    ));
    let rows = rig
        .data
        .db()
        .query_row("SELECT review_json FROM host_key_reviews", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&rows).unwrap(), pending);
}
