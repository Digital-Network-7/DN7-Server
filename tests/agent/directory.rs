//! The listener has a finite number of trusted slots. Durable bindings also
//! include offline installations provisioned under earlier listener configs.
use super::*;

async fn seed(rig: &Rig, count: usize) -> (String, Vec<String>) {
    let identity = empty(&rig.app, rig.owner.request("GET", "auth/me"), 200)
        .await
        .value;
    let owner = identity["user"]["id"].as_str().unwrap().to_owned();
    let mut db = rig.data.db();
    let tx = db.transaction().unwrap();
    let mut devices = Vec::new();
    for i in 0..count {
        let device = Uuid::new_v4().to_string();
        let slot = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO agent_bindings(installation_id,owner_id,device_id,agent_id,device_name,bound_at)
             VALUES(?,?,?,?,?,1)",
            params![slot, owner, device, Uuid::new_v4().to_string(), format!("Offline {i}")],
        ).unwrap();
        for role in ["enrollment", "control"] {
            tx.execute(
                "INSERT INTO agent_keys(installation_id,role,key_digest,leaf_digest)
                 VALUES(?,?,randomblob(32),randomblob(32))",
                params![slot, role],
            )
            .unwrap();
        }
        devices.push(device);
    }
    tx.commit().unwrap();
    devices.sort();
    (owner, devices)
}

async fn read_page(rig: &Rig, session: &Browser, kind: &str, query: &str) -> Value {
    let uri = format!("agent/{kind}{query}");
    empty(&rig.app, session.request("GET", &uri), 200)
        .await
        .value
}

#[tokio::test]
async fn account_inventory_is_independent_of_the_listener_slot_budget() {
    let rig = Rig::new().await;
    seed(&rig, 128).await;
    let first = rig.list(&rig.owner).await;
    assert_eq!(first["items"].as_array().unwrap().len(), 128);
    assert!(first.get("next_cursor").is_none());
    let binding = rig.bind(0, None).await;
    let (_peer, _) = rig.connect(0, &binding, false).await;
    let other = register(&rig.app, "observer@example.invalid").await;
    let anchor = format!("?from={}", binding["device_id"].as_str().unwrap());
    for kind in ["devices", "routes"] {
        let current = read_page(&rig, &rig.owner, kind, "?online=1").await;
        assert_eq!(current["items"].as_array().unwrap().len(), 1);
        assert_eq!(current["items"][0]["agent_id"], binding["agent_id"]);
        let focused = read_page(&rig, &rig.owner, kind, &anchor).await;
        assert_eq!(focused["items"][0], current["items"][0]);
        for filter in ["?online=1", &anchor] {
            assert_eq!(
                read_page(&rig, &other, kind, filter).await["items"],
                json!([])
            );
        }
    }
    let replacement = rig.bind(1, Some(&binding)).await;
    assert_ne!(replacement["agent_id"], binding["agent_id"]);
    assert_eq!(
        read_page(&rig, &rig.owner, "devices", &anchor).await["items"][0]["agent_id"],
        replacement["agent_id"]
    );
    assert_eq!(
        read_page(&rig, &rig.owner, "devices", "?online=1").await["items"],
        json!([])
    );
}

#[tokio::test]
async fn pages_share_owner_scoped_keysets_and_a_revoked_anchor_can_advance() {
    let rig = Rig::new().await;
    let (_, expected) = seed(&rig, 257).await;
    let other = register(&rig.app, "empty@example.invalid").await;
    let mut pages = Vec::new();
    let mut query = String::new();
    let mut seen = Vec::new();
    for size in [128, 128, 1] {
        let devices = read_page(&rig, &rig.owner, "devices", &query).await;
        let routes = read_page(&rig, &rig.owner, "routes", &query).await;
        pages.push(json!({"devices":devices,"routes":routes}));
        let items = devices["items"].as_array().unwrap();
        assert_eq!(items.len(), size);
        assert_eq!(routes["items"].as_array().unwrap().len(), size);
        for (i, row) in items.iter().enumerate() {
            assert_eq!(row["online"], false);
            let route = &routes["items"][i];
            assert_eq!(route["device_id"], row["device_id"]);
            assert_eq!(route["agent_id"], row["agent_id"]);
            assert_eq!(route["ready"], false);
            seen.push(row["device_id"].as_str().unwrap().to_string());
        }
        assert_eq!(devices.get("next_cursor"), routes.get("next_cursor"));
        if size == 1 {
            assert!(devices.get("next_cursor").is_none());
            break;
        }
        let last = items.last().unwrap();
        assert_eq!(devices["next_cursor"], last["device_id"]);
        query = format!("?after={}", devices["next_cursor"].as_str().unwrap());
        rig.action(
            &rig.owner,
            REVOKE,
            json!({"device_id":last["device_id"],"agent_id":last["agent_id"]}),
            200,
        )
        .await;
        let isolated = read_page(&rig, &other, "devices", &query).await;
        assert_eq!(isolated, json!({"enabled":true,"items":[]}));
    }
    assert_eq!(seen, expected);
    export_fixture("DN7_TEST_DIRECTORY_FIXTURE", &Value::Array(pages));
}

#[tokio::test]
async fn selectors_are_exclusive_canonical_and_read_only() {
    let rig = Rig::new().await;
    let id = "a0000000-0000-4000-8000-000000000001";
    for kind in ["devices", "routes"] {
        for bad in [
            "after=",
            "after=bad",
            "online=0",
            "online=1&online=1",
            "unknown=1",
            &format!("after={id}&from={id}"),
            &format!("from={id}&online=1"),
            &format!("after={id}&after={id}"),
            &format!("from={}", id.to_uppercase()),
        ] {
            empty(
                &rig.app,
                rig.owner.request("GET", &format!("agent/{kind}?{bad}")),
                400,
            )
            .await
            .error("invalid_input");
        }
        empty(
            &rig.app,
            request("GET", &format!("agent/{kind}?online=1")),
            401,
        )
        .await
        .error("unauthorized");
    }
}

#[tokio::test]
async fn suspension_retires_every_page_and_disconnects_the_live_installation() {
    let (rig, admin) = Rig::build(true).await;
    let admin = admin.unwrap();
    let operator = super::super::admin::Operator::login(&admin, "lead").await;
    let binding = rig.bind(0, None).await;
    let (mut socket, control) = rig.connect(0, &binding, true).await;
    let (owner, _) = seed(&rig, 260).await;
    operator.state(&admin, &owner, 1, true, 204).await;
    let terminal = read(&mut socket, Direction::ControlReply).await;
    assert_eq!(terminal["type"], "agent.revoked");
    assert_eq!(terminal["payload"], control);
    let (total, retired): (usize, usize) = rig
        .data
        .db()
        .query_row(
            "SELECT count(*),count(revoked_at) FROM agent_bindings WHERE owner_id=?",
            [&owner],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((total, retired), (261, 261));
}

#[tokio::test]
async fn failed_second_page_of_suspension_never_commits_partial_revocations() {
    let (rig, admin) = Rig::build(true).await;
    let admin = admin.unwrap();
    let operator = super::super::admin::Operator::login(&admin, "lead").await;
    let (owner, _) = seed(&rig, 140).await;
    let db = rig.data.db();
    db.execute_batch(
        "CREATE TRIGGER refuse_second_page BEFORE UPDATE OF revoked_at ON agent_bindings
         WHEN (SELECT count(revoked_at) FROM agent_bindings)=128 BEGIN
           SELECT RAISE(ABORT, 'simulated storage failure');
         END;",
    )
    .unwrap();
    operator.state(&admin, &owner, 1, true, 503).await;
    assert_eq!(
        db.query_row("SELECT count(revoked_at) FROM agent_bindings", [], |r| {
            r.get::<_, usize>(0)
        })
        .unwrap(),
        0
    );
    // The same login and account revision survived the rollback.
    assert!(rig.list(&rig.owner).await.get("next_cursor").is_some());
    db.execute_batch("DROP TRIGGER refuse_second_page").unwrap();
    operator.state(&admin, &owner, 1, true, 204).await;
    assert_eq!(
        db.query_row("SELECT count(revoked_at) FROM agent_bindings", [], |r| {
            r.get::<_, usize>(0)
        })
        .unwrap(),
        140
    );
}
