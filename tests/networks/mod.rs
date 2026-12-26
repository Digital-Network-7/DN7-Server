use super::*;
const PATH: &str = "networks";
const ORDER: &str = "networks/order";

async fn list(app: &Router, b: &Browser) -> Value {
    empty(app, b.request("GET", PATH), 200).await.value
}
async fn add(
    app: &Router,
    b: &Browser,
    version: u64,
    name: &str,
    region: &str,
    status: u16,
) -> Value {
    json_req(
        app,
        b.change("POST", PATH, version),
        json!({"name":name,"region":region}),
        status,
    )
    .await
    .value
}
fn paid(data: &Data, tier: &str) {
    let db = data.db();
    db.execute(
        "UPDATE accounts SET plan=?,membership_revision=membership_revision+1,
     membership_started_at=unixepoch()-100,membership_ends_at=unixepoch()+85000",
        [tier],
    )
    .unwrap();
}
fn expire(data: &Data) {
    data.db()
        .execute("UPDATE accounts SET membership_ends_at=unixepoch()-1", [])
        .unwrap();
}
fn state(view: &Value) -> Vec<&str> {
    view["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["state"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn allocation_requires_a_live_owner_exact_version_and_valid_region() {
    let data = Data::new();
    let app = data.router();
    empty(&app, request("GET", PATH), 401).await;
    let a = register(&app, "a@example.invalid").await;
    let b = register(&app, "b@example.invalid").await;
    let blank = list(&app, &a).await;
    assert_eq!(blank["limit"], 1);
    assert_eq!(blank["forwarding"], false);
    let mainland = json!({"name":"private","region":"mainland"});
    json_req(&app, a.request("POST", PATH), mainland.clone(), 428).await;
    json_req(
        &app,
        request("POST", PATH)
            .header(header::COOKIE, &a.cookie)
            .header(header::IF_MATCH, "\"1\""),
        mainland,
        403,
    )
    .await;
    for malformed in [
        json!({"name":"bad","region":"unknown"}),
        json!({"name":" ","region":"mainland"}),
        json!({"name":"bad","region":"mainland","plan":"ultra"}),
        json!({"name":"bad","region":"mainland","relay":"r01"}),
    ] {
        json_req(&app, a.change("POST", PATH, 1), malformed, 400).await;
    }
    assert_eq!(
        add(&app, &a, 1, "west", "overseas", 403).await["error"]["code"],
        "network_region"
    );
    let view = add(&app, &a, 1, " 北京 ", "mainland", 200).await;
    assert_eq!(view["items"][0]["name"], "北京");
    assert_eq!(view["remaining"], 0);
    let id = view["items"][0]["id"].as_str().unwrap();
    assert_eq!(
        add(&app, &a, 2, "second", "mainland", 409).await["error"]["code"],
        "network_limit"
    );
    let delete = format!("{PATH}/{id}");
    empty(&app, b.change("DELETE", &delete, 1), 404).await;
    empty(&app, a.change("DELETE", &delete, 1), 412).await;
    json_req(
        &app,
        b.change("PUT", ORDER, 1),
        json!({"network_ids":[id]}),
        400,
    )
    .await;
    assert_eq!(list(&app, &b).await["items"], json!([]));
    assert!(
        data.db()
            .execute("UPDATE private_networks SET region='overseas'", [])
            .is_err()
    );
    let erased = empty(&app, a.change("DELETE", &delete, 2), 200).await.value;
    assert_eq!(erased["remaining"], 1);
    assert_eq!(erased["items"], json!([]));
    assert_eq!(
        data.db()
            .query_row("SELECT state FROM private_networks WHERE id=?", [id], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "deleted"
    );
}

#[tokio::test]
async fn concurrent_logins_cannot_both_take_one_remaining_slot() {
    let data = Data::new();
    let app = data.router();
    let email = "slot@example.invalid";
    let a = register(&app, email).await;
    let b = json_req(&app, request("POST", "auth/login"), credentials(email), 200)
        .await
        .browser();
    let attempt = |owner: &Browser, name: &str| {
        app.clone().oneshot(
            owner
                .change("POST", PATH, 1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"name":name,"region":"mainland"}).to_string(),
                ))
                .unwrap(),
        )
    };
    let (first, second) = tokio::join!(attempt(&a, "first"), attempt(&b, "second"));
    let mut status = [
        first.unwrap().status().as_u16(),
        second.unwrap().status().as_u16(),
    ];
    status.sort();
    assert_eq!(status, [200, 412]);
    let current = list(&app, &b).await;
    assert_eq!(current["items"].as_array().unwrap().len(), 1);
    assert_eq!(current["remaining"], 0);
}

#[tokio::test]
async fn expiry_keeps_the_preferred_network_and_only_fences_the_changed_carriers() {
    let data = Data::new();
    let app = data.router();
    let owner = register(&app, "order@example.invalid").await;
    paid(&data, "pro");
    let first = add(&app, &owner, 1, "east", "mainland", 200).await;
    assert!(first["notice_days"].is_null());
    add(&app, &owner, 2, "EaSt", "mainland", 409).await;
    let both = add(&app, &owner, 2, "west", "mainland", 200).await;
    assert_eq!(both["notice_days"], 1);
    assert_eq!(both["items"][1]["on_expiry"], "frozen_limit");
    add(&app, &owner, 3, "third", "mainland", 409).await;
    let id = |i: usize| both["items"][i]["id"].as_str().unwrap().to_owned();
    json_req(
        &app,
        owner.change("PUT", ORDER, 3),
        json!({"network_ids":[id(1),id(1)]}),
        400,
    )
    .await;
    let chosen = json_req(
        &app,
        owner.change("PUT", ORDER, 3),
        json!({"network_ids":[id(1)]}),
        200,
    )
    .await
    .value;
    assert_eq!(chosen["items"][0]["on_expiry"], "frozen_limit");
    let db = data.db();
    for i in 0..2 {
        for relay in 0..2 {
            db.execute("INSERT INTO network_deliveries(network_id,relay_id,revision,acknowledged,retry_at) VALUES (?,?,1,1,0)",
     params![id(i),format!("node{relay}")]).unwrap();
        }
    }
    expire(&data);
    let downgraded = list(&app, &owner).await;
    assert_eq!(state(&downgraded), ["frozen_limit", "eligible"]);
    assert_eq!(downgraded["revision"], 5);
    assert_eq!(downgraded["plan"], "free");
    assert_eq!(downgraded["items"][1]["revision"], 1);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM network_deliveries WHERE acknowledged<revision AND network_id=?",
            [id(0)],
            |r| r.get::<_, usize>(0)
        )
        .unwrap(),
        2
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM network_deliveries WHERE acknowledged=revision AND network_id=?",
            [id(1)],
            |r| r.get::<_, usize>(0)
        )
        .unwrap(),
        2
    );
    let swapped = json_req(
        &app,
        owner.change("PUT", ORDER, 5),
        json!({"network_ids":[]}),
        200,
    )
    .await
    .value;
    assert_eq!(state(&swapped), ["eligible", "frozen_limit"]);
    assert_eq!(swapped["items"][0]["revision"], 3);
    paid(&data, "pro");
    let upgraded = list(&app, &owner).await;
    assert_eq!(state(&upgraded), ["eligible", "eligible"]);
    assert_eq!(upgraded["items"][0]["revision"], 3);
    assert_eq!(upgraded["items"][1]["revision"], 3);
}
#[tokio::test]
async fn two_foreign_networks_leave_free_a_mainland_slot_and_reordering_cannot_enable_either() {
    let data = Data::new();
    let app = data.router();
    let owner = register(&app, "foreign@example.invalid").await;
    paid(&data, "pro");
    add(&app, &owner, 1, "a", "overseas", 200).await;
    let both = add(&app, &owner, 2, "b", "overseas", 200).await;
    expire(&data);
    let after = list(&app, &owner).await;
    assert_eq!(state(&after), ["frozen_region", "frozen_region"]);
    assert_eq!(after["remaining"], 1);
    let domestic = add(&app, &owner, 4, "home", "mainland", 200).await;
    assert_eq!(
        state(&domestic),
        ["frozen_region", "frozen_region", "eligible"]
    );
    let reordered = json_req(
        &app,
        owner.change("PUT", ORDER, 5),
        json!({"network_ids":[both["items"][0]["id"]]}),
        200,
    )
    .await
    .value;
    assert_eq!(state(&reordered), state(&domestic));
    paid(&data, "ultra");
    let upgraded = list(&app, &owner).await;
    assert_eq!(upgraded["remaining"], 2);
    add(&app, &owner, 7, "d", "overseas", 200).await;
    add(&app, &owner, 8, "e", "mainland", 200).await;
    add(&app, &owner, 9, "f", "mainland", 409).await;
    assert_eq!(list(&app, &owner).await["revision"], 9);
}

#[tokio::test]
async fn standalone_server_enforces_expiry_even_without_any_clients() {
    let data = Data::new();
    let (app, service) = dn7_server::control_plane(&data.0, ORIGIN, None)
        .await
        .unwrap();
    let owner = register(&app, "idle@example.invalid").await;
    paid(&data, "pro");
    add(&app, &owner, 1, "idle", "overseas", 200).await;
    drop(app);
    drop(owner);
    expire(&data);
    let timer = tokio::spawn(service.run());
    let db = data.db();
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        loop {
            if db
                .query_row(
                    "SELECT state='frozen_region' FROM private_networks",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    timer.abort();
    assert!(timer.await.unwrap_err().is_cancelled());
    drop(db);
    let restarted = data.router();
    let login = json_req(
        &restarted,
        request("POST", "auth/login"),
        credentials("idle@example.invalid"),
        200,
    )
    .await
    .browser();
    let after = list(&restarted, &login).await;
    assert_eq!(after["revision"], 3);
    assert_eq!(state(&after), ["frozen_region"]);
}

#[tokio::test]
async fn pro_after_ultra_previews_both_frozen_overseas_and_restored_mainland() {
    let data = Data::new();
    let app = data.router();
    let owner = register(&app, "preview@example.invalid").await;
    paid(&data, "ultra");
    add(&app, &owner, 1, "first", "overseas", 200).await;
    add(&app, &owner, 2, "second", "overseas", 200).await;
    add(&app, &owner, 3, "third", "mainland", 200).await;
    paid(&data, "pro");
    let view = list(&app, &owner).await;
    assert_eq!(state(&view), ["eligible", "eligible", "frozen_limit"]);
    let expiry = view["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["on_expiry"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(expiry, ["frozen_region", "frozen_region", "eligible"]);
    assert_eq!(view["notice_days"], 1);
    expire(&data);
    let actual = list(&app, &owner).await;
    assert_eq!(state(&actual), expiry);
    assert_eq!(actual["forwarding"], false);
}
