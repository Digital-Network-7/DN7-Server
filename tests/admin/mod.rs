//! Exercise the separate operator router with real Argon2 and SQLite.
use super::*;
use std::os::unix::fs::DirBuilderExt;
use zeroize::Zeroizing;

const HOST: &str = "admin.localhost:5174";
const ADMIN_ORIGIN: &str = "https://admin.localhost:5174";
const SERVICES: &str = "X-DN7-Overview-Services";
const HEALTH: &str = "X-DN7-Overview-Health";
const PASSWORD: &str = "offline test credential";

pub(super) async fn provision(data: &Data, username: &str, role: &str) {
    dn7_server::provision_operator(&data.0, username, role, Zeroizing::new(PASSWORD.into()))
        .await
        .unwrap();
}

fn config(listen: &str, origin: &str) -> Data {
    let dir = Data::new();
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    fs::write(
        dir.0.join("admin.json"),
        json!({"listen":listen,"origin":origin}).to_string(),
    )
    .unwrap();
    dir
}

pub(super) async fn management(service: &dn7_server::Controller) -> Router {
    let dir = config("127.0.0.1:0", ADMIN_ORIGIN);
    service.admin_application(&dir.0).await.unwrap().1
}

fn admin_req(method: &str, path: &str) -> Builder {
    Request::builder()
        .method(method)
        .uri(format!("/admin/v1/{path}"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ADMIN_ORIGIN)
}

fn signin(username: &str) -> Value {
    json!({"username":username,"password":PASSWORD})
}

pub(super) struct Operator {
    cookie: String,
    csrf: String,
    id: String,
}

impl Operator {
    pub(super) async fn login(app: &Router, username: &str) -> Self {
        let result = json_req(app, admin_req("POST", "auth/login"), signin(username), 200).await;
        let set = result.headers[header::SET_COOKIE].to_str().unwrap();
        assert!(set.starts_with("__Host-dn7_admin="));
        assert!(set.ends_with("; Path=/; Max-Age=1800; HttpOnly; Secure; SameSite=Strict"));
        assert_eq!(result.value["operator"]["username"], username);
        assert!(result.value["operator"].get("password_hash").is_none());
        Self {
            cookie: set.split(';').next().unwrap().to_string(),
            csrf: result.value["csrf_token"].as_str().unwrap().to_string(),
            id: result.value["operator"]["id"].as_str().unwrap().to_string(),
        }
    }
    pub(super) fn req(&self, method: &str, path: &str) -> Builder {
        admin_req(method, path)
            .header(header::COOKIE, &self.cookie)
            .header("X-CSRF-Token", &self.csrf)
    }
    fn change(&self, path: &str, version: u64) -> Builder {
        self.req("PUT", path)
            .header(header::IF_MATCH, format!("\"{version}\""))
    }
    pub(super) async fn state(
        &self,
        app: &Router,
        id: &str,
        version: u64,
        suspended: bool,
        status: u16,
    ) {
        json_req(
            app,
            self.change(&format!("accounts/{id}/state"), version),
            json!({"suspended":suspended,"reason":"security","confirm":true}),
            status,
        )
        .await;
    }
    pub(super) async fn overview(&self, app: &Router) -> Value {
        empty(app, self.req("GET", "overview"), 200).await.value
    }
    pub(super) async fn services(&self, app: &Router) -> Value {
        empty(app, self.req("GET", "overview").header(SERVICES, "1"), 200)
            .await
            .value
    }
    pub(super) async fn health(&self, app: &Router) -> Value {
        empty(
            app,
            self.req("GET", "overview")
                .header(SERVICES, "1")
                .header(HEALTH, "1"),
            200,
        )
        .await
        .value
    }
}

#[tokio::test]
async fn clock_and_admission_health_require_the_private_opt_in_and_change_no_old_fields() {
    let (_data, app, admin, _server, _) = setup(&[("observer", "observer")]).await;
    let viewer = Operator::login(&admin, "observer").await;
    let req = || viewer.req("GET", "overview").header(SERVICES, "1");
    let mut original = viewer.services(&admin).await;
    assert!(original.get("health").is_none());
    let mut extended = viewer.health(&admin).await;
    assert_eq!(
        extended.as_object_mut().unwrap().remove("health"),
        Some(json!({
            "agent_history":"active",
            "metering_dates":"disabled",
            "terminal_admission": null,
            "file_admission": null
        }))
    );
    original["updated_at"] = extended["updated_at"].clone();
    assert_eq!(original, extended);
    let stripped = empty(
        &admin,
        viewer.req("GET", "overview").header(HEALTH, "1"),
        200,
    )
    .await
    .value;
    assert!(stripped.get("health").is_none() && stripped.get("file_relay").is_none());
    for value in ["0", "01", "1,1", "2", ""] {
        empty(&admin, req().header(HEALTH, value), 400).await;
    }
    empty(&admin, req().header(HEALTH, "1").header(HEALTH, "1"), 400).await;
    empty(
        &admin,
        admin_req("GET", "overview")
            .header(SERVICES, "1")
            .header(HEALTH, "1"),
        401,
    )
    .await;
    empty(
        &app,
        Request::builder()
            .uri("/admin/v1/overview")
            .header(SERVICES, "1")
            .header(HEALTH, "1"),
        404,
    )
    .await;
}

#[tokio::test]
async fn service_overview_is_explicit_private_and_backward_compatible() {
    let (_data, app, admin, _server, lead) = setup(&[("viewer", "observer")]).await;
    let path = "overview";
    empty(
        &app,
        Request::builder()
            .uri("/admin/v1/overview")
            .header(SERVICES, "1"),
        404,
    )
    .await;
    empty(&admin, admin_req("GET", path).header(SERVICES, "1"), 401).await;
    let user = register(&app, "viewer@example.invalid").await;
    empty(
        &admin,
        admin_req("GET", path)
            .header(SERVICES, "1")
            .header(header::COOKIE, &user.cookie),
        401,
    )
    .await;
    let viewer = Operator::login(&admin, "viewer").await;
    let mut old = viewer.overview(&admin).await;
    assert_eq!(old.as_object().unwrap().len(), 4);
    assert_eq!(
        old["agents"],
        json!({"configured":false,"online":0,"bound":0})
    );
    let extended = viewer.services(&admin).await;
    old["updated_at"] = extended["updated_at"].clone();
    old["file_relay"] = json!({"configured":false,"connected":false});
    old["agents"]["pairing_available"] = json!(false);
    assert_eq!(extended, old);
    for bad in ["0", "2", "1, 1", ""] {
        empty(&admin, viewer.req("GET", path).header(SERVICES, bad), 400).await;
    }
    empty(
        &admin,
        viewer
            .req("GET", path)
            .header(SERVICES, "1")
            .header(SERVICES, "1"),
        400,
    )
    .await;
    empty(&admin, viewer.req("GET", "overview?services=1"), 400).await;
    let events = empty(&admin, lead.req("GET", "audit"), 200).await;
    // Both formats retain the existing successful overview polling policy.
    let history = events.value["items"].as_array().unwrap();
    assert!(
        history
            .iter()
            .any(|e| e["action"] == "login" && e["actor_id"] == viewer.id)
    );
    assert!(
        !history
            .iter()
            .any(|e| e["action"] == "overview" && e["outcome"] == "ok")
    );
}

async fn setup(
    others: &[(&str, &str)],
) -> (Data, Router, Router, dn7_server::Controller, Operator) {
    let data = Data::new();
    provision(&data, "lead", "administrator").await;
    for (name, role) in others {
        provision(&data, name, role).await;
    }
    let (app, server) = dn7_server::control_plane(&data.0, ORIGIN, None)
        .await
        .unwrap();
    let admin = management(&server).await;
    let lead = Operator::login(&admin, "lead").await;
    (data, app, admin, server, lead)
}

#[tokio::test]
async fn no_default_operator_no_shared_origin_and_no_public_admin_listener() {
    let data = Data::new();
    let (app, server) = dn7_server::control_plane(&data.0, ORIGIN, None)
        .await
        .unwrap();
    empty(&app, admin_req("GET", "auth/me"), 403)
        .await
        .error("origin_denied");
    let dir = config("127.0.0.1:0", ADMIN_ORIGIN);
    assert!(server.admin_application(&dir.0).await.is_err());
    assert!(
        dn7_server::provision_operator(
            &data.0,
            "busy",
            "administrator",
            Zeroizing::new(PASSWORD.into())
        )
        .await
        .is_err()
    );
    drop((app, server));
    provision(&data, "lead", "administrator").await;
    let (app, server) = dn7_server::control_plane(&data.0, ORIGIN, None)
        .await
        .unwrap();
    empty(&app, Request::builder().uri("/admin/v1/overview"), 404)
        .await
        .error("not_found");
    for (listen, origin) in [
        ("0.0.0.0:18701", ADMIN_ORIGIN),
        ("127.0.0.1:18701", "https://localhost:5174"),
        ("127.0.0.1:18701", "http://admin.localhost:5174"),
        ("127.0.0.1:18701", "https://127.0.0.1:5174"),
        ("127.0.0.1:18701", "https://admin.localhost:5174/"),
        ("127.0.0.1:18701", "https://admin.localhost.:5174"),
        ("127.0.0.1:18701", "https://service..invalid:5174"),
    ] {
        let policy = config(listen, origin);
        assert!(server.admin_application(&policy.0).await.is_err());
    }
    let _ = management(&server).await;
}

#[tokio::test]
async fn user_identity_and_ordinary_same_site_requests_have_no_admin_authority() {
    let (_data, app, admin, _server, lead) = setup(&[]).await;
    let user = register(&app, "lead@example.invalid").await;
    let same_origin = admin_req("GET", "overview").header(header::COOKIE, &user.cookie);
    empty(&admin, same_origin, 401).await.error("unauthorized");
    empty(
        &admin,
        admin_req("GET", "overview").header(
            header::COOKIE,
            user.cookie
                .replace("__Host-dn7_session", "__Host-dn7_admin"),
        ),
        401,
    )
    .await
    .error("unauthorized");
    empty(
        &app,
        request("GET", "auth/me").header(header::COOKIE, &lead.cookie),
        401,
    )
    .await
    .error("unauthorized");
    empty(&admin, Request::builder().uri("/api/v1/auth/me"), 404)
        .await
        .error("not_found");
    json_req(
        &admin,
        admin_req("POST", "auth/login"),
        json!(["lead", PASSWORD]),
        400,
    )
    .await
    .error("invalid_input");
    let failed = json!({"username":"lead","password":"local test fixture only"});
    json_req(&admin, admin_req("POST", "auth/login"), failed, 401)
        .await
        .error("invalid_credentials");
    for (origin, host) in [(ORIGIN, HOST), (ADMIN_ORIGIN, "example.invalid")] {
        let req = Request::builder()
            .method("POST")
            .uri("/admin/v1/auth/login")
            .header(header::ORIGIN, origin)
            .header(header::HOST, host);
        json_req(&admin, req, signin("lead"), 403)
            .await
            .error("origin_denied");
    }
    empty(
        &admin,
        lead.req("GET", "overview")
            .header("sec-fetch-site", "same-site"),
        403,
    )
    .await
    .error("origin_denied");
    let req = admin_req("POST", "auth/logout")
        .header(header::COOKIE, &lead.cookie)
        .header("X-CSRF-Token", &user.csrf);
    empty(&admin, req, 403).await.error("csrf_invalid");
    let me = empty(&admin, lead.req("GET", "auth/me"), 200).await;
    assert_eq!(me.value["csrf_token"], lead.csrf);
    assert_eq!(me.value["operator"]["role"], "administrator");
    empty(&admin, lead.req("POST", "auth/logout"), 204).await;
    empty(&admin, lead.req("GET", "overview"), 401)
        .await
        .error("unauthorized");
    empty(&app, user.request("GET", "auth/me"), 200).await;
}

#[tokio::test]
async fn roles_restrict_views_and_audit_redacts_user_data() {
    let (data, app, admin, _server, lead) = setup(&[
        ("viewer", "observer"),
        ("support", "support"),
        ("audit", "auditor"),
    ])
    .await;
    let user = register(&app, "private-user@example.invalid").await;
    let me = empty(&app, user.request("GET", "auth/me"), 200).await;
    let id = me.value["user"]["id"].as_str().unwrap();
    let viewer = Operator::login(&admin, "viewer").await;
    let support = Operator::login(&admin, "support").await;
    let auditor = Operator::login(&admin, "audit").await;
    for (operator, path) in [
        (&viewer, "accounts"),
        (&viewer, "operators"),
        (&viewer, "audit"),
        (&support, "operators"),
        (&support, "audit"),
        (&auditor, "accounts"),
        (&auditor, "operators"),
    ] {
        empty(&admin, operator.req("GET", path), 403)
            .await
            .error("forbidden");
    }
    let overview = viewer.overview(&admin).await;
    assert_eq!(overview["accounts"], json!({"active":1,"suspended":0}));
    assert_eq!(
        overview["relay"],
        json!({"configured":false,"connected":false,"ready":0,"pending":0,"closing":0})
    );
    let list = empty(&admin, support.req("GET", "accounts"), 200).await;
    assert_eq!(list.value["items"][0]["masked_email"], "p•••@e•••");
    viewer.state(&admin, id, 1, true, 403).await;
    support.state(&admin, id, 1, true, 204).await;
    empty(&app, user.request("GET", "auth/me"), 401)
        .await
        .error("unauthorized");
    let info = credentials("private-user@example.invalid");
    json_req(&app, request("POST", "auth/login"), info.clone(), 401)
        .await
        .error("invalid_credentials");
    lead.state(&admin, id, 1, false, 412).await;
    lead.state(&admin, id, 2, false, 204).await;
    empty(&app, user.request("GET", "auth/me"), 401)
        .await
        .error("unauthorized");
    json_req(&app, request("POST", "auth/login"), info, 200).await;
    let events = empty(&admin, auditor.req("GET", "audit"), 200).await;
    let items = events.value["items"].as_array().unwrap();
    for outcome in ["ok", "denied", "conflict"] {
        assert!(items.iter().any(|e| e["action"] == "account.state"
            && e["outcome"] == outcome
            && e["subject_id"] == id));
    }
    for response in [&events.value, &list.value, &overview] {
        let raw = response.to_string();
        for secret in [
            "private-user",
            "example.invalid",
            "password",
            PASSWORD,
            &user.csrf,
            &lead.csrf,
            &lead.cookie,
        ] {
            assert!(!raw.contains(secret));
        }
    }
    let db = data.db();
    assert!(db.execute("DELETE FROM admin_events", []).is_err());
    assert!(
        db.execute("UPDATE admin_events SET outcome='ok'", [])
            .is_err()
    );
    empty(&admin, auditor.req("GET", "audit?before=01"), 400)
        .await
        .error("invalid_input");
    empty(&admin, auditor.req("GET", "audit?raw=untrusted"), 400)
        .await
        .error("invalid_input");
}

fn access(role: &str, enabled: bool) -> Value {
    json!({"role":role,"enabled":enabled,"reason":"review","confirm":true})
}

#[tokio::test]
async fn concurrent_admin_changes_cannot_disable_every_administrator_or_edit_self() {
    let (data, _app, admin, _server, lead) = setup(&[("second", "administrator")]).await;
    let second = Operator::login(&admin, "second").await;
    let path = |user: &Operator| format!("operators/{}/access", user.id);
    json_req(
        &admin,
        lead.change(&path(&lead), 1),
        access("support", false),
        403,
    )
    .await
    .error("forbidden");
    let mut disguised = access("observer", true);
    disguised["role"] = json!({"observer":null});
    json_req(&admin, lead.change(&path(&second), 1), disguised, 400)
        .await
        .error("invalid_input");
    let disable = |caller: &Operator, target: &Operator| {
        let body = Body::from(access("administrator", false).to_string());
        admin.clone().oneshot(
            caller
                .change(&path(target), 1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .unwrap(),
        )
    };
    let (left, right) = tokio::join!(disable(&lead, &second), disable(&second, &lead));
    let result = (
        left.unwrap().status().as_u16(),
        right.unwrap().status().as_u16(),
    );
    assert!(matches!(result, (204, 401) | (401, 204)));
    let (winner, loser) = if result.0 == 204 {
        (&lead, &second)
    } else {
        (&second, &lead)
    };
    empty(&admin, loser.req("GET", "auth/me"), 401).await;
    let operators = empty(&admin, winner.req("GET", "operators"), 200).await;
    assert!(!operators.value.to_string().contains("password"));
    assert_eq!(
        data.db()
            .query_row(
                "SELECT COUNT(*) FROM admin_operators WHERE role='administrator' AND enabled=1",
                [],
                |r| r.get::<_, usize>(0)
            )
            .unwrap(),
        1
    );
    json_req(
        &admin,
        winner.change(&path(loser), 1),
        access("support", true),
        412,
    )
    .await
    .error("version_conflict");
    json_req(
        &admin,
        winner.change(&path(loser), 2),
        access("support", true),
        204,
    )
    .await;
    empty(&admin, loser.req("GET", "auth/me"), 401).await;
    let changed = Operator::login(&admin, if result.0 == 204 { "second" } else { "lead" }).await;
    empty(&admin, changed.req("GET", "operators"), 403).await;
    empty(&admin, changed.req("GET", "accounts"), 200).await;
    json_req(
        &admin,
        winner.change(&path(loser), 3),
        access("observer", true),
        204,
    )
    .await;
    empty(&admin, changed.req("GET", "accounts"), 401).await;
}

#[tokio::test]
async fn an_audit_write_failure_rolls_back_account_operator_and_session_changes() {
    let (data, app, admin, _server, lead) = setup(&[("support", "support")]).await;
    let member = Operator::login(&admin, "support").await;
    let user = register(&app, "rollback@example.invalid").await;
    let info = empty(&app, user.request("GET", "auth/me"), 200).await;
    let id = info.value["user"]["id"].as_str().unwrap();
    let db = data.db();
    db.execute_batch(
        "CREATE TRIGGER unavailable_audit BEFORE INSERT ON admin_events
       WHEN NEW.action IN ('account.state','operator.access','logout')
       BEGIN SELECT RAISE(ABORT,'no audit'); END;",
    )
    .unwrap();
    lead.state(&admin, id, 1, true, 503).await;
    json_req(
        &admin,
        lead.change(&format!("operators/{}/access", member.id), 1),
        access("observer", false),
        503,
    )
    .await
    .error("unavailable");
    empty(&admin, member.req("POST", "auth/logout"), 503)
        .await
        .error("unavailable");
    empty(&app, user.request("GET", "auth/me"), 200).await;
    empty(&admin, member.req("GET", "accounts"), 200).await;
    assert_eq!(
        db.query_row(
            "SELECT suspended,management_version FROM accounts WHERE id=?",
            [id],
            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, usize>(1)?))
        )
        .unwrap(),
        (false, 1)
    );
}

#[tokio::test]
async fn idle_and_expired_admin_sessions_do_not_survive_restarts() {
    let (data, app, admin, server, lead) = setup(&[]).await;
    let user = register(&app, "persistent@example.invalid").await;
    let db = data.db();
    db.execute("UPDATE admin_sessions SET issued_at=1,last_seen_at=1", [])
        .unwrap();
    empty(&admin, lead.req("GET", "auth/me"), 401).await;
    let next = Operator::login(&admin, "lead").await;
    db.execute(
        "UPDATE admin_sessions SET issued_at=1,last_seen_at=1,expires_at=2",
        [],
    )
    .unwrap();
    empty(&admin, next.req("GET", "overview"), 401).await;
    let fresh = Operator::login(&admin, "lead").await;
    drop((app, admin, server, db));
    let (app, server) = dn7_server::control_plane(&data.0, ORIGIN, None)
        .await
        .unwrap();
    let admin = management(&server).await;
    empty(&admin, fresh.req("GET", "overview"), 401).await;
    empty(&app, user.request("GET", "auth/me"), 200).await;
    for _ in 0..5 {
        json_req(
            &admin,
            admin_req("POST", "auth/login"),
            json!({"username":"lead","password":"wrong fixture password"}),
            401,
        )
        .await;
    }
    json_req(&admin, admin_req("POST", "auth/login"), signin("lead"), 429)
        .await
        .error("rate_limited");
}

#[tokio::test]
async fn bounded_account_and_audit_pages_have_stable_distinct_cursors() {
    let (data, _app, admin, _server, lead) = setup(&[]).await;
    let db = data.db();
    for i in 0..43 {
        db.execute(
            "INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,?,'unused',0)",
            params![
                Uuid::new_v4().to_string(),
                format!("redacted{i}@example.invalid")
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO admin_events(occurred_at,actor_id,action,outcome) VALUES(?,?, 'login','ok')",
            params![i, lead.id],
        )
        .unwrap();
    }
    for (path, key, field) in [("accounts", "after", "id"), ("audit", "before", "sequence")] {
        let first = empty(&admin, lead.req("GET", path), 200).await.value;
        let items = first["items"].as_array().unwrap();
        assert_eq!(items.len(), 40);
        let cursor = first["next_cursor"].as_str().unwrap();
        assert_eq!(items.last().unwrap()[field], cursor);
        let second = empty(
            &admin,
            lead.req("GET", &format!("{path}?{key}={cursor}")),
            200,
        )
        .await
        .value;
        assert_eq!(second["next_cursor"], Value::Null);
        for record in second["items"].as_array().unwrap() {
            assert!(items.iter().all(|first| first[field] != record[field]));
        }
    }
}

mod membership;

mod capacity;
pub(crate) mod node;

#[tokio::test]
async fn webapp_api_keeps_admin_on_a_different_host_without_cors() {
    let data = Data::new();
    provision(&data, "lead", "administrator").await;
    let (app, server) = dn7_server::webapp_control_plane(&data.0, Default::default())
        .await
        .unwrap();
    for origin in ["https://app.dn7.cn", "https://api.dn7.cn:8443"] {
        let dir = config("127.0.0.1:0", origin);
        assert!(server.admin_application(&dir.0).await.is_err());
    }
    let admin = management(&server).await;
    for method in ["GET", "OPTIONS"] {
        for (router, authority, status) in [(&app, "api.dn7.cn", 404), (&admin, HOST, 403)] {
            let req = Request::builder()
                .method(method)
                .uri("/admin/v1/overview")
                .header(header::HOST, authority)
                .header(header::ORIGIN, "https://app.dn7.cn")
                .header("sec-fetch-site", "same-site")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET");
            let reply = empty(router, req, status).await;
            assert!(
                !reply
                    .headers
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
        }
    }
    Operator::login(&admin, "lead").await;
}

#[tokio::test]
async fn network_overview_counts_only_aggregates_and_outstanding_withdrawals() {
    let (data, app, admin, _server, _) = setup(&[("viewer", "observer")]).await;
    let owner = register(&app, "sensitive@example.invalid").await;
    let private = "overview/networks";
    empty(&admin, admin_req("GET", private), 401).await;
    empty(
        &admin,
        admin_req("GET", private).header(header::COOKIE, &owner.cookie),
        401,
    )
    .await;
    empty(
        &app,
        Request::builder().uri("/admin/v1/overview/networks"),
        404,
    )
    .await;
    let item = json_req(
        &app,
        owner.change("POST", "networks", 1),
        json!({"name":"personal","region":"mainland"}),
        200,
    )
    .await;
    let id = item.value["items"][0]["id"].as_str().unwrap();
    let viewer = Operator::login(&admin, "viewer").await;
    let db = data.db();
    for (carrier, ack, attempt) in [("first", 1, 1), ("second", 0, 0), ("third", 0, 1)] {
        db.execute("INSERT INTO network_deliveries(network_id,relay_id,revision,acknowledged,attempts,retry_at)
        VALUES(?,?,1,?,?,1)",params![id,carrier,ack,attempt]).unwrap();
    }
    let result = empty(&admin, viewer.req("GET", private), 200).await.value;
    assert!(result["updated_at"].as_i64().unwrap() > 0);
    assert_eq!(
        result,
        json!({
            "updated_at":result["updated_at"],"forwarding":false,
            "mainland":{"eligible":1,"frozen_limit":0,"frozen_region":0,"disabled":0},
            "overseas":{"eligible":0,"frozen_limit":0,"frozen_region":0,"disabled":0},
            "deliveries":{"pending":1,"retrying":1,"acknowledged":1}
        })
    );
    empty(
        &app,
        owner.change("DELETE", &format!("networks/{id}"), 2),
        200,
    )
    .await;
    db.execute(
        "UPDATE network_deliveries SET acknowledged=revision WHERE relay_id='first'",
        [],
    )
    .unwrap();
    let after = empty(&admin, viewer.req("GET", private), 200).await.value;
    assert_eq!(
        after["deliveries"],
        json!({"pending":2,"retrying":0,"acknowledged":0})
    );
    assert_eq!(after["mainland"]["eligible"], 0);
}

#[tokio::test]
async fn placement_report_uses_only_the_audited_operator_listener() {
    let (_data, app, admin, _server, _) = setup(&[("viewer", "observer")]).await;
    let user = register(&app, "viewer@sample.invalid").await;
    let path = "overview/placements";
    empty(&admin, admin_req("GET", path), 401).await;
    empty(
        &admin,
        admin_req("GET", path).header(header::COOKIE, &user.cookie),
        401,
    )
    .await;
    let viewer = Operator::login(&admin, "viewer").await;
    let value = empty(&admin, viewer.req("GET", path), 200).await.value;
    assert_eq!(value["nodes"], json!({"configured":0,"connected":0}));
    assert!(value["next_handover_at"].is_null());
    assert_eq!(value["ready"], 0);
}
