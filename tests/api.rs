//! Exercise the exact router used by the standalone HTTP service.
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, header, request::Builder},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{fs, path::PathBuf};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "http://localhost:5173";

struct Data(PathBuf);
impl Data {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("dn7-api-{}", Uuid::new_v4())))
    }
    fn router(&self) -> Router {
        dn7_server::application(&self.0, ORIGIN).unwrap()
    }
    // Cancelling the listener does not join every child or queued write.
    // Probe only the existing lease. Startup itself must succeed on its first try.
    async fn wait_for_authority(&self, limit: std::time::Duration) {
        let lease = fs::OpenOptions::new()
            .write(true)
            .open(self.0.join("authority.lock"))
            .unwrap();
        tokio::time::timeout(limit, async {
            loop {
                match lease.try_lock() {
                    Ok(()) => break,
                    Err(fs::TryLockError::WouldBlock) => {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    Err(error) => panic!("cannot check the previous authority: {error}"),
                }
            }
        })
        .await
        .expect("previous authority still owns the test directory");
    }
    fn db(&self) -> Connection {
        Connection::open(self.0.join("control.sqlite3")).unwrap()
    }
}
impl Drop for Data {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Reply {
    headers: HeaderMap,
    value: Value,
}
impl Reply {
    fn error(&self, expected: &str) {
        assert_eq!(self.value, json!({"error":{"code":expected}}));
    }

    fn browser(&self) -> Browser {
        let set = self.headers[header::SET_COOKIE].to_str().unwrap();
        assert!(set.starts_with("__Host-dn7_session="));
        for flag in [
            "Path=/",
            "HttpOnly",
            "Secure",
            "SameSite=Strict",
            "Max-Age=86400",
        ] {
            assert!(set.split("; ").any(|part| part == flag));
        }
        assert!(!set.contains("Domain="));
        let cookie = set.split(';').next().unwrap().to_owned();
        let csrf = self.value["csrf_token"].as_str().unwrap().to_owned();
        assert_ne!(cookie.split_once('=').unwrap().1, csrf);
        Browser { cookie, csrf }
    }
}

struct Browser {
    cookie: String,
    csrf: String,
}
impl Browser {
    fn request(&self, method: &str, path: &str) -> Builder {
        request(method, path)
            .header(header::COOKIE, &self.cookie)
            .header("X-CSRF-Token", &self.csrf)
    }
    fn change(&self, method: &str, path: &str, version: u64) -> Builder {
        self.request(method, path)
            .header(header::IF_MATCH, format!("\"{version}\""))
    }
}

fn request(method: &str, path: &str) -> Builder {
    Request::builder()
        .method(method)
        .uri(format!("/api/v1/{path}"))
        .header(header::ORIGIN, ORIGIN)
}

async fn send(app: &Router, req: Builder, body: impl Into<Body>, status: u16) -> Reply {
    let res = app
        .clone()
        .oneshot(req.body(body.into()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), status);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let (parts, body) = res.into_parts();
    let bytes = to_bytes(body, 2_000_000).await.unwrap();
    let value = if status == 204 {
        assert!(bytes.is_empty());
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    Reply {
        headers: parts.headers,
        value,
    }
}

async fn json_req(app: &Router, req: Builder, body: Value, status: u16) -> Reply {
    send(
        app,
        req.header(header::CONTENT_TYPE, "application/json"),
        body.to_string(),
        status,
    )
    .await
}

async fn empty(app: &Router, req: Builder, status: u16) -> Reply {
    send(app, req, Body::empty(), status).await
}

fn credentials(email: &str) -> Value {
    json!({"email":email,"password":"local test fixture only"})
}

async fn register(app: &Router, email: &str) -> Browser {
    json_req(
        app,
        request("POST", "auth/register"),
        credentials(email),
        201,
    )
    .await
    .browser()
}

fn device(identity_id: Option<&str>) -> Value {
    json!({
        "name":"  北京网关  ", "host":"Edge.Example.Invalid", "port":22,
        "group":"work", "tags":[" linux ", "linux", "ssh"],
        "identity_id":identity_id
    })
}

fn identity() -> Value {
    json!({"name":"Operations","username":"operator","kind":"private_key"})
}

#[tokio::test]
async fn account_rotation_logout_and_expiry_survive_reopens() {
    let dir = Data::new();
    let app = dir.router();
    let data = credentials("First@example.invalid");
    let start = json_req(&app, request("POST", "auth/register"), data.clone(), 201).await;
    let old = start.browser();
    let user = &start.value["user"];
    assert_eq!(user["email"], "first@example.invalid");
    assert_eq!(user["plan"], "free");
    assert_eq!(user.as_object().unwrap().len(), 3);
    let db = dir.db();
    let phc: String = db
        .query_row("SELECT password_hash FROM accounts", [], |r| r.get(0))
        .unwrap();
    assert!(phc.starts_with("$argon2id$v=19$"));
    assert!(!phc.contains(data["password"].as_str().unwrap()));
    let saved: Vec<u8> = db
        .query_row("SELECT token_hash FROM browser_sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(saved.len(), 32);
    assert!(
        !old.cookie
            .as_bytes()
            .windows(saved.len())
            .any(|s| s == saved.as_slice())
    );
    drop(app);
    let app = dir.router();
    let me = empty(&app, old.request("GET", "auth/me"), 200).await;
    assert_eq!(me.value, start.value);
    json_req(
        &app,
        request("POST", "auth/register"),
        credentials("first@example.invalid"),
        409,
    )
    .await
    .error("email_taken");
    for email in ["first@example.invalid", "nobody@example.invalid"] {
        json_req(
            &app,
            request("POST", "auth/login"),
            json!({"email":email,"password":"not the password"}),
            401,
        )
        .await
        .error("invalid_credentials");
    }
    let login = json_req(&app, old.request("POST", "auth/login"), data.clone(), 200).await;
    assert_eq!(&login.value["user"], user);
    let new = login.browser();
    assert_ne!(new.csrf, old.csrf);
    assert_ne!(new.cookie, old.cookie);
    empty(&app, old.request("GET", "auth/me"), 401)
        .await
        .error("unauthorized");
    let other = json_req(&app, request("POST", "auth/login"), data, 200)
        .await
        .browser();
    let logged_out = empty(&app, new.request("POST", "auth/logout"), 204).await;
    assert!(
        logged_out.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    empty(&app, new.request("GET", "auth/me"), 401)
        .await
        .error("unauthorized");
    empty(&app, other.request("GET", "auth/me"), 200).await;
    db.execute("UPDATE browser_sessions SET issued_at=1,expires_at=2", [])
        .unwrap();
    empty(&app, other.request("GET", "auth/me"), 401)
        .await
        .error("unauthorized");
    json_req(&app, other.request("POST", "devices"), device(None), 401)
        .await
        .error("unauthorized");
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn inventory_retains_exact_managed_ssh_login_across_revisions() {
    let dir = Data::new();
    let app = dir.router();
    let owner = register(&app, "identity@example.invalid").await;
    let mut input = identity();
    input["username"] = json!("漢".repeat(64));
    let created = json_req(
        &app,
        owner.request("POST", "identities"),
        input.clone(),
        201,
    )
    .await;
    let path = format!("identities/{}", created.value["id"].as_str().unwrap());
    assert_eq!(created.value["username"], input["username"]);
    for name in [
        "𠮷".repeat(65),
        " x".into(),
        "x\u{2068}".into(),
        "x\u{85}".into(),
    ] {
        input["username"] = json!(name);
        json_req(&app, owner.change("PUT", &path, 1), input.clone(), 400)
            .await
            .error("invalid_input");
    }
    input["username"] = json!("𠮷".repeat(64));
    let edited = json_req(&app, owner.change("PUT", &path, 1), input.clone(), 200).await;
    assert_eq!(edited.value["username"], input["username"]);
    drop(app);
    let read = empty(&dir.router(), owner.request("GET", &path), 200).await;
    assert_eq!(read.headers[header::ETAG], "\"2\"");
    assert_eq!(read.value["username"], input["username"]);
}

#[tokio::test]
async fn owners_are_isolated_in_queries_and_relations() {
    let dir = Data::new();
    let app = dir.router();
    let alice = register(&app, "alice@example.invalid").await;
    let bob = register(&app, "bob@example.invalid").await;
    let id = json_req(&app, alice.request("POST", "identities"), identity(), 201).await;
    let identity_id = id.value["id"].as_str().unwrap();
    assert_eq!(id.headers[header::ETAG], "\"1\"");
    let id_path = format!("identities/{identity_id}");
    let input = device(Some(identity_id));
    let host = json_req(&app, alice.request("POST", "devices"), input.clone(), 201).await;
    assert_eq!(host.value["host"], "edge.example.invalid");
    assert_eq!(host.value["name"], "北京网关");
    assert_eq!(host.value["tags"], json!(["linux", "ssh"]));
    let device_id = host.value["id"].as_str().unwrap();
    let device_path = format!("devices/{device_id}");
    for path in ["devices", "identities"] {
        let list = empty(&app, bob.request("GET", path), 200).await;
        assert_eq!(list.value, json!({"items":[],"next_cursor":null}));
        let own = empty(&app, alice.request("GET", path), 200).await;
        assert_eq!(own.value["items"].as_array().unwrap().len(), 1);
    }
    for (path, payload) in [(&id_path, identity()), (&device_path, input.clone())] {
        empty(&app, bob.request("GET", path), 404)
            .await
            .error("not_found");
        empty(&app, bob.change("DELETE", path, 1), 404)
            .await
            .error("not_found");
        json_req(&app, bob.change("PUT", path, 1), payload, 404)
            .await
            .error("not_found");
    }
    for id in [identity_id, &Uuid::new_v4().to_string()] {
        json_req(&app, bob.request("POST", "devices"), device(Some(id)), 409)
            .await
            .error("invalid_identity");
    }
    let bob_device = json_req(&app, bob.request("POST", "devices"), device(None), 201).await;
    let bob_id = bob_device.value["id"].as_str().unwrap();
    let db = dir.db();
    db.pragma_update(None, "foreign_keys", true).unwrap();
    assert!(
        db.execute(
            "UPDATE devices SET identity_id=? WHERE id=?",
            params![identity_id, bob_id]
        )
        .is_err()
    );
    empty(&app, alice.change("DELETE", &id_path, 1), 409)
        .await
        .error("identity_in_use");
    let mut changed = identity();
    changed["username"] = json!("alice");
    let updated = json_req(&app, alice.change("PUT", &id_path, 1), changed, 200).await;
    assert_eq!(updated.value["version"], 2);
    assert_eq!(updated.headers[header::ETAG], "\"2\"");
    assert_eq!(updated.value["username"], "alice");
    empty(&app, alice.change("DELETE", &device_path, 1), 204).await;
    empty(&app, alice.change("DELETE", &id_path, 2), 204).await;
    empty(&app, alice.request("GET", &device_path), 404).await;
    empty(&app, alice.request("GET", &id_path), 404).await;
}

#[tokio::test]
async fn origin_csrf_cookie_and_method_guards_apply_before_changes() {
    let dir = Data::new();
    let app = dir.router();
    let body = credentials("fixture@example.invalid");
    for req in [
        Request::post("/api/v1/auth/register"),
        Request::post("/api/v1/auth/register").header("origin", "http://localhost:51730"),
        Request::post("/api/v1/auth/register").header("origin", "null"),
        request("POST", "auth/register").header("sec-fetch-site", "cross-site"),
    ] {
        json_req(&app, req, body.clone(), 403)
            .await
            .error("origin_denied");
    }
    let alice = register(&app, "fixture@example.invalid").await;
    let bob = register(&app, "other@example.invalid").await;
    let no_csrf = request("POST", "devices").header(header::COOKIE, &alice.cookie);
    json_req(&app, no_csrf, device(None), 403)
        .await
        .error("csrf_invalid");
    let other_csrf = request("POST", "devices")
        .header(header::COOKIE, &alice.cookie)
        .header("x-csrf-token", &bob.csrf);
    json_req(&app, other_csrf, device(None), 403)
        .await
        .error("csrf_invalid");
    let duplicate = alice
        .request("POST", "devices")
        .header("x-csrf-token", &alice.csrf);
    json_req(&app, duplicate, device(None), 400)
        .await
        .error("invalid_input");
    let duplicate = alice
        .request("POST", "devices")
        .header(header::COOKIE, &bob.cookie);
    json_req(&app, duplicate, device(None), 400)
        .await
        .error("invalid_input");
    let malformed = request("GET", "auth/me").header(header::COOKIE, "__Host-dn7_session=short");
    empty(&app, malformed, 401).await.error("unauthorized");
    let wrong_site = Request::get("/api/v1/auth/me")
        .header(header::COOKIE, &alice.cookie)
        .header(header::ORIGIN, "https://attacker.invalid");
    empty(&app, wrong_site, 403).await.error("origin_denied");
    empty(&app, request("GET", "devices"), 401)
        .await
        .error("unauthorized");
    empty(&app, alice.request("GET", "auth/logout"), 405)
        .await
        .error("method_not_allowed");
    empty(&app, alice.request("GET", "auth/me?token=bogus"), 400)
        .await
        .error("invalid_input");
    empty(&app, alice.request("GET", "unrecognized"), 404)
        .await
        .error("not_found");
    let list = empty(&app, alice.request("GET", "devices"), 200).await;
    assert_eq!(list.value["items"], json!([]));
}

#[tokio::test]
async fn simultaneous_editors_cannot_overwrite_changes_or_delete_a_newer_version() {
    let dir = Data::new();
    let a = dir.router();
    let b = a.clone();
    let browser = register(&a, "work@example.invalid").await;
    let created = json_req(&a, browser.request("POST", "devices"), device(None), 201).await;
    let path = format!("devices/{}", created.value["id"].as_str().unwrap());
    empty(&a, browser.request("DELETE", &path), 428)
        .await
        .error("precondition_required");
    for tag in ["*", "1", "\"01\"", "W/\"1\"", "\"1\", \"2\"", "\"0\""] {
        empty(
            &a,
            browser
                .request("DELETE", &path)
                .header(header::IF_MATCH, tag),
            400,
        )
        .await
        .error("invalid_input");
    }
    let edit = |app: Router, port: u16| {
        let mut data = device(None);
        data["port"] = json!(port);
        let req = browser
            .change("PUT", &path, 1)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(data.to_string()))
            .unwrap();
        async move { app.oneshot(req).await.unwrap().status().as_u16() }
    };
    let (left, right) = tokio::join!(edit(a.clone(), 2201), edit(b.clone(), 2202));
    assert!(matches!((left, right), (200, 412) | (412, 200)));
    let result = empty(&a, browser.request("GET", &path), 200).await;
    assert_eq!(result.value["port"], if left == 200 { 2201 } else { 2202 });
    assert_eq!(result.value["version"], 2);
    empty(&b, browser.change("DELETE", &path, 1), 412)
        .await
        .error("version_conflict");
    empty(&a, browser.change("DELETE", &path, 2), 204).await;
    empty(&b, browser.request("GET", &path), 404)
        .await
        .error("not_found");
}

#[tokio::test]
async fn keyset_pagination_is_bounded_and_owner_scoped() {
    let dir = Data::new();
    let app = dir.router();
    let browser = register(&app, "pages@example.invalid").await;
    let other = register(&app, "other@example.invalid").await;
    json_req(&app, other.request("POST", "identities"), identity(), 201).await;
    let mut ids = Vec::new();
    for _ in 0..103 {
        let item = json_req(&app, browser.request("POST", "identities"), identity(), 201).await;
        ids.push(item.value["id"].clone());
    }
    ids.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    let first = empty(&app, browser.request("GET", "identities"), 200).await;
    let items = first.value["items"].as_array().unwrap();
    assert_eq!(items.len(), 100);
    assert_eq!(first.value["next_cursor"], ids[99]);
    let after = format!("identities?after={}", ids[99].as_str().unwrap());
    let rest = empty(&app, browser.request("GET", &after), 200).await;
    assert_eq!(rest.value["next_cursor"], Value::Null);
    let all = items
        .iter()
        .chain(rest.value["items"].as_array().unwrap())
        .map(|row| row["id"].clone())
        .collect::<Vec<_>>();
    assert_eq!(all, ids);
    for query in [
        "identities?after=bad",
        "devices?unknown=1",
        "devices?after=a&after=b",
    ] {
        empty(&app, browser.request("GET", query), 400)
            .await
            .error("invalid_input");
    }
}

#[tokio::test]
async fn strict_headers_and_json_never_echo_submitted_secrets() {
    let dir = Data::new();
    let app = dir.router();
    let browser = register(&app, "setup@example.invalid").await;
    let input = identity();
    let req = || browser.request("POST", "identities");
    send(&app, req(), input.to_string(), 415)
        .await
        .error("unsupported_media_type");
    send(
        &app,
        req()
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_TYPE, "text/plain"),
        input.to_string(),
        400,
    )
    .await
    .error("invalid_input");
    send(
        &app,
        req().header(header::CONTENT_TYPE, "application/json"),
        "x".repeat(16385),
        413,
    )
    .await
    .error("payload_too_large");
    send(
        &app,
        req().header(header::CONTENT_TYPE, "application/json"),
        r#"{"name":"a","name":"b","kind":"password","username":"u"}"#,
        400,
    )
    .await
    .error("invalid_input");
    for key in ["owner_id", "version", "id", "password", "private_key"] {
        let mut item = input.clone();
        item[key] = json!("sensitive-value");
        json_req(&app, req(), item, 400)
            .await
            .error("invalid_input");
    }
    for (key, value) in [
        ("kind", "agent"),
        ("username", "spaces are forbidden"),
        ("username", ""),
        ("name", "\u{202e}untrusted"),
    ] {
        let mut item = input.clone();
        item[key] = json!(value);
        json_req(&app, req(), item, 400)
            .await
            .error("invalid_input");
    }
    for (key, value) in [
        ("host", json!("https://example.invalid")),
        ("port", json!(0)),
        ("port", json!(65536)),
        ("tags", json!([""])),
        ("tags", json!(vec!["one"; 17])),
        ("name", json!("x".repeat(81))),
        ("group", json!(null)),
        ("identity_id", json!("not-an-id")),
    ] {
        let mut item = device(None);
        item[key] = value;
        json_req(&app, browser.request("POST", "devices"), item, 400)
            .await
            .error("invalid_input");
    }
}

#[tokio::test]
async fn authentication_limit_persists_across_restart_and_expires() {
    let dir = Data::new();
    let app = dir.router();
    let bad = credentials("throttle@example.invalid");
    for _ in 0..10 {
        json_req(&app, request("POST", "auth/login"), bad.clone(), 401)
            .await
            .error("invalid_credentials");
    }
    drop(app);
    let app = dir.router();
    let limit = json_req(&app, request("POST", "auth/register"), bad.clone(), 429).await;
    limit.error("rate_limited");
    assert_eq!(limit.headers[header::RETRY_AFTER], "60");
    register(&app, "unrelated@example.invalid").await;
    dir.db()
        .execute("UPDATE auth_attempts SET started_at=1", [])
        .unwrap();
    json_req(&app, request("POST", "auth/register"), bad, 201).await;
}

#[tokio::test]
async fn valid_credentials_can_replace_one_bad_cookie_but_not_ambiguous_cookies() {
    let dir = Data::new();
    let app = dir.router();
    let account = credentials("repair@example.invalid");
    let bad = "__Host-dn7_session=broken";
    let first = json_req(
        &app,
        request("POST", "auth/register").header(header::COOKIE, bad),
        account.clone(),
        201,
    )
    .await
    .browser();
    empty(
        &app,
        request("GET", "auth/me").header(header::COOKIE, bad),
        401,
    )
    .await
    .error("unauthorized");
    for duplicate in [
        format!("{bad}; {}", first.cookie),
        format!("{}; {bad}", first.cookie),
    ] {
        json_req(
            &app,
            request("POST", "auth/login").header(header::COOKIE, duplicate),
            account.clone(),
            400,
        )
        .await
        .error("invalid_input");
    }
    let browser = json_req(
        &app,
        request("POST", "auth/login").header(header::COOKIE, bad),
        account,
        200,
    )
    .await
    .browser();
    empty(&app, browser.request("GET", "auth/me"), 200).await;
}

mod admin;
mod agent;
mod membership;
mod metering;
mod networks;
mod security;
mod snippets;
mod terminal;
mod transfer;
mod transport;

#[tokio::test]
async fn every_writable_entry_point_owns_the_same_exclusive_lease() {
    let data = Data::new();
    let first = data.router();
    assert!(matches!(
        dn7_server::application(&data.0, ORIGIN),
        Err(dn7_server::StartupError::Storage)
    ));
    assert!(matches!(
        dn7_server::control_plane(&data.0, ORIGIN, None).await,
        Err(dn7_server::StartupError::Storage)
    ));
    drop(first);
    let (app, controller) = dn7_server::control_plane(&data.0, ORIGIN, None)
        .await
        .unwrap();
    drop(app);
    assert!(matches!(
        dn7_server::application(&data.0, ORIGIN),
        Err(dn7_server::StartupError::Storage)
    ));
    drop(controller);
    let _restarted = data.router();
}

#[tokio::test]
async fn http_inputs_require_named_fields_and_preserve_duplicate_detection() {
    let data = Data::new();
    let app = data.router();
    let email = "objects-only@example.invalid";
    json_req(
        &app,
        request("POST", "auth/register"),
        json!([email, "local test fixture only"]),
        400,
    )
    .await
    .error("invalid_input");
    let user = register(&app, email).await;
    json_req(
        &app,
        user.request("POST", "identities"),
        json!(["identity", "user", "private_key"]),
        400,
    )
    .await
    .error("invalid_input");
    send(
        &app,
        user.request("POST", "identities")
            .header(header::CONTENT_TYPE, "application/json"),
        r#"{"name":"first","name":"second","username":"user","kind":"private_key"}"#,
        400,
    )
    .await
    .error("invalid_input");
    let page = empty(&app, user.request("GET", "identities"), 200).await;
    assert_eq!(page.value["items"], json!([]));
}
mod enrollment;
mod webapp;
