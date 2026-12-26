use super::*;
mod auxiliary;
mod linking;
mod mail;
mod protection;
use std::{os::unix::fs::PermissionsExt, path::Path};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    sync::mpsc,
};

const PASSWORD: &str = "correct test fixture only";
const START: &str = "auth/signup/start";
const VERIFY: &str = "auth/signup/verify";
const FINISH: &str = "auth/signup/finish";

fn short_data() -> Data {
    // Darwin's application temp path can exceed sockaddr_un::sun_path.
    Data(
        Path::new("/tmp")
            .canonicalize()
            .unwrap()
            .join(format!("dn7-{}", Uuid::new_v4())),
    )
}

#[derive(Default)]
struct Gate {
    waiting: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

fn adapter(root: &Path) -> (PathBuf, mpsc::Receiver<Value>) {
    gated_adapter(root, None)
}
fn gated_adapter(
    root: &Path,
    gate: Option<std::sync::Arc<Gate>>,
) -> (PathBuf, mpsc::Receiver<Value>) {
    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("codes.sock");
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let (send, recv) = mpsc::channel(10);
    tokio::spawn(async move {
        while let Ok((mut peer, _)) = listener.accept().await {
            let mut body = Vec::new();
            peer.read_to_end(&mut body).await.unwrap();
            let payload: Value = serde_json::from_slice(&body).unwrap();
            match payload["operation"].as_str().unwrap() {
                "verify_mini" => {
                    if payload["platform_code"] == "approved-delayed" {
                        let hold = gate.as_ref().expect("delay must be arranged by the test");
                        hold.waiting.notify_one();
                        hold.release.notified().await;
                    }
                    let response = if payload["platform_code"]
                        .as_str()
                        .is_some_and(|v| v.starts_with("second-"))
                    {
                        r#"{"subject":"second-test-id"}"#
                    } else if payload["platform_code"]
                        .as_str()
                        .is_some_and(|v| v.starts_with("approved"))
                    {
                        r#"{"subject":"stable-test-id"}"#
                    } else {
                        "{}"
                    };
                    peer.write_all(response.as_bytes()).await.unwrap();
                }
                "send_link_code" if payload["account"] == "failure@dn7.cn" => {
                    peer.write_all(b"rejected").await.unwrap();
                }
                "security_notice" => {
                    let held = payload["to"] == "gate@example.invalid";
                    send.send(payload).await.unwrap();
                    peer.write_all(if held { b"later" } else { b"OK" })
                        .await
                        .unwrap();
                }
                "send_code" | "send_link_code" | "send_auxiliary_code" => {
                    send.send(payload).await.unwrap();
                    peer.write_all(b"OK").await.unwrap();
                }
                _ => panic!("unexpected operation"),
            }
        }
    });
    (path, recv)
}
async fn setup(dir: &Data) -> (Router, mpsc::Receiver<Value>, dn7_server::Controller) {
    let (socket, mail) = adapter(&dir.0);
    let (app, controller) =
        dn7_server::enrollment_control_plane(&dir.0, ORIGIN, Default::default(), &socket)
            .await
            .unwrap();
    (app, mail, controller)
}
fn registration(name: &str) -> Value {
    json!({"source":"web","name":name,"auxiliary_email":"local@example.invalid"})
}
async fn challenge(app: &Router, mail: &mut mpsc::Receiver<Value>, data: Value) -> Value {
    let request = json_req(app, request("POST", START), data, 202).await;
    let delivered = mail.try_recv().unwrap();
    assert_eq!(delivered["account"], request.value["email"]);
    assert!(request.value.get("code").is_none());
    assert!(request.value.get("auxiliary_email").is_none());
    assert_eq!(delivered["challenge_id"], request.value["challenge_id"]);
    json!({"challenge_id":request.value["challenge_id"],"code":delivered["code"]})
}
async fn verified(app: &Router, mail: &mut mpsc::Receiver<Value>, data: Value) -> Value {
    let challenge = challenge(app, mail, data).await;
    let answer = json_req(app, request("POST", VERIFY), challenge.clone(), 200).await;
    assert!(answer.headers.get(header::SET_COOKIE).is_none());
    assert_eq!(answer.value["grant"].as_str().unwrap().len(), 43);
    json_req(app, request("POST", VERIFY), challenge.clone(), 400)
        .await
        .error("verification_invalid");
    json!({"challenge_id":challenge["challenge_id"],"grant":answer.value["grant"],"password":PASSWORD})
}

#[tokio::test]
async fn verification_is_one_time_and_both_logins_see_the_same_rename() {
    let dir = short_data();
    let (app, mut mail, _control) = setup(&dir).await;
    json_req(
        &app,
        request("POST", "auth/register"),
        credentials("x@example.invalid"),
        404,
    )
    .await;
    let finish = verified(&app, &mut mail, registration("Foobar")).await;
    assert_eq!(
        dir.db()
            .query_row("SELECT count(*) FROM accounts", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let response = json_req(&app, request("POST", FINISH), finish.clone(), 201).await;
    assert_eq!(response.value, json!({"email":"foobar@dn7.cn"}));
    assert!(response.headers.get(header::SET_COOKIE).is_none());
    json_req(&app, request("POST", FINISH), finish, 400)
        .await
        .error("verification_invalid");
    let login = json!({"email":"foobar@dn7.cn","password":PASSWORD});
    let a = json_req(&app, request("POST", "auth/login"), login.clone(), 200)
        .await
        .browser();
    let b = json_req(&app, request("POST", "auth/login"), login.clone(), 200)
        .await
        .browser();
    let path = "account/name";
    let before = empty(&app, a.request("GET", path), 200).await;
    assert_eq!(before.value["remaining"], 1);
    let change = json!({"change":{"action":"rename","name":"second"},"current_password":PASSWORD});
    json_req(&app, a.request("PUT", path), change.clone(), 428).await;
    let mut invalid = change.clone();
    invalid["current_password"] = json!("another test password");
    json_req(&app, a.change("PUT", path, 1), invalid, 403)
        .await
        .error("current_password_invalid");
    let after = json_req(&app, a.change("PUT", path, 1), change.clone(), 200).await;
    assert_eq!(after.value["protected"]["name"], "foobar");
    assert_eq!(after.value["remaining"], 0);
    assert_eq!(
        empty(&app, b.request("GET", "auth/me"), 200).await.value["user"]["email"],
        "second@dn7.cn"
    );
    json_req(&app, b.change("PUT", path, 1), change, 412)
        .await
        .error("version_conflict");
    json_req(&app, request("POST", "auth/login"), login, 401).await;
    let restore =
        json!({"change":{"action":"restore","name":"foobar"},"current_password":PASSWORD});
    let reverted = json_req(&app, b.change("PUT", path, 2), restore, 200).await;
    assert_eq!(reverted.value["name"], "foobar");
    assert_eq!(reverted.value["protected"]["can_restore"], false);
    json_req(
        &app,
        a.request("PUT", "account/password"),
        json!({"current_password":PASSWORD,"new_password":"replacement fixture password"}),
        204,
    )
    .await;
    for browser in [a, b] {
        empty(&app, browser.request("GET", path), 401).await;
    }
}

#[tokio::test]
async fn five_incorrect_codes_cannot_be_undone_by_retrying() {
    let dir = short_data();
    let (app, mut mail, _control) = setup(&dir).await;
    let finish = challenge(&app, &mut mail, registration("owner")).await;
    let mut wrong = finish.clone();
    wrong["code"] = if finish["code"] == "000000" {
        json!("111111")
    } else {
        json!("000000")
    };
    for _ in 0..5 {
        json_req(&app, request("POST", VERIFY), wrong.clone(), 400)
            .await
            .error("verification_invalid");
    }
    json_req(&app, request("POST", VERIFY), finish, 400)
        .await
        .error("verification_invalid");
    let new = challenge(&app, &mut mail, registration("owner")).await;
    dir.db()
        .execute("UPDATE signup_challenges SET issued_at=1,expires_at=2", [])
        .unwrap();
    json_req(&app, request("POST", VERIFY), new, 400)
        .await
        .error("verification_invalid");
    challenge(&app, &mut mail, registration("owner")).await;
    json_req(&app, request("POST", START), registration("owner"), 429).await;
}

#[tokio::test]
async fn mini_uses_a_verified_subject_and_a_random_short_name() {
    let dir = short_data();
    let (app, mut mail, _control) = setup(&dir).await;
    for input in [
        json!({"source":"mini","subject":"browser","auxiliary_email":"a@example.invalid"}),
        json!({"source":"mini","platform_code":"fake","auxiliary_email":"a@example.invalid"}),
        json!({"source":"web","name":"alice","auxiliary_email":"admin@sub.dn7.cn"}),
    ] {
        json_req(&app, request("POST", START), input, 400).await;
    }
    assert!(mail.try_recv().is_err());
    let login = "auth/mini/login";
    let code = |suffix: &str| json!({"platform_code":format!("approved-{suffix}")});
    json_req(&app, request("POST", login), code("fresh"), 404).await;
    let data = |suffix: &str| json!({"source":"mini","platform_code":format!("approved-{suffix}"),"auxiliary_email":"owner@example.invalid"});
    let finish = verified(&app, &mut mail, data("enroll")).await;
    let reply = json_req(&app, request("POST", FINISH), finish, 201).await;
    let name = reply.value["email"]
        .as_str()
        .unwrap()
        .strip_suffix("@dn7.cn")
        .unwrap();
    assert_eq!(name.len(), 10);
    assert!(
        name.starts_with("wx")
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
    json_req(&app, request("POST", login), code("enroll"), 400)
        .await
        .error("verification_invalid");
    json_req(&app, request("POST", START), data("repeat"), 409)
        .await
        .error("operation_conflict");
    assert!(mail.try_recv().is_err());
    let mini = json_req(&app, request("POST", login), code("login"), 200).await;
    assert_eq!(mini.value["user"]["email"], reply.value["email"]);
    let browser = mini.browser();
    let profile = empty(&app, browser.request("GET", "account/name"), 200).await;
    assert_eq!(profile.value["suggest_name"], true);
    for _ in 0..2 {
        let skipped = json_req(
            &app,
            browser.change("POST", "account/name/dismiss", 1),
            json!({}),
            200,
        )
        .await;
        assert_eq!(skipped.value["suggest_name"], false);
        assert_eq!(skipped.value["remaining"], 1);
        assert_eq!(skipped.value["revision"], 1);
    }
    let change =
        json!({"change":{"action":"rename","name":"frommini"},"current_password":PASSWORD});
    json_req(
        &app,
        mini.browser().change("PUT", "account/name", 1),
        change,
        200,
    )
    .await;
    let second = json_req(&app, request("POST", login), code("login2"), 200).await;
    assert_eq!(second.value["user"]["email"], "frommini@dn7.cn");
    assert_eq!(second.value["user"]["id"], mini.value["user"]["id"]);
    let web = json_req(
        &app,
        request("POST", "auth/login"),
        json!({"email":"frommini@dn7.cn","password":PASSWORD}),
        200,
    )
    .await;
    assert_eq!(web.value["user"], second.value["user"]);
    json_req(
        &app,
        web.browser().request("PUT", "account/password"),
        json!({"current_password":PASSWORD,"new_password":"new fixture password"}),
        204,
    )
    .await;
    for browser in [mini.browser(), second.browser(), web.browser()] {
        empty(&app, browser.request("GET", "auth/me"), 401).await;
    }
    assert_eq!(
        dir.db()
            .query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn legacy_mode_cannot_squat_on_the_namespace() {
    let dir = short_data();
    let app = dir.router();
    json_req(
        &app,
        request("POST", "auth/register"),
        credentials("tester@dn7.cn"),
        400,
    )
    .await;
    json_req(&app, request("POST", START), registration("tester"), 404).await;
    let b = register(&app, "tester@example.invalid").await;
    empty(&app, b.request("GET", "account/name"), 404).await;
}

#[tokio::test]
async fn completion_is_single_use_under_contention_and_not_interchangeable() {
    let dir = short_data();
    let (app, mut mail, _control) = setup(&dir).await;
    let mode = empty(&app, request("GET", "auth/registration"), 200).await;
    assert_eq!(mode.value, json!({"mode":"verified"}));
    let one = verified(&app, &mut mail, registration("owner")).await;
    let mut two = verified(&app, &mut mail, registration("other")).await;
    two["grant"] = one["grant"].clone();
    json_req(&app, request("POST", FINISH), two, 400)
        .await
        .error("verification_invalid");
    let send = || {
        app.clone().oneshot(
            request("POST", FINISH)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(one.to_string()))
                .unwrap(),
        )
    };
    let (a, b) = tokio::join!(send(), send());
    let mut results = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    results.sort();
    assert_eq!(results, [201, 400]);
    assert_eq!(
        dir.db()
            .query_row(
                "SELECT COUNT(*) FROM accounts a JOIN address_profiles p ON a.id=p.owner_id",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    let conflict = verified(&app, &mut mail, registration("third")).await;
    json_req(&app, request("POST", FINISH), conflict, 409)
        .await
        .error("operation_conflict");
    assert_eq!(
        dir.db()
            .query_row("SELECT count(*) FROM accounts", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn adapter_is_private_and_does_not_enable_public_signup() {
    let dir = short_data();
    let (socket, _mail) = adapter(&dir.0);
    let start =
        |origin| dn7_server::enrollment_control_plane(&dir.0, origin, Default::default(), &socket);
    assert!(start("https://app.dn7.cn").await.is_err());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(start(ORIGIN).await.is_err());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(start(ORIGIN).await.is_err());
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    let (app, _control) = start(ORIGIN).await.unwrap();
    fs::remove_file(&socket).unwrap();
    json_req(&app, request("POST", START), registration("sample"), 503)
        .await
        .error("unavailable");
    assert_eq!(
        dir.db()
            .query_row("SELECT COUNT(*) FROM signup_challenges", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn reviewed_year_must_match_the_committing_transaction_for_rename_and_restore() {
    let dir = short_data();
    let (app, mut mail, _) = setup(&dir).await;
    let finish = verified(&app, &mut mail, registration("anchor")).await;
    json_req(&app, request("POST", FINISH), finish, 201).await;
    let login = json_req(
        &app,
        request("POST", "auth/login"),
        json!({"email":"anchor@dn7.cn","password":PASSWORD}),
        200,
    )
    .await
    .browser();
    let path = "account/name";
    for (version, action, name) in [(1, "rename", "harbor"), (2, "restore", "anchor")] {
        let before = empty(&app, login.request("GET", path), 200).await.value;
        let year = before["year"].as_i64().unwrap();
        let body = |reviewed: Value| json!({"change":{"action":action,"name":name},"expected_year":reviewed,"current_password":PASSWORD});
        for invalid in [Value::Null, json!(0), json!("2027")] {
            json_req(&app, login.change("PUT", path, version), body(invalid), 400)
                .await
                .error("invalid_input");
        }
        for stale in [year - 1, year + 1] {
            json_req(
                &app,
                login.change("PUT", path, version),
                body(json!(stale)),
                412,
            )
            .await
            .error("name_year_changed");
        }
        let unchanged = empty(&app, login.request("GET", path), 200).await.value;
        for key in ["name", "protected", "remaining", "year", "revision"] {
            assert_eq!(unchanged[key], before[key]);
        }
        let updated = json_req(
            &app,
            login.change("PUT", path, version),
            body(json!(year)),
            200,
        )
        .await
        .value;
        assert_eq!(updated["name"], name);
        assert_eq!(updated["remaining"], 0);
        assert_eq!(updated["year"], year);
    }
}
