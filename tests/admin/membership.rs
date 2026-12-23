//! Explicit operator-only entitlements, including serialization, role,
//! idempotency, expiry and durable audit boundaries.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn paid(command: &str, plan: &str) -> Value {
    json!({"command":command,"plan":plan,"ends_at":now()+3600,"confirm":true,"reason":"request"})
}
fn end() -> Value {
    json!({"command":"end","plan":"free","ends_at":null,"confirm":true,"reason":"review"})
}
fn submit(actor: &Operator, path: &str, revision: u64, key: Uuid) -> Builder {
    actor
        .change(path, revision)
        .header("Idempotency-Key", key.to_string())
}
async fn account(app: &Router, name: &str) -> (Browser, String, String) {
    let user = register(app, name).await;
    let owner = empty(app, user.request("GET", "auth/me"), 200).await.value["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("accounts/{owner}/membership");
    (user, owner, path)
}
async fn status(app: &Router, user: &Browser) -> Value {
    empty(app, user.request("GET", "account/membership"), 200)
        .await
        .value
}
fn count(data: &Data, table: &str) -> u64 {
    data.db()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn administrator_grant_explicit_replacement_and_end_preserve_login_and_month() {
    let (data, app, admin, _service, lead) = setup(&[]).await;
    let (user, _owner, path) = account(&app, "personal@example.invalid").await;
    let before = status(&app, &user).await;
    let current = empty(&admin, lead.req("GET", &path), 200).await;
    assert_eq!(
        current.value,
        json!({"plan":"free","revision":1,"starts_at":before["starts_at"],"ends_at":null})
    );
    let grant = paid("grant", "pro");
    let upgraded = json_req(
        &admin,
        submit(&lead, &path, 1, Uuid::new_v4()),
        grant.clone(),
        200,
    )
    .await;
    let after = status(&app, &user).await;
    assert_eq!(after["plan"], "pro");
    assert_eq!(after["revision"], 2);
    assert_eq!(after["ends_at"], grant["ends_at"]);
    assert_eq!(after["period"], before["period"]);
    assert!(after["usage"].is_null());
    assert_eq!(upgraded.value["starts_at"], after["starts_at"]);
    assert_eq!(
        empty(&app, user.request("GET", "auth/me"), 200).await.value["user"]["plan"],
        "pro"
    );
    let login = json_req(
        &app,
        request("POST", "auth/login"),
        credentials("personal@example.invalid"),
        200,
    )
    .await;
    assert_eq!(login.value["user"]["plan"], "pro");
    let second = login.browser();
    json_req(
        &admin,
        submit(&lead, &path, 2, Uuid::new_v4()),
        paid("grant", "ultra"),
        409,
    )
    .await
    .error("operation_conflict");
    json_req(
        &admin,
        submit(&lead, &path, 2, Uuid::new_v4()),
        paid("replace", "pro"),
        409,
    )
    .await
    .error("operation_conflict");
    json_req(
        &admin,
        submit(&lead, &path, 2, Uuid::new_v4()),
        paid("replace", "ultra"),
        200,
    )
    .await;
    assert_eq!(status(&app, &second).await["plan"], "ultra");
    let initial_admin = empty(&admin, lead.req("GET", "accounts"), 200).await;
    assert_eq!(initial_admin.value["items"][0]["plan"], "ultra");
    // Management state has independent versioning.
    assert_eq!(initial_admin.value["items"][0]["version"], 1);
    let result = json_req(&admin, submit(&lead, &path, 3, Uuid::new_v4()), end(), 200).await;
    assert_eq!(result.value["revision"], 4);
    assert_eq!(result.value["plan"], "free");
    assert!(result.value["ends_at"].is_null());
    assert_eq!(status(&app, &user).await["revision"], 4);
    assert_eq!(count(&data, "membership_changes"), 3);
    let audit = empty(&admin, lead.req("GET", "audit"), 200).await;
    let events = audit.value["items"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|item| item["action"] == "membership.change"
                && item["previous"] == "ultra"
                && item["current"] == "free"
                && item["reason"] == "review"
                && item["outcome"] == "ok")
    );
    assert!(!audit.value.to_string().contains("personal@example.invalid"));
}

#[tokio::test]
async fn operator_authority_preconditions_csrf_and_exact_dates() {
    let (data, app, admin, _service, lead) = setup(&[
        ("staff", "support"),
        ("audit", "auditor"),
        ("view", "observer"),
    ])
    .await;
    let (user, owner, path) = account(&app, "restricted@example.invalid").await;
    let key = Uuid::new_v4();
    let grant = paid("grant", "ultra");
    for name in ["staff", "audit", "view"] {
        let viewer = Operator::login(&admin, name).await;
        empty(&admin, viewer.req("GET", &path), 403)
            .await
            .error("forbidden");
        json_req(&admin, submit(&viewer, &path, 1, key), grant.clone(), 403)
            .await
            .error("forbidden");
    }
    empty(
        &admin,
        admin_req("GET", &path).header(header::COOKIE, &user.cookie),
        401,
    )
    .await
    .error("unauthorized");
    json_req(
        &admin,
        lead.req("PUT", &path)
            .header("Idempotency-Key", key.to_string()),
        grant.clone(),
        428,
    )
    .await
    .error("precondition_required");
    json_req(&admin, lead.change(&path, 1), grant.clone(), 400)
        .await
        .error("invalid_input");
    json_req(
        &admin,
        submit(&lead, &path, 1, key).header("Idempotency-Key", key.to_string()),
        grant.clone(),
        400,
    )
    .await
    .error("invalid_input");
    let mut missing = submit(&lead, &path, 1, key);
    missing.headers_mut().unwrap().remove("X-CSRF-Token");
    json_req(&admin, missing, grant.clone(), 403)
        .await
        .error("csrf_invalid");
    for (field, value) in [
        ("confirm", json!(false)),
        ("ends_at", json!(now() - 1)),
        ("ends_at", json!(now() + 367 * 86400)),
        ("ends_at", json!("never")),
        ("ends_at", Value::Null),
        ("reason", json!("unbounded text")),
        ("reason", json!({"review":null})),
        ("plan", json!("lifetime")),
        ("command", json!("renew")),
        ("extra", json!(true)),
    ] {
        let mut invalid = grant.clone();
        invalid[field] = value;
        json_req(&admin, submit(&lead, &path, 1, key), invalid, 400)
            .await
            .error("invalid_input");
    }
    lead.state(&admin, &owner, 1, true, 204).await;
    json_req(&admin, submit(&lead, &path, 1, key), grant.clone(), 409)
        .await
        .error("operation_conflict");
    lead.state(&admin, &owner, 2, false, 204).await;
    assert_eq!(count(&data, "membership_changes"), 0);
    json_req(&admin, submit(&lead, &path, 1, key), grant, 200).await;
    // A paid user has exactly the same operator boundary as a Free user.
    let fresh = json_req(
        &app,
        request("POST", "auth/login"),
        credentials("restricted@example.invalid"),
        200,
    )
    .await
    .browser();
    empty(
        &admin,
        admin_req("GET", &path).header(header::COOKIE, &fresh.cookie),
        401,
    )
    .await
    .error("unauthorized");
}

#[tokio::test]
async fn idempotency_binds_actor_command_revision_and_subject_without_reapplying_old_access() {
    let (data, app, admin, _service, lead) = setup(&[("second", "administrator")]).await;
    let second = Operator::login(&admin, "second").await;
    let (user, _, path) = account(&app, "first@example.invalid").await;
    let (_, _, other) = account(&app, "second@example.invalid").await;
    let key = Uuid::new_v4();
    let body = paid("grant", "pro");
    let apply = || json_req(&admin, submit(&lead, &path, 1, key), body.clone(), 200);
    let (first, retry) = tokio::join!(apply(), apply());
    assert_eq!(first.value, retry.value);
    assert_eq!(count(&data, "membership_changes"), 1);
    assert_eq!(status(&app, &user).await["revision"], 2);
    for (actor, target, revision) in [(&second, &path, 1), (&lead, &other, 1), (&lead, &path, 2)] {
        json_req(
            &admin,
            submit(actor, target, revision, key),
            body.clone(),
            409,
        )
        .await
        .error("operation_conflict");
    }
    for (field, value) in [
        ("plan", json!("ultra")),
        ("reason", json!("review")),
        ("ends_at", json!(now() + 9000)),
        ("command", json!("replace")),
    ] {
        let mut changed = body.clone();
        changed[field] = value;
        json_req(&admin, submit(&lead, &path, 1, key), changed, 409)
            .await
            .error("operation_conflict");
    }
    json_req(&admin, submit(&lead, &path, 2, Uuid::new_v4()), end(), 200).await;
    assert_eq!(apply().await.value, first.value);
    assert_eq!(status(&app, &user).await["plan"], "free");
    assert_eq!(count(&data, "membership_changes"), 2);
    assert_eq!(
        count(&data, "admin_events WHERE action='membership.replay'"),
        2
    );
    let db = data.db();
    for sql in [
        "DELETE FROM membership_changes",
        "UPDATE membership_changes SET reason='request'",
    ] {
        assert!(db.execute(sql, []).is_err());
    }
}

#[tokio::test]
async fn competing_commands_only_one_revision_can_succeed() {
    let (data, app, admin, _service, lead) = setup(&[]).await;
    let (_, _, path) = account(&app, "race@example.invalid").await;
    let send = |plan: &str| {
        let request = submit(&lead, &path, 1, Uuid::new_v4())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(paid("grant", plan).to_string()))
            .unwrap();
        admin.clone().oneshot(request)
    };
    let (left, right) = tokio::join!(send("pro"), send("ultra"));
    assert!(matches!(
        (
            left.unwrap().status().as_u16(),
            right.unwrap().status().as_u16()
        ),
        (200, 412) | (412, 200)
    ));
    assert_eq!(count(&data, "membership_changes"), 1);
    assert_eq!(
        count(
            &data,
            "admin_events WHERE action='membership.change' AND outcome='ok'"
        ),
        1
    );
    assert_eq!(
        count(
            &data,
            "admin_events WHERE action='membership.change' AND outcome='conflict'"
        ),
        1
    );
}

#[tokio::test]
async fn expiry_is_monotonic_and_late_grant_replay_cannot_resurrect_access() {
    let (data, app, admin, service, lead) = setup(&[]).await;
    let (user, owner, path) = account(&app, "expiry@example.invalid").await;
    let key = Uuid::new_v4();
    let body = paid("grant", "ultra");
    let original = json_req(&admin, submit(&lead, &path, 1, key), body.clone(), 200).await;
    // Simulate a jump over a deadline by restoring an older fixture clock.
    let db = data.db();
    let end = now() - 60;
    db.execute(
        "UPDATE accounts SET membership_started_at=?1-600,membership_ends_at=?1 WHERE id=?2",
        params![end, owner],
    )
    .unwrap();
    db.execute("UPDATE membership_clock SET observed_at=?", [end - 1])
        .unwrap();
    let expired = status(&app, &user).await;
    assert_eq!(expired["plan"], "free");
    assert_eq!(expired["revision"], 3);
    assert_eq!(expired["starts_at"], end);
    assert!(expired["ends_at"].is_null());
    assert_eq!(
        count(&data, "admin_events WHERE action='membership.expire'"),
        1
    );
    let future = now() + 50 * 86400;
    db.execute("UPDATE membership_clock SET observed_at=?", [future])
        .unwrap();
    json_req(
        &admin,
        submit(&lead, &path, 3, Uuid::new_v4()),
        paid("grant", "pro"),
        409,
    )
    .await
    .error("operation_conflict");
    let replay = json_req(&admin, submit(&lead, &path, 1, key), body, 200).await;
    assert_eq!(replay.value, original.value);
    drop((db, app, admin, service));
    let app = data.router();
    let result = status(&app, &user).await;
    assert_eq!(result["plan"], "free");
    assert_eq!(result["revision"], 3);
    assert!(result["period"].is_null());
    assert_eq!(
        count(&data, "admin_events WHERE action='membership.expire'"),
        1
    );
}

#[tokio::test]
async fn a_failed_audit_insert_rolls_back_the_membership_and_operation_key() {
    let (data, app, admin, _service, lead) = setup(&[]).await;
    let (user, _, path) = account(&app, "transaction@example.invalid").await;
    let key = Uuid::new_v4();
    let grant = paid("grant", "ultra");
    let db = data.db();
    db.execute_batch(
        "CREATE TRIGGER audit_failure BEFORE INSERT ON admin_events
        WHEN NEW.action='membership.change' BEGIN SELECT RAISE(ABORT,'test'); END;",
    )
    .unwrap();
    json_req(&admin, submit(&lead, &path, 1, key), grant.clone(), 503)
        .await
        .error("unavailable");
    assert_eq!(status(&app, &user).await["plan"], "free");
    assert_eq!(count(&data, "membership_changes"), 0);
    db.execute_batch("DROP TRIGGER audit_failure").unwrap();
    json_req(&admin, submit(&lead, &path, 1, key), grant, 200).await;
    assert_eq!(status(&app, &user).await["plan"], "ultra");
    assert_eq!(count(&data, "membership_changes"), 1);
}
