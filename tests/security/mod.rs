//! Session changes go through the real browser router and persistent storage.
use super::*;

const EMAIL: &str = "owner@example.invalid";
const LIST: &str = "account/logins";
const OTHERS: &str = "account/logins/revoke-others";
const CHANGE: &str = "account/password";
const SECRET: &str = "local test fixture only";

async fn logins(app: &Router, user: &Browser) -> Value {
    empty(app, user.request("GET", LIST), 200).await.value
}

async fn other(app: &Router) -> Browser {
    json_req(
        app,
        request("POST", "auth/login").header(
            header::USER_AGENT,
            "Mozilla/5.0 (Linux; Android 16; PRIVATE-MODEL) Chrome/1 Safari/1 EdgA/1",
        ),
        credentials(EMAIL),
        200,
    )
    .await
    .browser()
}

fn proof() -> Value {
    json!({"current_password":SECRET})
}

#[tokio::test]
async fn login_rows_are_public_labels_with_owner_scoped_revocation() {
    let data = Data::new();
    let app = data.router();
    let first = register(&app, EMAIL).await;
    let second = other(&app).await;
    let third = other(&app).await;
    let outsider = register(&app, "other@example.invalid").await;
    let actor = logins(&app, &first).await;
    assert_eq!(actor.as_object().unwrap().len(), 3);
    assert_eq!(actor["current"]["browser"], "other");
    assert_eq!(actor["others"].as_array().unwrap().len(), 2);
    assert_eq!(actor["next_cursor"], Value::Null);
    for item in actor["others"].as_array().unwrap() {
        assert_eq!(item.as_object().unwrap().len(), 5);
        assert_eq!(item["browser"], "edge");
        assert_eq!(item["platform"], "android");
        assert_eq!(
            item["expires_at"].as_i64().unwrap() - item["issued_at"].as_i64().unwrap(),
            86400
        );
        assert_eq!(
            Uuid::parse_str(item["id"].as_str().unwrap())
                .unwrap()
                .get_version_num(),
            4
        );
        assert_ne!(item["id"], actor["current"]["id"]);
    }
    for sensitive in [
        "token",
        "password",
        "PRIVATE-MODEL",
        "email",
        &first.csrf,
        &second.csrf,
        &third.csrf,
    ] {
        assert!(!actor.to_string().contains(sensitive));
    }
    assert!(
        logins(&app, &outsider).await["others"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let victim = logins(&app, &second).await["current"].clone();
    assert!(actor["others"].as_array().unwrap().contains(&victim));
    let path = format!("{LIST}/{}", victim["id"].as_str().unwrap());
    empty(&app, outsider.request("DELETE", &path), 404)
        .await
        .error("not_found");
    empty(&app, second.request("DELETE", &path), 409)
        .await
        .error("operation_conflict");
    empty(
        &app,
        request("DELETE", &path).header(header::COOKIE, &first.cookie),
        403,
    )
    .await
    .error("csrf_invalid");
    send(
        &app,
        first.request("DELETE", &path),
        vec![0; 16 * 1024 + 1],
        413,
    )
    .await
    .error("payload_too_large");
    send(&app, first.request("DELETE", &path), "{}", 400)
        .await
        .error("invalid_input");
    empty(&app, first.request("DELETE", &path), 204).await;
    empty(&app, first.request("DELETE", &path), 404)
        .await
        .error("not_found");
    empty(&app, second.request("GET", LIST), 401)
        .await
        .error("unauthorized");
    assert_eq!(
        logins(&app, &first).await["others"],
        json!([logins(&app, &third).await["current"]])
    );
    drop(app);
    let app = data.router();
    assert_eq!(logins(&app, &first).await["current"], actor["current"]);
    empty(&app, second.request("GET", "auth/me"), 401).await;
    empty(&app, third.request("POST", "auth/logout"), 204).await;
    assert_eq!(logins(&app, &first).await["others"], json!([]));
    assert_eq!(
        data.db()
            .query_row("SELECT count(*) FROM browser_login_details", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn pagination_preserves_time_and_id_order_and_rejects_stale_or_foreign_cursors() {
    let data = Data::new();
    let app = data.router();
    let first = register(&app, EMAIL).await;
    let outsider = register(&app, "elsewhere@example.invalid").await;
    let current = logins(&app, &first).await["current"].clone();
    let stamp = current["issued_at"].as_i64().unwrap();
    let mut db = data.db();
    let tx = db.transaction().unwrap();
    let mut expected = Vec::new();
    for index in 1..=55 {
        let time = match index {
            54 => stamp + 3600,
            55 => stamp - 90000,
            _ => stamp - (index % 3) * 60,
        };
        let hash = [index as u8; 32];
        let id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO browser_sessions SELECT ?1,id,?2,?2+86400 FROM accounts WHERE email=?3",
            params![hash, time, EMAIL],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO browser_login_details VALUES(?1,?2,'firefox','linux')",
            params![hash, id],
        )
        .unwrap();
        if index < 54 {
            expected.push((-time, id));
        }
    }
    tx.commit().unwrap();
    expected.sort();
    let mut path = LIST.to_owned();
    let mut ids = Vec::new();
    let mut used = Vec::new();
    for length in [25, 25, 3] {
        let page = empty(&app, first.request("GET", &path), 200).await.value;
        assert_eq!(page["current"], current);
        let rows = page["others"].as_array().unwrap();
        assert_eq!(rows.len(), length);
        ids.extend(rows.iter().map(|v| v["id"].as_str().unwrap().to_string()));
        if length == 25 {
            let cursor = page["next_cursor"].as_str().unwrap().to_owned();
            assert_eq!(&cursor, ids.last().unwrap());
            path = format!("{LIST}?after={cursor}");
            used.push(cursor);
        } else {
            assert_eq!(page["next_cursor"], Value::Null);
        }
    }
    assert_eq!(
        ids,
        expected.into_iter().map(|(_, id)| id).collect::<Vec<_>>()
    );
    let after = format!("{LIST}?after={}", used[0]);
    empty(&app, outsider.request("GET", &after), 412)
        .await
        .error("version_conflict");
    empty(
        &app,
        first.request("DELETE", &format!("{LIST}/{}", used[0])),
        204,
    )
    .await;
    empty(&app, first.request("GET", &after), 412)
        .await
        .error("version_conflict");
    for bad in [
        "?after=x",
        "?after=",
        "?limit=999",
        "?owner_id=abc",
        "?after=a&after=b",
    ] {
        empty(&app, first.request("GET", &format!("{LIST}{bad}")), 400)
            .await
            .error("invalid_input");
    }
}

#[tokio::test]
async fn ending_all_other_logins_checks_the_password_and_keeps_the_callers_browser() {
    let data = Data::new();
    let app = data.router();
    let actor = register(&app, EMAIL).await;
    let old = other(&app).await;
    let also = other(&app).await;
    let stranger = register(&app, "elsewhere@example.invalid").await;
    let current = logins(&app, &actor).await["current"].clone();
    json_req(
        &app,
        actor.request("POST", OTHERS),
        json!({"current_password":"wrong test fixture value"}),
        403,
    )
    .await
    .error("current_password_invalid");
    json_req(
        &app,
        actor.request("POST", OTHERS),
        json!({"current_password":SECRET,"owner_id":1}),
        400,
    )
    .await
    .error("invalid_input");
    empty(&app, old.request("GET", "auth/me"), 200).await;
    let ok = json_req(&app, actor.request("POST", OTHERS), proof(), 204).await;
    assert!(!ok.headers.contains_key(header::SET_COOKIE));
    for retired in [old, also] {
        empty(&app, retired.request("GET", "auth/me"), 401).await;
    }
    empty(&app, stranger.request("GET", "auth/me"), 200).await;
    assert_eq!(
        logins(&app, &actor).await,
        json!({"current":current,"others":[],"next_cursor":null})
    );
    // Future logins are allowed. This operation does not rotate a password.
    let new = other(&app).await;
    empty(&app, new.request("GET", "auth/me"), 200).await;
}

#[tokio::test]
async fn password_rotation_signs_out_every_browser_but_preserves_ownership_and_inventory() {
    let data = Data::new();
    let app = data.router();
    let actor = register(&app, EMAIL).await;
    let old = other(&app).await;
    let stranger = register(&app, "elsewhere@example.invalid").await;
    let asset = json_req(&app, actor.request("POST", "identities"), identity(), 201)
        .await
        .value;
    let saved = empty(&app, actor.request("GET", "auth/me"), 200)
        .await
        .value;
    let next = " 新的口令🔑 ".repeat(3);
    for invalid in ["short".to_owned(), SECRET.to_owned(), "🔑".repeat(33)] {
        json_req(
            &app,
            actor.request("PUT", CHANGE),
            json!({"current_password":SECRET,"new_password":invalid}),
            400,
        )
        .await
        .error("invalid_input");
    }
    json_req(
        &app,
        actor.request("PUT", CHANGE),
        json!({"current_password":"incorrect test value","new_password":next}),
        403,
    )
    .await
    .error("current_password_invalid");
    let change = json!({"current_password":SECRET,"new_password":next});
    json_req(
        &app,
        request("PUT", CHANGE).header(header::COOKIE, &actor.cookie),
        change.clone(),
        403,
    )
    .await
    .error("csrf_invalid");
    assert_eq!(
        logins(&app, &actor).await["others"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let success = json_req(&app, actor.request("PUT", CHANGE), change, 204).await;
    assert!(
        success.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    for retired in [&actor, &old] {
        empty(&app, retired.request("GET", "auth/me"), 401).await;
    }
    drop(app);
    let app = data.router();
    empty(&app, stranger.request("GET", "auth/me"), 200).await;
    empty(&app, actor.request("GET", "auth/me"), 401).await;
    json_req(&app, request("POST", "auth/login"), credentials(EMAIL), 401)
        .await
        .error("invalid_credentials");
    json_req(
        &app,
        request("POST", "auth/login"),
        json!({"email":EMAIL,"password":next.trim()}),
        401,
    )
    .await
    .error("invalid_credentials");
    let replacement = json_req(
        &app,
        request("POST", "auth/login"),
        json!({"email":EMAIL,"password":next}),
        200,
    )
    .await;
    assert_eq!(replacement.value["user"], saved["user"]);
    assert_ne!(replacement.value["csrf_token"], saved["csrf_token"]);
    let browser = replacement.browser();
    assert_eq!(
        empty(&app, browser.request("GET", "identities"), 200)
            .await
            .value["items"],
        json!([asset])
    );
    assert_eq!(logins(&app, &browser).await["others"], json!([]));
}

#[tokio::test]
async fn security_writes_share_a_private_account_window_and_reject_ambiguous_inputs() {
    let data = Data::new();
    let app = data.router();
    let actor = register(&app, EMAIL).await;
    for raw in [
        r#"["local test fixture only"]"#,
        r#"{"current_password":"one","current_password":"local test fixture only"}"#,
        r#"{"current_password": "local test fixture only", "new_password":null}"#,
    ] {
        send(
            &app,
            actor
                .request("POST", OTHERS)
                .header(header::CONTENT_TYPE, "application/json"),
            raw,
            400,
        )
        .await
        .error("invalid_input");
    }
    let fresh = other(&app).await;
    for _ in 0..5 {
        json_req(
            &app,
            actor.request("POST", OTHERS),
            json!({"current_password":"wrong test fixture value"}),
            403,
        )
        .await
        .error("current_password_invalid");
    }
    for (verb, path, body) in [
        ("POST", OTHERS, proof()),
        (
            "PUT",
            CHANGE,
            json!({"current_password":SECRET,"new_password":"replacement fixture only"}),
        ),
    ] {
        let reply = json_req(&app, actor.request(verb, path), body, 429).await;
        reply.error("rate_limited");
        assert_eq!(reply.headers[header::RETRY_AFTER], "60");
    }
    json_req(&app, fresh.request("POST", OTHERS), proof(), 429)
        .await
        .error("rate_limited");
    // The public login window is independent of these attempts.
    let third = other(&app).await;
    empty(&app, fresh.request("GET", "auth/me"), 200).await;
    drop(app);
    let app = data.router();
    json_req(&app, actor.request("POST", OTHERS), proof(), 429).await;
    data.db()
        .execute("UPDATE auth_attempts SET started_at=1", [])
        .unwrap();
    json_req(&app, actor.request("POST", OTHERS), proof(), 204).await;
    empty(&app, third.request("GET", "auth/me"), 401).await;
}

#[tokio::test]
async fn the_first_expired_request_retires_the_row_even_when_unauthorized() {
    let data = Data::new();
    let app = data.router();
    let actor = register(&app, EMAIL).await;
    data.db()
        .execute(
            "UPDATE browser_sessions SET issued_at=unixepoch()-86401, expires_at=unixepoch()-1",
            [],
        )
        .unwrap();
    empty(&app, actor.request("GET", "auth/me"), 401)
        .await
        .error("unauthorized");
    // No successful login, timer or other request between expiry and the check.
    let left: i64 = data
        .db()
        .query_row("SELECT COUNT(*) FROM browser_sessions", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(left, 0);
    drop(app);
    let app = data.router();
    empty(&app, actor.request("GET", "auth/me"), 401).await;
}

#[tokio::test]
async fn a_full_public_login_window_does_not_prevent_the_authenticated_owner_from_responding() {
    let data = Data::new();
    let app = data.router();
    let owner = register(&app, EMAIL).await;
    let second = other(&app).await;
    // Directly model a full public window in a private fixture.
    data.db()
        .execute("UPDATE auth_attempts SET attempts=240", [])
        .unwrap();
    json_req(&app, request("POST", "auth/login"), credentials(EMAIL), 429)
        .await
        .error("rate_limited");
    json_req(&app, owner.request("POST", OTHERS), proof(), 204).await;
    empty(&app, second.request("GET", "auth/me"), 401).await;
    json_req(
        &app,
        owner.request("PUT", CHANGE),
        json!({"current_password":SECRET,"new_password":"another synthetic fixture"}),
        204,
    )
    .await;
    empty(&app, owner.request("GET", "auth/me"), 401).await;
}

#[tokio::test]
async fn a_browser_clock_regression_survives_restart_and_does_not_mint_late_logins() {
    let data = Data::new();
    let app = data.router();
    let old = register(&app, EMAIL).await;
    let current = other(&app).await;
    let label = logins(&app, &old).await["current"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let db = data.db();
    db.execute(
        "UPDATE browser_sessions SET issued_at=unixepoch()-86100,expires_at=unixepoch()+300
                WHERE token_hash=(SELECT token_hash FROM browser_login_details WHERE public_id=?)",
        [label],
    )
    .unwrap();
    // Prior durable observation is 10 min beyond the actual test wall clock.
    db.execute("UPDATE browser_clock SET observed_at=unixepoch()+600", [])
        .unwrap();
    assert_eq!(logins(&app, &current).await["others"], json!([]));
    empty(&app, old.request("GET", "auth/me"), 401).await;
    drop(app);
    let app = data.router();
    empty(&app, old.request("GET", "auth/me"), 401).await;
    empty(&app, current.request("GET", "auth/me"), 200).await;
    json_req(&app, request("POST", "auth/login"), credentials(EMAIL), 503)
        .await
        .error("unavailable");
    assert_eq!(logins(&app, &current).await["others"], json!([]));
    db.execute(
        "UPDATE browser_sessions SET issued_at=unixepoch()+60,expires_at=unixepoch()+86460",
        [],
    )
    .unwrap();
    empty(&app, current.request("GET", "auth/me"), 401).await;
}
