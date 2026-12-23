//! HTTP contract for personal, single-line, non-executing text.
use super::*;

const PATH: &str = "snippets";

fn draft(name: &str, command: &str) -> Value {
    json!({"name":name,"command":command})
}

#[tokio::test]
async fn text_round_trips_without_expansion_and_never_crosses_owners() {
    let dir = Data::new();
    let app = dir.router();
    let alice = register(&app, "reader@example.invalid").await;
    let bob = register(&app, "writer@example.invalid").await;
    let text = "  第七网络  'alpha'  $label  ";
    let input = draft("   工作记录  ", text);
    empty(&app, request("GET", PATH), 401)
        .await
        .error("unauthorized");
    json_req(
        &app,
        request("POST", PATH).header(header::COOKIE, &alice.cookie),
        input.clone(),
        403,
    )
    .await
    .error("csrf_invalid");
    let created = json_req(&app, alice.request("POST", PATH), input.clone(), 201).await;
    let id = created.value["id"].as_str().unwrap();
    let path = format!("{PATH}/{id}");
    assert_eq!(created.headers[header::ETAG], "\"1\"");
    assert_eq!(
        created.value,
        json!({"id":id,"name":"工作记录","command":text,"version":1})
    );
    let own = empty(&app, alice.request("GET", &path), 200).await;
    assert_eq!(own.value, created.value);
    assert_eq!(
        empty(&app, bob.request("GET", PATH), 200).await.value,
        json!({"items":[],"next_cursor":null})
    );
    empty(&app, bob.request("GET", &path), 404)
        .await
        .error("not_found");
    json_req(&app, bob.change("PUT", &path, 1), input, 404)
        .await
        .error("not_found");
    empty(&app, bob.change("DELETE", &path, 1), 404)
        .await
        .error("not_found");
    empty(&app, alice.request("POST", &format!("{path}/execute")), 404)
        .await
        .error("not_found");
    drop(app);
    let app = dir.router();
    let reopened = empty(&app, alice.request("GET", &path), 200).await;
    assert_eq!(reopened.value, created.value);
    empty(&app, alice.request("POST", "auth/logout"), 204).await;
    empty(&app, alice.request("GET", &path), 401)
        .await
        .error("unauthorized");
}

#[tokio::test]
async fn rejects_ambiguous_or_hidden_text_before_trimming() {
    let dir = Data::new();
    let app = dir.router();
    let owner = register(&app, "format@example.invalid").await;
    for marker in [
        '\0',
        '\t',
        '\n',
        '\r',
        '\u{1b}',
        '\u{7f}',
        '\u{85}',
        '\u{ad}',
        '\u{34f}',
        '\u{61c}',
        '\u{200b}',
        '\u{200d}',
        '\u{200e}',
        '\u{2028}',
        '\u{2029}',
        '\u{202e}',
        '\u{2060}',
        '\u{2066}',
        '\u{2069}',
        '\u{fe0f}',
        '\u{feff}',
        '\u{e0001}',
    ] {
        let text = format!("{marker}value");
        for invalid in [draft("Title", &text), draft(&text, "Text")] {
            json_req(&app, owner.request("POST", PATH), invalid, 400)
                .await
                .error("invalid_input");
        }
    }
    for invalid in [
        draft("", "Text"),
        draft("Name", "   "),
        draft("Name", ""),
        draft(&"字".repeat(81), "Text"),
        draft("Name", &("字".repeat(682) + "123")),
        json!({"name":"Name","command":"Text","execute":true}),
        json!({"name":"Name","command":null}),
        json!(["Name", "Text"]),
    ] {
        json_req(&app, owner.request("POST", PATH), invalid, 400)
            .await
            .error("invalid_input");
    }
    send(
        &app,
        owner
            .request("POST", PATH)
            .header(header::CONTENT_TYPE, "application/json"),
        r#"{"name":"Name","command":"Text","\u0063ommand":"other"}"#,
        400,
    )
    .await
    .error("invalid_input");
    let valid = draft(&"字".repeat(80), &("字".repeat(682) + "12"));
    let item = json_req(&app, owner.request("POST", PATH), valid.clone(), 201).await;
    assert_eq!(valid["command"], item.value["command"]);
    let list = empty(&app, owner.request("GET", PATH), 200).await;
    assert_eq!(list.value["items"], json!([item.value]));
}

async fn submit(app: Router, req: Builder, text: &str) -> u16 {
    let req = req
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(draft("Sample", text).to_string()))
        .unwrap();
    app.oneshot(req).await.unwrap().status().as_u16()
}

#[tokio::test]
async fn competing_editors_require_the_current_revision() {
    let dir = Data::new();
    let app = dir.router();
    let owner = register(&app, "edits@example.invalid").await;
    let first = json_req(
        &app,
        owner.request("POST", PATH),
        draft("First", "One"),
        201,
    )
    .await;
    let path = format!("{PATH}/{}", first.value["id"].as_str().unwrap());
    json_req(
        &app,
        owner.request("PUT", &path),
        draft("Other", "Two"),
        428,
    )
    .await
    .error("precondition_required");
    let (a, b) = tokio::join!(
        submit(app.clone(), owner.change("PUT", &path, 1), "Alpha"),
        submit(app.clone(), owner.change("PUT", &path, 1), "Beta")
    );
    assert!(matches!((a, b), (200, 412) | (412, 200)));
    let item = empty(&app, owner.request("GET", &path), 200).await;
    assert_eq!(item.headers[header::ETAG], "\"2\"");
    assert_eq!(
        item.value["command"],
        if a == 200 { "Alpha" } else { "Beta" }
    );
    empty(&app, owner.change("DELETE", &path, 1), 412)
        .await
        .error("version_conflict");
    empty(&app, owner.change("DELETE", &path, 2), 204).await;
    empty(&app, owner.request("GET", &path), 404)
        .await
        .error("not_found");
}

#[tokio::test]
async fn per_owner_limit_is_atomic_and_all_records_remain_pageable() {
    let dir = Data::new();
    let app = dir.router();
    let owner = register(&app, "many@example.invalid").await;
    let other = register(&app, "another@example.invalid").await;
    let me = empty(&app, owner.request("GET", "auth/me"), 200).await;
    let owner_id = me.value["user"]["id"].as_str().unwrap();
    {
        let mut db = dir.db();
        let tx = db.transaction().unwrap();
        for _ in 0..499 {
            tx.execute(
                "INSERT INTO snippets(owner_id,id,name,command) VALUES (?,?,'Sample','Page')",
                params![owner_id, Uuid::new_v4().to_string()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let (left, right) = tokio::join!(
        submit(app.clone(), owner.request("POST", PATH), "First"),
        submit(app.clone(), owner.request("POST", PATH), "Second")
    );
    assert!(matches!((left, right), (201, 409) | (409, 201)));
    let entry = draft("Record", "Another");
    json_req(&app, owner.request("POST", PATH), entry.clone(), 409)
        .await
        .error("snippet_limit");
    json_req(
        &app,
        other.request("POST", PATH),
        draft("Other", "Private"),
        201,
    )
    .await;
    let mut ids = Vec::new();
    let mut page = PATH.to_owned();
    for i in 0..5 {
        let data = empty(&app, owner.request("GET", &page), 200).await.value;
        let items = data["items"].as_array().unwrap();
        assert_eq!(items.len(), 100);
        for row in items {
            assert_ne!(row["command"], "Private");
            ids.push(row["id"].as_str().unwrap().to_owned());
        }
        if i < 4 {
            let cursor = data["next_cursor"].as_str().unwrap();
            assert_eq!(Some(cursor), ids.last().map(String::as_str));
            page = format!("{PATH}?after={cursor}");
        } else {
            assert_eq!(data["next_cursor"], Value::Null)
        }
    }
    assert!(ids.windows(2).all(|v| v[0] < v[1]));
    let path = format!("{PATH}/{}", ids[0]);
    json_req(&app, owner.change("PUT", &path, 1), entry.clone(), 200).await;
    empty(&app, owner.change("DELETE", &path, 2), 204).await;
    json_req(&app, owner.request("POST", PATH), entry, 201).await;
}
