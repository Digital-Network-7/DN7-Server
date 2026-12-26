use super::{
    protection::{Lab, otp},
    *,
};
use std::time::Duration;
use tokio::{
    net::UnixStream,
    time::{sleep, timeout},
};

const SEARCH: &str = "mail/search";

#[tokio::test(flavor = "current_thread")]
async fn local_mail_survives_descriptor_pressure() {
    if !transport::limited_child("enrollment::mail::local_mail_survives_descriptor_pressure") {
        return;
    }
    let lab = Lab::new().await;
    let path = lab.root.0.join("inbound.sock");
    let pending = std::os::unix::net::UnixStream::connect(path).unwrap();
    transport::exhaust_descriptors().await;
    drop(pending);
    assert_eq!(ingress(&lab, json!({})).await["status"], "invalid");
}

async fn active(lab: &Lab, b: &Browser) -> Value {
    timeout(Duration::from_secs(6), async {
        loop {
            let view = empty(&lab.app, b.request("GET", "mail"), 200).await.value;
            if view["state"] == "active" {
                return view;
            }
            assert_eq!(view["state"], "provisioning");
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap()
}
async fn ingress(lab: &Lab, data: Value) -> Value {
    timeout(Duration::from_secs(5), async {
        let mut stream = UnixStream::connect(lab.root.0.join("inbound.sock"))
            .await
            .unwrap();
        stream
            .write_all(&serde_json::to_vec(&data).unwrap())
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut body = vec![];
        stream.read_to_end(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    })
    .await
    .unwrap()
}
fn receipt(id: &str, name: &str) -> Value {
    json!({"operation":"resolve","delivery_id":id,"recipient":format!("{name}@dn7.cn")})
}
fn delivery(id: &str, lease: &Value) -> Value {
    json!({"operation":"deliver","delivery_id":id,"lease":lease,
      "message":{"sender":"alerts@example.invalid","subject":"Node · 容量预警",
        "text":"<img src=x> This is plain text, not active HTML.",
        "attachments":[{"filename":"report.log","base64":"cXVhcmFudGluZQ=="}]}})
}
async fn send_message(lab: &Lab, name: &str) -> (String, Value) {
    let id = Uuid::new_v4().to_string();
    let grant = ingress(lab, receipt(&id, name)).await;
    assert_eq!(grant["status"], "ready");
    let payload = delivery(&id, &grant["lease"]);
    let reply = ingress(lab, payload.clone()).await;
    assert_eq!(reply["status"], "stored");
    (id, payload)
}

#[tokio::test]
async fn literal_mail_search_handles_greek_word_boundaries_in_existing_and_new_index_rows() {
    let mut lab = Lab::new().await;
    let alice = lab.register("alice").await;
    lab.activate(&alice).await;
    active(&lab, &alice).await;
    for subject in ["ΚΟΣΜΟΣ", "κόσμος ΚΟςΜΟς"] {
        let id = Uuid::new_v4().to_string();
        let lease = ingress(&lab, receipt(&id, "alice")).await;
        let mut payload = delivery(&id, &lease["lease"]);
        payload["message"]["subject"] = json!(subject);
        assert_eq!(ingress(&lab, payload).await["status"], "stored");
        let index: String = lab
            .db
            .db()
            .query_row(
                "SELECT indexed_text FROM mail_items WHERE id = ?",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            index,
            format!("alerts@example.invalid\n{}", subject.to_lowercase())
        );
    }
    // Word-final sigma in the needle can be nonfinal in the subject, and
    // vice versa. Keep literal matching, punctuation and diacritics intact.
    for (needle, count) in [
        ("ΚΟΣ", 2),
        ("κοσ", 2),
        ("κος", 2),
        ("ΣΜΟΣ", 2),
        ("ΣΜΟσ", 2),
        ("κόΣ", 1),
        ("κο%", 0),
        ("Σ_", 0),
        ("s", 2),
    ] {
        let result = json_req(
            &lab.app,
            alice.request("POST", SEARCH),
            json!({"folder":"inbox", "query":needle}),
            200,
        )
        .await
        .value;
        assert_eq!(result["items"].as_array().unwrap().len(), count, "{needle}");
    }
}

#[tokio::test]
async fn private_inbox_revalidates_permissions_and_supports_search_flags_and_restore() {
    let mut lab = Lab::new().await;
    let alice = lab.register("alice").await;
    empty(&lab.app, alice.request("GET", "mail"), 403)
        .await
        .error("inbox_locked");
    assert_eq!(
        ingress(&lab, receipt(&Uuid::new_v4().to_string(), "alice")).await["status"],
        "unknown"
    );
    lab.activate(&alice).await;
    let first = active(&lab, &alice).await;
    assert_eq!(first["quota_bytes"], 100000000);
    assert_eq!(first["unread"], 0);
    let locked = lab.login("alice").await;
    empty(&lab.app, locked.request("GET", "mail"), 403).await;
    let bob = lab.register("bob").await;
    lab.activate(&bob).await;
    active(&lab, &bob).await;
    let (id, mut payload) = send_message(&lab, "alice").await;
    let path = format!("mail/messages/{id}");
    assert_eq!(ingress(&lab, payload.clone()).await["status"], "stored");
    payload["message"]["text"] = json!("a different payload");
    assert_eq!(ingress(&lab, payload).await["status"], "conflict");
    assert_eq!(
        ingress(&lab, receipt(&id, "bob")).await["status"],
        "conflict"
    );
    let view = active(&lab, &alice).await;
    assert_eq!(view["unread"], 1);
    assert!(view["used_bytes"].as_i64().unwrap() > 10);
    let detail = empty(&lab.app, alice.request("GET", &path), 200)
        .await
        .value;
    assert!(detail["text"].as_str().unwrap().starts_with("<img"));
    assert_eq!(
        detail["attachments"],
        json!([{"filename":"report.log","size":10,"state":"quarantined"}])
    );
    assert_eq!(detail["message"]["revision"], 1);
    let arrived = detail["message"]["arrived_at"].as_i64().unwrap();
    let star = json!({"action":"star","value":true});
    for (other, status) in [(&bob, 404), (&locked, 403)] {
        empty(&lab.app, other.request("GET", &path), status).await;
        json_req(
            &lab.app,
            other.change("PUT", &path, 1),
            star.clone(),
            status,
        )
        .await;
    }
    let mine = json_req(
        &lab.app,
        bob.request("POST", SEARCH),
        json!({"folder":"inbox"}),
        200,
    )
    .await
    .value;
    assert_eq!(mine["items"], json!([]));
    for (query, expected) in [
        (json!({"folder":"inbox","query":"node","since":arrived}), 1),
        (json!({"folder":"inbox","query":"容量"}), 1),
        (json!({"folder":"all","query":"ALERTS@"}), 1),
        (json!({"folder":"unread"}), 1),
        (json!({"folder":"all","until":arrived}), 0),
        (json!({"folder":"inbox","query":"%"}), 0),
        (json!({"folder":"starred"}), 0),
    ] {
        let result = json_req(&lab.app, alice.request("POST", SEARCH), query, 200)
            .await
            .value;
        assert_eq!(result["items"].as_array().unwrap().len(), expected);
        assert!(!result.to_string().contains("<img"));
    }
    for (idx, op) in [
        star.clone(),
        json!({"action":"read","value":true}),
        json!({"action":"read","value":false}),
        json!({"action":"spam"}),
        json!({"action":"inbox"}),
        json!({"action":"archive"}),
        json!({"action":"trash"}),
        json!({"action":"restore"}),
    ]
    .into_iter()
    .enumerate()
    {
        let updated = json_req(
            &lab.app,
            alice.change("PUT", &path, idx as u64 + 1),
            op,
            200,
        )
        .await
        .value;
        assert_eq!(updated["revision"], idx + 2);
        assert_eq!(updated["starred"], true);
    }
    json_req(&lab.app, alice.change("PUT", &path, 1), star, 412).await;
    let end = empty(&lab.app, alice.request("GET", &path), 200)
        .await
        .value;
    assert_eq!(end["message"]["folder"], "archive");
    assert_eq!(end["message"]["read"], false);
    assert_eq!(active(&lab, &alice).await["unread"], 0);
    let db = lab.db.db();
    for (table, needle) in [
        ("mail_text", b"<img".as_slice()),
        ("mail_quarantine", b"quarantine".as_slice()),
    ] {
        let sealed: Vec<u8> = db
            .query_row(&format!("SELECT sealed FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert!(!sealed.windows(needle.len()).any(|v| v == needle));
    }
    db.execute("UPDATE mail_unlocks SET verified_at=verified_at-600", [])
        .unwrap();
    empty(&lab.app, alice.request("GET", &path), 403)
        .await
        .error("inbox_locked");
}

#[tokio::test]
async fn pending_deliveries_cannot_follow_a_renamed_or_reassigned_address() {
    let mut lab = Lab::new().await;
    let first = lab.register("reuse").await;
    lab.activate(&first).await;
    active(&lab, &first).await;
    let (past, _) = send_message(&lab, "reuse").await;
    let id = Uuid::new_v4().to_string();
    let grant = ingress(&lab, receipt(&id, "reuse")).await;
    let in_flight = delivery(&id, &grant["lease"]);
    let update =
        json!({"current_password":PASSWORD,"change":{"action":"rename","name":"different"}});
    json_req(
        &lab.app,
        first.change("PUT", "account/name", 1),
        update,
        200,
    )
    .await;
    assert_eq!(active(&lab, &first).await["address"], "different@dn7.cn");
    assert_eq!(ingress(&lab, in_flight.clone()).await["status"], "changed");
    lab.db
        .db()
        .execute("UPDATE address_claims SET expires_at=1 WHERE active=0", [])
        .unwrap();
    let mut reg = registration("reuse");
    reg["auxiliary_email"] = json!("fresh@example.invalid");
    let claim = verified(&lab.app, &mut lab.mail, reg).await;
    json_req(&lab.app, request("POST", FINISH), claim, 201).await;
    let other = lab.login("reuse").await;
    lab.activate(&other).await;
    active(&lab, &other).await;
    assert_eq!(
        ingress(&lab, receipt(&id, "reuse")).await["status"],
        "changed"
    );
    assert_eq!(ingress(&lab, in_flight).await["status"], "changed");
    let (fresh, _) = send_message(&lab, "reuse").await;
    for (message, owner, foreign) in [(&past, &first, &other), (&fresh, &other, &first)] {
        let path = format!("mail/messages/{message}");
        empty(&lab.app, owner.request("GET", &path), 200).await;
        empty(&lab.app, foreign.request("GET", &path), 404).await;
    }
}

#[tokio::test]
async fn fragmented_plain_text_quota_and_expiry_are_transactional() {
    let mut lab = Lab::new().await;
    let owner = lab.register("large").await;
    lab.activate(&owner).await;
    active(&lab, &owner).await;
    let id = Uuid::new_v4().to_string();
    let grant = ingress(&lab, receipt(&id, "large")).await;
    let mut body = delivery(&id, &grant["lease"]);
    body["message"]["attachments"][0]["filename"] = json!("../unsafe");
    assert_eq!(ingress(&lab, body.clone()).await["status"], "invalid");
    body["message"]["attachments"] = json!([]);
    body["message"]["text"] = json!("a".repeat(65535) + "你好");
    let db = lab.db.db();
    db.execute("UPDATE mail_receipts SET issued_at=1,expires_at=2", [])
        .unwrap();
    assert_eq!(ingress(&lab, body.clone()).await["status"], "expired");
    let renewed = ingress(&lab, receipt(&id, "large")).await;
    body["lease"] = renewed["lease"].clone();
    db.execute("UPDATE mailboxes SET stored_bytes=99999980", [])
        .unwrap();
    assert_eq!(ingress(&lab, body.clone()).await["status"], "full");
    assert_eq!(
        db.query_row("SELECT count(*) FROM mail_items", [], |r| r.get::<_, u8>(0))
            .unwrap(),
        0
    );
    db.execute("UPDATE mailboxes SET stored_bytes=0", [])
        .unwrap();
    assert_eq!(ingress(&lab, body).await["status"], "stored");
    let path = format!("mail/messages/{id}");
    let detail = empty(&lab.app, owner.request("GET", &path), 200)
        .await
        .value;
    assert_eq!(detail["text"].as_str().unwrap().len(), 65535);
    assert_eq!(detail["parts"], 2);
    let part = json_req(
        &lab.app,
        owner.request("POST", &format!("{path}/text")),
        json!({"part":1,"revision":1}),
        200,
    )
    .await;
    assert_eq!(part.value["text"], "你好");
}

#[tokio::test]
async fn deletion_is_versioned_session_bound_and_reconciled_without_a_second_delete() {
    let mut lab = Lab::new().await;
    let b = lab.register("retained").await;
    let seed = lab.activate(&b).await;
    active(&lab, &b).await;
    let (id, _) = send_message(&lab, "retained").await;
    let path = format!("mail/messages/{id}");
    json_req(
        &lab.app,
        b.change("PUT", &path, 1),
        json!({"action":"trash"}),
        200,
    )
    .await;
    let op = Uuid::new_v4().to_string();
    let approval = json!({"operation_id":op,"current_password":PASSWORD,"code":otp(&seed,30)});
    let prepare = format!("{path}/removal");
    let decision = format!("mail/removals/{op}");
    let result = json_req(&lab.app, b.change("POST", &prepare, 2), approval, 200).await;
    assert_eq!(result.value["state"], "prepared");
    empty(&lab.app, b.request("GET", &path), 200).await;
    let body = json!({"message_id":id});
    json_req(&lab.app, b.change("POST", &decision, 1), body.clone(), 412).await;
    for _ in 0..2 {
        let reply = json_req(&lab.app, b.change("POST", &decision, 2), body.clone(), 200).await;
        assert_eq!(reply.value["state"], "committed");
    }
    assert_eq!(
        empty(&lab.app, b.request("GET", &decision), 200)
            .await
            .value["state"],
        "committed"
    );
    empty(&lab.app, b.request("GET", &path), 404).await;
    assert_eq!(
        lab.db
            .db()
            .query_row("SELECT count(*) FROM mail_text", [], |r| r.get::<_, u8>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn revocation_before_commit_fences_deletion_and_pause_requires_a_new_lease() {
    let mut lab = Lab::new().await;
    let b = lab.register("fenced").await;
    let seed = lab.activate(&b).await;
    active(&lab, &b).await;
    let id = Uuid::new_v4().to_string();
    let lease = ingress(&lab, receipt(&id, "fenced")).await;
    lab.db
        .db()
        .execute_batch("UPDATE accounts SET suspended=1; UPDATE accounts SET suspended=0;")
        .unwrap();
    assert_eq!(
        ingress(&lab, delivery(&id, &lease["lease"])).await["status"],
        "expired"
    );
    empty(&lab.app, b.request("GET", "mail"), 403).await;
    let b = lab.login("fenced").await;
    lab.db
        .db()
        .execute("UPDATE account_factors SET last_step=0", [])
        .unwrap();
    json_req(
        &lab.app,
        b.request("POST", "account/protection/unlock"),
        json!({"code":otp(&seed,0)}),
        204,
    )
    .await;
    let new = ingress(&lab, receipt(&id, "fenced")).await;
    assert_eq!(
        ingress(&lab, delivery(&id, &new["lease"])).await["status"],
        "stored"
    );
    let path = format!("mail/messages/{id}");
    json_req(
        &lab.app,
        b.change("PUT", &path, 1),
        json!({"action":"trash"}),
        200,
    )
    .await;
    let op = Uuid::new_v4().to_string();
    json_req(
        &lab.app,
        b.change("POST", &format!("{path}/removal"), 2),
        json!({"operation_id":op,"current_password":PASSWORD,"code":otp(&seed,30)}),
        200,
    )
    .await;
    empty(&lab.app, b.request("POST", "auth/logout"), 204).await;
    json_req(
        &lab.app,
        b.change("POST", &format!("mail/removals/{op}"), 2),
        json!({"message_id":id}),
        401,
    )
    .await;
    assert_eq!(
        lab.db
            .db()
            .query_row("SELECT folder FROM mail_items", [], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "trash"
    );
}

#[tokio::test]
async fn cursor_and_attachment_validation_stay_isolated_across_pages() {
    let mut lab = Lab::new().await;
    let b = lab.register("pages").await;
    lab.activate(&b).await;
    active(&lab, &b).await;
    let mut ids = Vec::new();
    for _ in 0..26 {
        ids.push(send_message(&lab, "pages").await.0)
    }
    let first = json_req(
        &lab.app,
        b.request("POST", SEARCH),
        json!({"folder":"inbox"}),
        200,
    )
    .await
    .value;
    assert_eq!(first["items"].as_array().unwrap().len(), 25);
    assert_eq!(first["next_cursor"], ids[1]);
    let last = json_req(
        &lab.app,
        b.request("POST", SEARCH),
        json!({"folder":"inbox","after":first["next_cursor"]}),
        200,
    )
    .await
    .value;
    assert_eq!(last["items"].as_array().unwrap().len(), 1);
    assert_eq!(last["items"][0]["id"], ids[0]);
    assert!(last["next_cursor"].is_null());
    let stranger = lab.register("another").await;
    lab.activate(&stranger).await;
    json_req(
        &lab.app,
        stranger.request("POST", SEARCH),
        json!({"folder":"inbox","after":first["next_cursor"]}),
        404,
    )
    .await;
    empty(
        &lab.app,
        b.request("GET", &format!("mail/messages/{}/attachments/0", ids[0])),
        404,
    )
    .await;
}

#[tokio::test]
async fn locking_the_inbox_cancels_pending_removal_without_ending_the_login() {
    let mut lab = Lab::new().await;
    let b = lab.register("locked").await;
    let seed = lab.activate(&b).await;
    active(&lab, &b).await;
    let (id, _) = send_message(&lab, "locked").await;
    let path = format!("mail/messages/{id}");
    let op = Uuid::new_v4().to_string();
    let decision = format!("mail/removals/{op}");
    json_req(
        &lab.app,
        b.change("PUT", &path, 1),
        json!({"action":"trash"}),
        200,
    )
    .await;
    json_req(
        &lab.app,
        b.change("POST", &format!("{path}/removal"), 2),
        json!({"operation_id":op,"current_password":PASSWORD,"code":otp(&seed,30)}),
        200,
    )
    .await;
    for _ in 0..2 {
        empty(&lab.app, b.request("POST", "account/protection/lock"), 204).await;
        empty(&lab.app, b.request("GET", "auth/me"), 200).await;
        empty(&lab.app, b.request("GET", &path), 403).await;
    }
    lab.db
        .db()
        .execute("UPDATE account_factors SET last_step=0", [])
        .unwrap();
    json_req(
        &lab.app,
        b.request("POST", "account/protection/unlock"),
        json!({"code":otp(&seed,0)}),
        204,
    )
    .await;
    assert_eq!(
        empty(&lab.app, b.request("GET", &decision), 200)
            .await
            .value["state"],
        "expired"
    );
    json_req(
        &lab.app,
        b.change("POST", &decision, 2),
        json!({"message_id":id}),
        409,
    )
    .await;
    empty(&lab.app, b.request("GET", &path), 200).await;
}

#[tokio::test]
async fn mail_boundary_bom_is_removed_before_indexing_quota_and_attachment_checks() {
    let mut lab = Lab::new().await;
    let owner = lab.register("bom").await;
    lab.activate(&owner).await;
    active(&lab, &owner).await;
    let id = Uuid::new_v4().to_string();
    let grant = ingress(&lab, receipt(&id, "bom")).await;
    let mut payload = delivery(&id, &grant["lease"]);
    payload["message"]["subject"] = json!(" \u{feff} \u{3000}告\u{feff}警\u{a0}\u{feff}");
    payload["message"]["attachments"][0]["filename"] = json!("\u{feff}  1.log\u{feff}\u{3000}");
    for _ in 0..2 {
        assert_eq!(ingress(&lab, payload.clone()).await["status"], "stored");
    }
    let path = format!("mail/messages/{id}");
    let data = empty(&lab.app, owner.request("GET", &path), 200)
        .await
        .value;
    assert_eq!(data["message"]["subject"], "告\u{feff}警");
    assert_eq!(data["attachments"][0]["filename"], "1.log");
    let size =
        "alerts@example.invalid告\u{feff}警1.log".len() + 10 + data["text"].as_str().unwrap().len();
    assert_eq!(data["message"]["size"], size);
    assert_eq!(active(&lab, &owner).await["used_bytes"], size);
    payload["message"]["subject"] = json!("告\u{feff}警");
    assert_eq!(ingress(&lab, payload).await["status"], "conflict");
    let id = Uuid::new_v4().to_string();
    let grant = ingress(&lab, receipt(&id, "bom")).await;
    let mut payload = delivery(&id, &grant["lease"]);
    for label in [
        "\u{feff} ",
        "\u{feff}.",
        "..\u{feff}",
        "\u{feff} /\u{feff}",
        "\tname",
        "abc\u{202e}txt",
    ] {
        payload["message"]["attachments"][0]["filename"] = json!(label);
        assert_eq!(ingress(&lab, payload.clone()).await["status"], "invalid");
    }
    assert_eq!(active(&lab, &owner).await["used_bytes"], size);
}
