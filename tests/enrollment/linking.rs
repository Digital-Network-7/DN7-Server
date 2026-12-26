//! Dual consent is a separate action from creating a login. Only the
//! private in-process fixture provides app-scoped identity and email proof.
use super::{protection::Lab, *};

const STATUS: &str = "account/mini";
const BEGIN: &str = "account/mini/start";
const FINISH_LINK: &str = "account/mini/confirm";
const CANCEL: &str = "account/mini/cancel";
const PREVIEW: &str = "auth/mini/link/preview";
const APPROVE: &str = "auth/mini/link/approve";
const DISCARD: &str = "auth/mini/link/cancel";
const LOGIN: &str = "auth/mini/login";

fn begin() -> Value {
    json!({"current_password":PASSWORD,"confirm":true})
}
fn mobile(start: &Value, code: &str) -> Value {
    json!({"link_code":start["link_code"],"platform_code":code})
}
fn approve(view: &Value, code: &str) -> Value {
    json!({"proof":view["proof"],"account":view["account"],"platform_code":code,"confirm":true})
}
fn finish(attempt: &Value, review: &Value, code: &str) -> Value {
    json!({"challenge_id":attempt["challenge_id"],"approval_code":review["approval_code"],"factor_code":code,"confirm":true})
}

async fn open(test: &mut Lab, owner: &Browser) -> (Value, String) {
    let response = json_req(&test.app, owner.request("POST", BEGIN), begin(), 201).await;
    let body = response.value;
    let message = test.mail.try_recv().unwrap();
    assert_eq!(message["operation"], "send_link_code");
    assert_eq!(message["challenge_id"], body["challenge_id"]);
    assert_eq!(message["expires_at"], body["expires_at"]);
    assert_eq!(body["method"], "email");
    let lifetime = body["expires_at"].as_i64().unwrap() - body["observed_at"].as_i64().unwrap();
    assert!((1..=120).contains(&lifetime));
    assert_eq!(body["link_code"].as_str().unwrap().len(), 8);
    let code = message["code"].as_str().unwrap();
    assert_eq!(code.len(), 6);
    assert!(body.get("code").is_none() && body.get("proof").is_none());
    (body, code.to_string())
}

async fn preview(app: &Router, start: &Value, platform: &str) -> Value {
    let response = json_req(app, request("POST", PREVIEW), mobile(start, platform), 200).await;
    assert!(!response.headers.contains_key(header::SET_COOKIE));
    assert_eq!(response.value["expires_at"], start["expires_at"]);
    assert!(!response.value.to_string().contains("test-id"));
    assert!(!response.value.to_string().contains("example.invalid"));
    assert!(response.value.get("approval_code").is_none());
    response.value
}

async fn approval(app: &Router, view: &Value, platform: &str) -> Value {
    let response = json_req(app, request("POST", APPROVE), approve(view, platform), 200).await;
    assert!(!response.headers.contains_key(header::SET_COOKIE));
    assert_eq!(response.value["approval_code"].as_str().unwrap().len(), 8);
    assert_eq!(response.value["expires_at"], view["expires_at"]);
    response.value
}

#[tokio::test]
async fn linking_requires_two_confirmations_and_retires_every_login_without_logging_in() {
    let mut lab = Lab::new().await;
    let owner = lab.register("cedar").await;
    let app = lab.app.clone();
    let peer = lab.login("cedar").await;
    let before = empty(&app, owner.request("GET", "auth/me"), 200)
        .await
        .value;
    let status = empty(&app, owner.request("GET", STATUS), 200).await.value;
    assert_eq!(
        status,
        json!({"account":"cedar@dn7.cn","linked":false,"method":"email"})
    );
    json_req(&app, request("POST", BEGIN), begin(), 401).await;
    json_req(
        &app,
        owner.request("POST", BEGIN),
        json!({"current_password":"not the password","confirm":true}),
        403,
    )
    .await
    .error("current_password_invalid");
    assert!(lab.mail.try_recv().is_err());
    let (start, code) = open(&mut lab, &owner).await;
    let view = preview(&app, &start, "approved-review").await;
    assert_eq!(view["account"], "cedar@dn7.cn");
    json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":"approved-before"}),
        404,
    )
    .await;
    json_req(
        &app,
        request("POST", APPROVE),
        approve(&view, "approved-review"),
        400,
    )
    .await;
    json_req(
        &app,
        request("POST", APPROVE),
        approve(&view, "second-swap"),
        400,
    )
    .await;
    let answer = approval(&app, &view, "approved-confirm").await;
    json_req(
        &app,
        request("POST", APPROVE),
        approve(&view, "approved-again"),
        400,
    )
    .await;
    json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":"approved-pending"}),
        404,
    )
    .await;
    let write = finish(&start, &answer, &code);
    json_req(&app, peer.request("POST", FINISH_LINK), write.clone(), 400).await;
    let mut wrong = write.clone();
    wrong["confirm"] = json!(false);
    json_req(&app, owner.request("POST", FINISH_LINK), wrong, 400).await;
    let response = json_req(&app, owner.request("POST", FINISH_LINK), write.clone(), 204).await;
    assert!(
        response.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    for stale in [&owner, &peer] {
        empty(&app, stale.request("GET", "auth/me"), 401).await;
        json_req(&app, stale.request("POST", FINISH_LINK), write.clone(), 401).await;
    }
    let active = json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":"approved-fresh"}),
        200,
    )
    .await;
    assert_eq!(active.value["user"], before["user"]);
    let signed = active.browser();
    let status = empty(&app, signed.request("GET", STATUS), 200).await.value;
    assert_eq!(status["linked"], true);
    assert!(status.get("subject").is_none());
    json_req(&app, signed.request("POST", BEGIN), begin(), 409).await;
    assert_eq!(
        lab.db
            .db()
            .query_row("SELECT count(*) FROM accounts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn proof_cannot_create_a_login_register_or_read_assets_and_either_side_can_cancel() {
    let mut lab = Lab::new().await;
    let owner = lab.register("harbor").await;
    let app = lab.app.clone();
    let (a, _) = open(&mut lab, &owner).await;
    json_req(
        &app,
        owner.request("POST", PREVIEW),
        mobile(&a, "approved-browser"),
        409,
    )
    .await;
    let view = preview(&app, &a, "approved-mobile").await;
    let proof = &view["proof"];
    assert!(proof.as_str().unwrap().starts_with("ml1."));
    empty(
        &app,
        request("GET", "devices").header(
            header::COOKIE,
            format!("__Host-dn7_session={}", proof.as_str().unwrap()),
        ),
        401,
    )
    .await;
    json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":proof}),
        400,
    )
    .await;
    json_req(
        &app,
        request("POST", START),
        json!({"source":"mini","platform_code":proof,"auxiliary_email":"extra@example.invalid"}),
        400,
    )
    .await;
    json_req(
        &app,
        request("POST", FINISH),
        json!({"grant":proof,"challenge_id":a["challenge_id"],"password":PASSWORD}),
        400,
    )
    .await;
    json_req(
        &app,
        request("POST", PREVIEW),
        mobile(&a, "second-claim"),
        400,
    )
    .await;
    let mut changed = approve(&view, "approved-different");
    changed["account"] = json!("wrong@dn7.cn");
    json_req(&app, request("POST", APPROVE), changed, 400).await;
    let answer = approval(&app, &view, "approved-answer").await;
    for _ in 0..2 {
        json_req(&app, request("POST", DISCARD), json!({"proof":proof}), 204).await;
    }
    json_req(
        &app,
        owner.request("POST", FINISH_LINK),
        finish(&a, &answer, "000000"),
        400,
    )
    .await;
    let (b, _) = open(&mut lab, &owner).await;
    let review = preview(&app, &b, "approved-next").await;
    json_req(
        &app,
        owner.request("POST", CANCEL),
        json!({"challenge_id":b["challenge_id"]}),
        204,
    )
    .await;
    json_req(
        &app,
        request("POST", APPROVE),
        approve(&review, "approved-cancelled"),
        400,
    )
    .await;
    assert_eq!(
        empty(&app, owner.request("GET", STATUS), 200).await.value["linked"],
        false
    );
    assert!(lab.mail.try_recv().is_err());
}

#[tokio::test]
async fn changing_the_reviewed_account_or_retiring_its_browser_discards_the_challenge() {
    let mut lab = Lab::new().await;
    let owner = lab.register("birch").await;
    let app = lab.app.clone();
    let (start, _) = open(&mut lab, &owner).await;
    let view = preview(&app, &start, "approved-name").await;
    let rename = json!({"change":{"action":"rename","name":"oak"},"current_password":PASSWORD});
    json_req(&app, owner.change("PUT", "account/name", 1), rename, 200).await;
    json_req(
        &app,
        request("POST", APPROVE),
        approve(&view, "approved-name-again"),
        400,
    )
    .await;
    let (next, _) = open(&mut lab, &owner).await;
    let view = preview(&app, &next, "approved-after").await;
    assert_eq!(view["account"], "oak@dn7.cn");
    empty(&app, owner.request("POST", "auth/logout"), 204).await;
    json_req(
        &app,
        request("POST", APPROVE),
        approve(&view, "approved-signed-out"),
        400,
    )
    .await;
    assert_eq!(
        lab.db
            .db()
            .query_row("SELECT count(*) FROM mini_links", [], |r| r
                .get::<_, u32>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn invalid_attempts_commit_and_both_clocks_enforce_the_original_deadline() {
    let mut lab = Lab::new().await;
    let owner = lab.register("vine").await;
    let app = lab.app.clone();
    let (a, code) = open(&mut lab, &owner).await;
    let view = preview(&app, &a, "approved-a").await;
    let answer = approval(&app, &view, "approved-b").await;
    let wrong = if code == "000000" { "000001" } else { "000000" };
    for _ in 0..5 {
        json_req(
            &app,
            owner.request("POST", FINISH_LINK),
            finish(&a, &answer, wrong),
            400,
        )
        .await
        .error("verification_invalid");
    }
    json_req(
        &app,
        owner.request("POST", FINISH_LINK),
        finish(&a, &answer, &code),
        400,
    )
    .await;
    for (i, statement) in [
        "UPDATE mini_links SET deadline_ms=1",
        "UPDATE mini_links SET issued_at=1,expires_at=121",
    ]
    .iter()
    .enumerate()
    {
        let (start, code) = open(&mut lab, &owner).await;
        let view = preview(&app, &start, &format!("approved-expiry-{i}")).await;
        let answer = approval(&app, &view, &format!("approved-approved-{i}")).await;
        assert_eq!(lab.db.db().execute(statement, []).unwrap(), 1);
        json_req(
            &app,
            owner.request("POST", FINISH_LINK),
            finish(&start, &answer, &code),
            400,
        )
        .await
        .error("verification_invalid");
    }
    json_req(&app, owner.request("POST", BEGIN), begin(), 429).await;
    assert_eq!(
        empty(&app, owner.request("GET", STATUS), 200).await.value["linked"],
        false
    );
}

#[tokio::test]
async fn authenticator_enrollment_cancels_email_approval_and_never_downgrades_the_factor() {
    let mut lab = Lab::new().await;
    let owner = lab.register("lotus").await;
    let app = lab.app.clone();
    let (start, code) = open(&mut lab, &owner).await;
    let view = preview(&app, &start, "approved-sms").await;
    let answer = approval(&app, &view, "approved-already").await;
    let secret = lab.activate(&owner).await;
    json_req(
        &app,
        owner.request("POST", FINISH_LINK),
        finish(&start, &answer, &code),
        400,
    )
    .await;
    let start = json_req(&app, owner.request("POST", BEGIN), begin(), 201)
        .await
        .value;
    assert_eq!(start["method"], "authenticator");
    assert!(lab.mail.try_recv().is_err());
    let view = preview(&app, &start, "approved-app").await;
    let answer = approval(&app, &view, "approved-app-confirm").await;
    // The previous time step is never newer than the enrollment step.
    let last: i64 = lab
        .db
        .db()
        .query_row("SELECT last_step FROM account_factors", [], |row| {
            row.get(0)
        })
        .unwrap();
    let old = totp_rs::Builder::new()
        .with_secret(totp_rs::Secret::try_from_base32(&secret).unwrap())
        .build()
        .unwrap()
        .generate(last as u64 * 30)
        .to_string();
    json_req(
        &app,
        owner.request("POST", FINISH_LINK),
        finish(&start, &answer, &old),
        400,
    )
    .await;
    let fresh = protection::otp(&secret, 30);
    json_req(
        &app,
        owner.request("POST", FINISH_LINK),
        finish(&start, &answer, &fresh),
        204,
    )
    .await;
    json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":"approved-final"}),
        200,
    )
    .await;
}

#[tokio::test]
async fn signup_and_link_cannot_attach_the_same_subject_to_different_accounts() {
    for link_first in [true, false] {
        let mut lab = Lab::new().await;
        let owner = lab.register("moss").await;
        let app = lab.app.clone();
        let (start, code) = open(&mut lab, &owner).await;
        let view = preview(&app, &start, "approved-moss").await;
        let answer = approval(&app, &view, "approved-proof").await;
        let register = verified(&app,&mut lab.mail,json!({"source":"mini","platform_code":"approved-enroll","auxiliary_email":"new@example.invalid"})).await;
        let link = finish(&start, &answer, &code);
        let expected = if link_first {
            json_req(&app, owner.request("POST", FINISH_LINK), link, 204).await;
            json_req(&app, request("POST", FINISH), register, 400)
                .await
                .error("verification_invalid");
            json!("moss@dn7.cn")
        } else {
            let new = json_req(&app, request("POST", FINISH), register, 201)
                .await
                .value;
            json_req(&app, owner.request("POST", FINISH_LINK), link, 400)
                .await
                .error("verification_invalid");
            assert_eq!(
                empty(&app, owner.request("GET", STATUS), 200).await.value["linked"],
                false
            );
            new["email"].clone()
        };
        let peer = lab.register("mist").await;
        let (second, _) = open(&mut lab, &peer).await;
        json_req(
            &app,
            request("POST", PREVIEW),
            mobile(&second, "approved-busy"),
            409,
        )
        .await
        .error("operation_conflict");
        let login = json_req(
            &app,
            request("POST", LOGIN),
            json!({"platform_code":"approved-login"}),
            200,
        )
        .await
        .value;
        assert_eq!(login["user"]["email"], expected);
        assert_eq!(
            lab.db
                .db()
                .query_row(
                    "SELECT count(*) FROM address_profiles WHERE mini_subject IS NOT NULL",
                    [],
                    |row| row.get::<_, u32>(0)
                )
                .unwrap(),
            1
        );
    }
}

#[tokio::test]
async fn link_and_revocation_commit_once_together_despite_contention_or_storage_error() {
    let mut lab = Lab::new().await;
    let owner = lab.register("cove").await;
    let peer = lab.login("cove").await;
    let generation = |lab: &Lab| {
        lab.db
            .db()
            .query_row(
                "SELECT login_epoch FROM accounts WHERE email='cove@dn7.cn'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    let before = generation(&lab);
    let app = lab.app.clone();
    let no_csrf = |route| request("POST", route).header(header::COOKIE, &owner.cookie);
    json_req(&app, no_csrf(BEGIN), begin(), 403)
        .await
        .error("csrf_invalid");
    assert!(lab.mail.try_recv().is_err());
    let (start, code) = open(&mut lab, &owner).await;
    let view = preview(&app, &start, "approved-start").await;
    let answer = approval(&app, &view, "approved-confirm").await;
    let body = finish(&start, &answer, &code);
    json_req(&app, no_csrf(FINISH_LINK), body.clone(), 403)
        .await
        .error("csrf_invalid");
    json_req(
        &app,
        no_csrf(CANCEL),
        json!({"challenge_id":start["challenge_id"]}),
        403,
    )
    .await
    .error("csrf_invalid");
    lab.db.db().execute_batch("CREATE TRIGGER deny_delete BEFORE DELETE ON browser_sessions BEGIN SELECT RAISE(ABORT, 'test only'); END;").unwrap();
    json_req(&app, owner.request("POST", FINISH_LINK), body.clone(), 503).await;
    lab.db
        .db()
        .execute_batch("DROP TRIGGER deny_delete")
        .unwrap();
    assert_eq!(
        lab.db
            .db()
            .query_row("SELECT count(*) FROM mini_links", [], |r| r
                .get::<_, u32>(0))
            .unwrap(),
        1
    );
    for browser in [&owner, &peer] {
        assert_eq!(
            empty(&app, browser.request("GET", STATUS), 200).await.value["linked"],
            false
        );
    }
    assert_eq!(generation(&lab), before);
    let send = || {
        app.clone().oneshot(
            owner
                .request("POST", FINISH_LINK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
    };
    let (a, b) = tokio::join!(send(), send());
    let mut codes = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    codes.sort();
    assert_eq!(codes, [204, 401]);
    // A password check accepted before linking may still be running in
    // the hashing pool. It must fail the final credential version check.
    assert_eq!(generation(&lab), before + 1);
    for browser in [&owner, &peer] {
        empty(&app, browser.request("GET", STATUS), 401).await;
    }
}

#[tokio::test]
async fn binding_is_absent_on_both_public_and_legacy_endpoints() {
    let data = short_data();
    let legacy = data.router();
    let public_data = short_data();
    let (public, _server) = dn7_server::webapp_control_plane(&public_data.0, Default::default())
        .await
        .unwrap();
    for path in [
        STATUS,
        BEGIN,
        FINISH_LINK,
        CANCEL,
        PREVIEW,
        APPROVE,
        DISCARD,
    ] {
        let method = if path == STATUS { "GET" } else { "POST" };
        empty(&legacy, request(method, path), 404).await;
        for verb in [method, "OPTIONS"] {
            let req = Request::builder()
                .method(verb)
                .uri(format!("/api/v1/{path}"))
                .header(header::HOST, "api.dn7.cn")
                .header(header::ORIGIN, "https://app.dn7.cn")
                .header("sec-fetch-site", "same-site")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, method);
            let reply = empty(&public, req, 404).await;
            if verb == "OPTIONS" {
                assert!(
                    !reply
                        .headers
                        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                );
            }
        }
    }
}

#[tokio::test]
async fn failed_delivery_and_a_new_server_process_both_invalidate_pending_codes() {
    {
        let mut lab = Lab::new().await;
        let owner = lab.register("failure").await;
        let reply = json_req(&lab.app, owner.request("POST", BEGIN), begin(), 503).await;
        assert!(reply.value.get("link_code").is_none());
        assert_eq!(
            lab.db
                .db()
                .query_row("SELECT count(*) FROM mini_links", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    let db = short_data();
    let root = short_data();
    let (socket, mut mail) = adapter(&root.0);
    let new = || dn7_server::enrollment_control_plane(&db.0, ORIGIN, Default::default(), &socket);
    let (owner, write) = {
        let (app, _control) = new().await.unwrap();
        let signup = verified(&app, &mut mail, registration("restart")).await;
        json_req(&app, request("POST", FINISH), signup, 201).await;
        let owner = json_req(
            &app,
            request("POST", "auth/login"),
            json!({"email":"restart@dn7.cn","password":PASSWORD}),
            200,
        )
        .await
        .browser();
        let start = json_req(&app, owner.request("POST", BEGIN), begin(), 201)
            .await
            .value;
        let message = mail.try_recv().unwrap();
        let view = preview(&app, &start, "approved-view").await;
        let answer = approval(&app, &view, "approved-confirm-view").await;
        (
            owner,
            finish(&start, &answer, message["code"].as_str().unwrap()),
        )
    };
    let (app, _control) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        loop {
            if let Ok(pair) = new().await {
                break pair;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    json_req(&app, owner.request("POST", FINISH_LINK), write, 400)
        .await
        .error("verification_invalid");
    assert_eq!(
        empty(&app, owner.request("GET", STATUS), 200).await.value["linked"],
        false
    );
    let next = json_req(&app, owner.request("POST", BEGIN), begin(), 201)
        .await
        .value;
    preview(&app, &next, "approved-retry").await;
}

#[tokio::test]
async fn delayed_platform_assertion_cannot_outlive_owner_revocation() {
    check_assertion(true).await;
}

#[tokio::test]
async fn delayed_platform_assertion_is_not_invalidated_by_another_owners_revocation() {
    check_assertion(false).await;
}

async fn check_assertion(same_owner: bool) {
    let dir = short_data();
    let gate = std::sync::Arc::new(Gate::default());
    let (socket, mut mail) = gated_adapter(&dir.0, Some(gate.clone()));
    let (app, _control) =
        dn7_server::enrollment_control_plane(&dir.0, ORIGIN, Default::default(), &socket)
            .await
            .unwrap();
    let registration = |platform: &str, mail: &str| {
        json!({
            "source":"mini","platform_code":platform,"auxiliary_email":mail
        })
    };
    let create = verified(
        &app,
        &mut mail,
        registration("approved-register", "delayed@example.invalid"),
    )
    .await;
    let owner = json_req(&app, request("POST", FINISH), create, 201).await;
    let rotate_owner = if same_owner {
        owner.value["email"].clone()
    } else {
        let second = verified(
            &app,
            &mut mail,
            registration("second-register", "parallel@example.invalid"),
        )
        .await;
        json_req(&app, request("POST", FINISH), second, 201)
            .await
            .value["email"]
            .clone()
    };
    let login = json_req(
        &app,
        request("POST", "auth/login"),
        json!({"email":rotate_owner,"password":PASSWORD}),
        200,
    )
    .await
    .browser();
    let attempt = json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":"approved-delayed"}),
        if same_owner { 400 } else { 200 },
    );
    let rotate = async {
        tokio::time::timeout(std::time::Duration::from_secs(3), gate.waiting.notified())
            .await
            .unwrap();
        json_req(
            &app,
            login.request("PUT", "account/password"),
            json!({"current_password":PASSWORD,"new_password":"new password for test only"}),
            204,
        )
        .await;
        gate.release.notify_one();
    };
    let (reply, ()) = tokio::join!(attempt, rotate);
    if same_owner {
        assert!(!reply.headers.contains_key(header::SET_COOKIE));
        reply.error("verification_invalid");
    } else {
        assert_eq!(reply.value["user"]["email"], owner.value["email"]);
        empty(&app, reply.browser().request("GET", "auth/me"), 200).await;
    }
    empty(&app, login.request("GET", "auth/me"), 401).await;
    json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":"approved-delayed"}),
        400,
    )
    .await
    .error("verification_invalid");
    let fresh = json_req(
        &app,
        request("POST", LOGIN),
        json!({"platform_code":"approved-retry"}),
        200,
    )
    .await;
    assert_eq!(fresh.value["user"]["email"], owner.value["email"]);
}
