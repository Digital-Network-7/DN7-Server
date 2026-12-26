//! Recovery uses the same account, confirmed pack and original factor.
// Only disposable fixtures below move persisted timestamps across days.
use super::{
    protection::{Lab, otp},
    *,
};
use std::time::Duration;

const INFO: &str = "account/auxiliary";
const BEGIN: &str = "account/auxiliary/start";
const SUBMIT: &str = "account/auxiliary/request";
const REVIEW: &str = "account/auxiliary/review";
const APPLY: &str = "account/auxiliary/confirm";
const CANCEL: &str = "account/auxiliary/cancel";
const NEW: &str = "verified-new@example.invalid";

struct Owner {
    lab: Lab,
    login: Browser,
    seed: String,
    pack: Value,
}

impl Owner {
    async fn open(name: &str) -> Self {
        let mut lab = Lab::new().await;
        let login = lab.register(name).await;
        let (pack, seed) = lab.bind(&login).await;
        json_req(
            &lab.app,
            login.request("POST", "account/recovery/confirm"),
            json!({"batch_id":pack["batch_id"],"confirmation":pack["confirmation"]}),
            204,
        )
        .await;
        Self {
            lab,
            login,
            seed,
            pack,
        }
    }
    async fn status(&self) -> Value {
        empty(&self.lab.app, self.login.request("GET", INFO), 200)
            .await
            .value
    }
    async fn start(&mut self) -> Value {
        let input = self.begin(NEW);
        let challenge = json_req(&self.lab.app, self.login.request("POST", BEGIN), input, 201)
            .await
            .value;
        assert!(!challenge.to_string().contains(NEW));
        let ttl =
            challenge["expires_at"].as_i64().unwrap() - challenge["observed_at"].as_i64().unwrap();
        assert!((1..=300).contains(&ttl));
        let msg = self.lab.mail.try_recv().unwrap();
        assert_eq!(msg["operation"], "send_auxiliary_code");
        assert_eq!(msg["purpose"], "request");
        assert_eq!(msg["to"], NEW);
        assert_eq!(msg["challenge_id"], challenge["challenge_id"]);
        json!({"challenge_id":msg["challenge_id"],"email_code":msg["code"],"recovery_code":self.pack["codes"][0],"confirm":true})
    }
    fn begin(&self, target: &str) -> Value {
        json!({"current_password":PASSWORD,"authenticator_code":otp(&self.seed,30),"new_email":target,"confirm":true})
    }
    async fn request(&mut self) -> Value {
        let body = self.start().await;
        let result = json_req(&self.lab.app, self.login.request("POST", SUBMIT), body, 202)
            .await
            .value;
        assert_eq!(result["pending"]["stage"], "notifying");
        assert!(result["pending"]["review_at"].is_null());
        assert_eq!(self.current(), self.original());
        assert_eq!(self.used(), 1);
        assert!(!result.to_string().contains("@example.invalid"));
        result["pending"]["request_id"].clone()
    }
    async fn notice(&mut self, kind: &str) -> Value {
        let msg = tokio::time::timeout(Duration::from_secs(5), self.lab.mail.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg["operation"], "security_notice");
        assert_eq!(msg["event"], kind);
        assert!(msg.get("code").is_none() && msg.get("recovery_code").is_none());
        assert!(!msg.to_string().contains(&self.seed));
        msg
    }
    async fn waiting(&mut self) -> Value {
        let id = self.request().await;
        assert_eq!(
            self.notice("auxiliary_requested").await["to"],
            self.original()
        );
        for _ in 0..100 {
            let status = self.status().await;
            let p = &status["pending"];
            if p["stage"] == "waiting" {
                assert_eq!(p["request_id"], id);
                assert_eq!(
                    p["expires_at"].as_i64().unwrap() - p["review_at"].as_i64().unwrap(),
                    86400
                );
                assert!(
                    p["review_at"].as_i64().unwrap()
                        >= p["created_at"].as_i64().unwrap() + 72 * 3600
                );
                return id;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never acknowledged warning")
    }
    fn original(&self) -> String {
        self.lab
            .db
            .db()
            .query_row(
                "SELECT name||'@example.invalid' FROM address_claims WHERE active=1",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
    fn current(&self) -> String {
        self.lab
            .db
            .db()
            .query_row("SELECT recovery_email FROM address_profiles", [], |r| {
                r.get(0)
            })
            .unwrap()
    }
    fn used(&self) -> i64 {
        self.lab
            .db
            .db()
            .query_row(
                "SELECT count(*) FROM recovery_codes WHERE used_at IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
}

#[tokio::test]
async fn a_confirmed_request_warns_the_original_address_and_never_switches_automatically() {
    let mut owner = Owner::open("marigold").await;
    let status = owner.status().await;
    assert_eq!(status["account"], "marigold@dn7.cn");
    assert!(status["pending"].is_null());
    assert_eq!(status["eligible"], true);
    let id = owner.waiting().await;
    let another = owner.lab.login("marigold").await;
    let mut input = owner.begin(NEW);
    input["request_id"] = id.clone();
    json_req(&owner.lab.app, another.request("POST", REVIEW), input, 409)
        .await
        .error("operation_conflict");
    assert_eq!(owner.current(), owner.original());
    let invalid = json!({"request_id":Uuid::new_v4().to_string(),"confirm":true});
    json_req(
        &owner.lab.app,
        another.request("POST", CANCEL),
        invalid,
        409,
    )
    .await;
    json_req(
        &owner.lab.app,
        another.request("POST", CANCEL),
        json!({"request_id":id,"confirm":true}),
        204,
    )
    .await;
    assert!(owner.status().await["pending"].is_null());
    assert_eq!(owner.current(), owner.original());
    assert_eq!(owner.used(), 1);
    assert_eq!(
        owner.notice("auxiliary_cancelled").await["to"],
        owner.original()
    );
}

impl Owner {
    // Model a restart after three days by aging only the isolated request
    // and the last accepted TOTP step. The HTTP service has no clock override.
    fn days_later(&self, seconds: i64) {
        let db = self.lab.db.db();
        assert_eq!(
            db.execute(
                "UPDATE auxiliary_changes SET created_at=unixepoch()-?1,
          notified_at=unixepoch()-?1,notice_boot='previous' WHERE notified_at IS NOT NULL",
                [seconds]
            )
            .unwrap(),
            1
        );
        db.execute(
            "UPDATE account_factors SET last_step=last_step-?",
            [seconds / 30],
        )
        .unwrap();
    }
    async fn review(&mut self, id: &Value) -> Value {
        let mut body = self.begin(NEW);
        body["request_id"] = id.clone();
        let response = json_req(&self.lab.app, self.login.request("POST", REVIEW), body, 201).await;
        let msg = self.lab.mail.try_recv().unwrap();
        assert_eq!(msg["operation"], "send_auxiliary_code");
        assert_eq!(msg["purpose"], "review");
        assert_eq!(msg["challenge_id"], response.value["challenge_id"]);
        json!({"request_id":id,"challenge_id":msg["challenge_id"],"email_code":msg["code"],"confirm":true})
    }
}

#[tokio::test]
async fn fresh_review_after_a_later_login_is_atomic_and_signs_out_all_sessions() {
    let mut owner = Owner::open("acorn").await;
    let id = owner.waiting().await;
    let app = owner.lab.app.clone();
    let before = empty(&app, owner.login.request("GET", "auth/me"), 200)
        .await
        .value;
    empty(&app, owner.login.request("POST", "auth/logout"), 204).await;
    owner.days_later(72 * 3600 + 1);
    owner.login = owner.lab.login("acorn").await;
    let other = owner.lab.login("acorn").await;
    assert_eq!(owner.status().await["pending"]["stage"], "review");
    let mut wrong = owner.begin("another@example.invalid");
    wrong["request_id"] = id.clone();
    json_req(&app, owner.login.request("POST", REVIEW), wrong, 409).await;
    assert!(owner.lab.mail.try_recv().is_err());
    let finish = owner.review(&id).await;
    json_req(&app, other.request("POST", APPLY), finish.clone(), 400).await;
    let mut exchanged = finish.clone();
    exchanged["request_id"] = json!(Uuid::new_v4().to_string());
    json_req(&app, owner.login.request("POST", APPLY), exchanged, 400).await;
    // A fault writing either notification must also roll back the email
    // change, all session retirement and consumption of the review.
    owner
        .lab
        .db
        .db()
        .execute_batch(
            "CREATE TRIGGER fault BEFORE INSERT ON security_notices
       WHEN NEW.event='auxiliary_changed' AND NEW.destination='verified-new@example.invalid'
       BEGIN SELECT RAISE(ABORT,'test failure'); END;",
        )
        .unwrap();
    json_req(
        &app,
        owner.login.request("POST", APPLY),
        finish.clone(),
        503,
    )
    .await;
    owner
        .lab
        .db
        .db()
        .execute_batch("DROP TRIGGER fault;")
        .unwrap();
    assert_eq!(owner.current(), owner.original());
    assert_eq!(owner.status().await["pending"]["stage"], "review");
    empty(&app, other.request("GET", "auth/me"), 200).await;
    let response = json_req(
        &app,
        owner.login.request("POST", APPLY),
        finish.clone(),
        204,
    )
    .await;
    assert!(
        response.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(owner.current(), NEW);
    for session in [&owner.login, &other] {
        empty(&app, session.request("GET", "auth/me"), 401).await;
        json_req(&app, session.request("POST", APPLY), finish.clone(), 401).await;
    }
    let a = owner.notice("auxiliary_changed").await;
    let b = owner.notice("auxiliary_changed").await;
    assert_ne!(a["delivery_id"], b["delivery_id"]);
    let mut recipients = [a["to"].as_str().unwrap(), b["to"].as_str().unwrap()];
    recipients.sort();
    assert_eq!(recipients, ["acorn@example.invalid", NEW]);
    owner.login = owner.lab.login("acorn").await;
    assert!(owner.status().await["pending"].is_null());
    let after = empty(&app, owner.login.request("GET", "auth/me"), 200)
        .await
        .value;
    assert_eq!(before["user"], after["user"]);
    assert_eq!(owner.used(), 1);
    let changes = owner
        .lab
        .db
        .db()
        .query_row("SELECT revision FROM address_profiles", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap();
    assert_eq!(changes, 1);
}

#[tokio::test]
async fn attempts_are_bounded_and_the_grant_is_not_a_signup_or_an_unlock() {
    let mut owner = Owner::open("rose").await;
    let app = owner.lab.app.clone();
    let body = owner.start().await;
    let mut wrong = body.clone();
    wrong["recovery_code"] = owner.pack["confirmation"].clone();
    json_req(
        &app,
        request("POST", SUBMIT).header(header::COOKIE, &owner.login.cookie),
        body.clone(),
        403,
    )
    .await
    .error("csrf_invalid");
    for _ in 0..5 {
        json_req(
            &app,
            owner.login.request("POST", SUBMIT),
            wrong.clone(),
            400,
        )
        .await
        .error("verification_invalid");
    }
    json_req(&app, owner.login.request("POST", SUBMIT), body, 400).await;
    assert!(owner.status().await["pending"].is_null());
    assert_eq!(owner.used(), 0);
    assert!(owner.lab.mail.try_recv().is_err());
    assert_eq!(owner.current(), owner.original());
}

#[tokio::test]
async fn no_shortcuts_via_missing_enrollment_cooldown_conflicts_or_expired_reviews() {
    let mut lab = Lab::new().await;
    let user = lab.register("pine").await;
    let denied = empty(&lab.app, user.request("GET", INFO), 200).await;
    assert_eq!(denied.value["eligible"], false);
    for (email, code) in [("user@dn7.cn", 400), ("a@m.dn7.cn", 400), (NEW, 409)] {
        json_req(&lab.app,user.request("POST",BEGIN),json!({"current_password":PASSWORD,"authenticator_code":"123456","new_email":email,"confirm":true}),code).await;
    }
    assert!(lab.mail.try_recv().is_err());
    let mut owner = Owner::open("cedar").await;
    let id = owner.waiting().await;
    let app = owner.lab.app.clone();
    owner.days_later(96 * 3600 - 90);
    let finish = owner.review(&id).await;
    let (cap,)=owner.lab.db.db().query_row(
        "SELECT c.expires_at-(p.notified_at+345600) FROM auxiliary_challenges c JOIN auxiliary_changes p USING(owner_id)",
        [],|r|Ok((r.get::<_,i64>(0)?,))).unwrap();
    assert_eq!(cap, 0);
    owner.days_later(96 * 3600);
    json_req(&app, owner.login.request("POST", APPLY), finish, 400).await;
    assert!(owner.status().await["pending"].is_null());
    assert_eq!(owner.current(), owner.original());
}

#[tokio::test]
async fn stalled_delivery_retries_the_same_notice_without_starting_the_wait_or_stopping_http() {
    let mut owner = Owner::open("gate").await;
    let id = owner.request().await;
    let a = owner.notice("auxiliary_requested").await;
    let b = owner.notice("auxiliary_requested").await;
    assert_eq!(a["delivery_id"], b["delivery_id"]);
    assert_eq!(owner.status().await["pending"]["stage"], "notifying");
    assert_eq!(owner.current(), owner.original());
    let mut early = owner.begin(NEW);
    early["request_id"] = id.clone();
    json_req(
        &owner.lab.app,
        owner.login.request("POST", REVIEW),
        early,
        409,
    )
    .await;
    owner
        .lab
        .db
        .db()
        .execute(
            "UPDATE auxiliary_changes SET created_at=unixepoch()-86400",
            [],
        )
        .unwrap();
    assert!(owner.status().await["pending"].is_null());
    assert_eq!(owner.current(), owner.original());
}

#[tokio::test]
async fn restart_discards_short_challenges_but_preserves_a_verified_wait() {
    let mut owner = Owner::open("clover").await;
    let write = owner.start().await;
    owner.lab.restart().await;
    json_req(
        &owner.lab.app,
        owner.login.request("POST", SUBMIT),
        write,
        400,
    )
    .await;
    assert!(owner.status().await["pending"].is_null());
    assert_eq!(owner.used(), 0);
    let mut accepted = Owner::open("poppy").await;
    let id = accepted.waiting().await;
    let pending = accepted.status().await["pending"].clone();
    accepted.lab.restart().await;
    let after = accepted.status().await;
    assert_eq!(after["pending"], pending);
    assert_eq!(after["pending"]["request_id"], id);
    assert_eq!(accepted.used(), 1);
}

#[tokio::test]
async fn password_rotation_and_factor_replacement_cancel_an_accepted_request() {
    for replace in [true, false] {
        let mut owner = Owner::open("cypress").await;
        owner.waiting().await;
        let app = owner.lab.app.clone();
        if replace {
            // Move just the test's previous TOTP step back to model the
            // next login, without introducing a control in Server.
            owner
                .lab
                .db
                .db()
                .execute("UPDATE account_factors SET last_step=last_step-2", [])
                .unwrap();
            json_req(
                &app,
                owner.login.request("POST", "account/recovery/replace"),
                json!({"current_password":PASSWORD,"code":otp(&owner.seed,0)}),
                200,
            )
            .await;
            let status = owner.status().await;
            assert!(status["pending"].is_null());
            assert_eq!(status["eligible"], false);
        } else {
            json_req(
                &app,
                owner.login.request("PUT", "account/password"),
                json!({"current_password":PASSWORD,"new_password":"second password for tests"}),
                204,
            )
            .await;
            empty(&app, owner.login.request("GET", INFO), 401).await;
        }
        assert_eq!(
            owner
                .lab
                .db
                .db()
                .query_row("SELECT count(*) FROM auxiliary_changes", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(owner.current(), owner.original());
    }
}

#[tokio::test]
async fn lost_notice_acknowledgement_survives_restart_and_cannot_revive_a_cancelled_request() {
    let mut owner = Owner::open("gate").await;
    let id = owner.request().await;
    let a = owner.notice("auxiliary_requested").await;
    owner.lab.restart().await;
    let b = owner.notice("auxiliary_requested").await;
    assert_eq!(a["delivery_id"], b["delivery_id"]);
    json_req(
        &owner.lab.app,
        owner.login.request("POST", CANCEL),
        json!({"request_id":id,"confirm":true}),
        204,
    )
    .await;
    assert!(owner.status().await["pending"].is_null());
    assert_eq!(
        owner
            .lab
            .db
            .db()
            .query_row(
                "SELECT count(*) FROM security_notices WHERE event='auxiliary_requested'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn no_verified_factor_store_means_no_change_api_even_with_an_adapter() {
    let dir = short_data();
    let (app, _, _controller) = setup(&dir).await;
    for path in [INFO, BEGIN, SUBMIT, REVIEW, APPLY, CANCEL] {
        empty(
            &app,
            request(if path == INFO { "GET" } else { "POST" }, path),
            404,
        )
        .await;
    }
}
