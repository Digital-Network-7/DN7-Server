use super::*;
use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::{Builder as TotpBuilder, Secret};

const SETUP: &str = "account/protection/setup";
const ENROLL: &str = "account/protection/enroll";
const STATE: &str = "account/protection";
const CONFIRM: &str = "account/recovery/confirm";
const REPLACE: &str = "account/recovery/replace";
const UNLOCK: &str = "account/protection/unlock";

pub(super) struct Lab {
    pub app: Router,
    pub mail: mpsc::Receiver<Value>,
    pub root: Data,
    pub db: Data,
    worker: tokio::task::JoinHandle<std::io::Result<()>>,
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.worker.abort()
    }
}
impl Lab {
    pub async fn new() -> Self {
        let root = short_data();
        let db = short_data();
        let (socket, mail) = adapter(&root.0);
        key(&root.0);
        let (app, control) =
            dn7_server::mailbox_control_plane(&db.0, ORIGIN, Default::default(), &socket, &root.0)
                .await
                .unwrap();
        let worker = tokio::spawn(control.run());
        Self {
            app,
            mail,
            root,
            db,
            worker,
        }
    }
    pub(super) async fn restart(&mut self) {
        self.worker.abort();
        let _ = (&mut self.worker).await;
        self.app = Router::new();
        let socket = self.root.0.join("codes.sock");
        let (app, control) = tokio::time::timeout(std::time::Duration::from_secs(6), async {
            loop {
                if let Ok(pair) = dn7_server::mailbox_control_plane(
                    &self.db.0,
                    ORIGIN,
                    Default::default(),
                    &socket,
                    &self.root.0,
                )
                .await
                {
                    break pair;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        self.worker = tokio::spawn(control.run());
        self.app = app;
    }
    pub async fn register(&mut self, name: &str) -> Browser {
        let request_body =
            json!({"source":"web","name":name,"auxiliary_email":format!("{name}@example.invalid")});
        let body = verified(&self.app, &mut self.mail, request_body).await;
        json_req(&self.app, request("POST", FINISH), body, 201).await;
        self.login(name).await
    }
    pub async fn login(&self, name: &str) -> Browser {
        json_req(
            &self.app,
            request("POST", "auth/login"),
            json!({"email":format!("{name}@dn7.cn"),"password":PASSWORD}),
            200,
        )
        .await
        .browser()
    }
    pub async fn bind(&self, owner: &Browser) -> (Value, String) {
        let setup = json_req(
            &self.app,
            owner.request("POST", SETUP),
            json!({"current_password":PASSWORD}),
            200,
        )
        .await;
        let seed = setup.value["secret"].as_str().unwrap();
        assert_eq!(seed.len(), 32);
        let code = otp(seed, 0);
        let pack = json_req(
            &self.app,
            owner.request("POST", ENROLL),
            json!({"challenge_id":setup.value["challenge_id"],"code":code}),
            200,
        )
        .await;
        (pack.value, seed.to_string())
    }
    pub async fn activate(&self, owner: &Browser) -> String {
        let (pack, secret) = self.bind(owner).await;
        json_req(
            &self.app,
            owner.request("POST", CONFIRM),
            confirmation(&pack),
            204,
        )
        .await;
        secret
    }
}
fn key(root: &Path) {
    let path = root.join("mail.key");
    let mut value = vec![0u8; 96];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut value).unwrap();
    fs::write(&path, value).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
pub(super) fn otp(secret: &str, offset: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    TotpBuilder::new()
        .with_secret(Secret::try_from_base32(secret).unwrap())
        .build()
        .unwrap()
        .generate(now + offset)
        .to_string()
}
fn confirmation(pack: &Value) -> Value {
    json!({"batch_id":pack["batch_id"],"confirmation":pack["confirmation"]})
}

#[tokio::test]
async fn activation_is_bound_to_one_login_and_every_replacement_invalidates_the_last_pack() {
    let mut lab = Lab::new().await;
    let a = lab.register("primary").await;
    let b = lab.login("primary").await;
    let app = &lab.app;
    let before = empty(app, a.request("GET", STATE), 200).await;
    assert_eq!(before.value["authenticator"], false);
    json_req(
        app,
        a.request("POST", SETUP),
        json!({"current_password":"wrong password"}),
        403,
    )
    .await;
    let (pack, secret) = lab.bind(&a).await;
    let codes = pack["codes"].as_array().unwrap();
    assert_eq!(codes.len(), 10);
    assert!(codes.iter().all(|v| v.as_str().unwrap().len() == 26));
    assert_eq!(
        codes
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        10
    );
    let unconfirmed = empty(app, a.request("GET", STATE), 200).await;
    assert_eq!(unconfirmed.value["remaining_codes"], 0);
    assert_eq!(unconfirmed.value["unlocked_until"], Value::Null);
    assert!(!unconfirmed.value.to_string().contains(&secret));
    json_req(app, b.request("POST", CONFIRM), confirmation(&pack), 400).await;
    json_req(app, a.request("POST", CONFIRM), confirmation(&pack), 204).await;
    json_req(app, a.request("POST", CONFIRM), confirmation(&pack), 400).await;
    let ready = empty(app, a.request("GET", STATE), 200).await;
    assert_eq!(ready.value["remaining_codes"], 10);
    assert!(ready.value["unlocked_until"].is_i64());
    assert_eq!(
        empty(app, b.request("GET", STATE), 200).await.value["unlocked_until"],
        Value::Null
    );
    json_req(
        app,
        b.request("POST", UNLOCK),
        json!({"code":otp(&secret,30)}),
        204,
    )
    .await;
    let db = lab.db.db();
    // Make the test independent of the current 30-second boundary.
    db.execute("UPDATE account_factors SET last_step=0", [])
        .unwrap();
    let newer = json_req(
        app,
        a.request("POST", REPLACE),
        json!({"current_password":PASSWORD,"code":otp(&secret,0)}),
        200,
    )
    .await;
    assert_ne!(pack["batch_id"], newer.value["batch_id"]);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM recovery_codes WHERE batch_id=?",
            [pack["batch_id"].as_str().unwrap()],
            |r| r.get::<_, u8>(0)
        )
        .unwrap(),
        0
    );
    for browser in [&a, &b] {
        let state = empty(app, browser.request("GET", STATE), 200).await;
        assert_eq!(state.value["unlocked_until"], Value::Null);
        assert_eq!(state.value["recovery_confirmed"], false);
    }
    let mut invalid = confirmation(&newer.value);
    invalid["confirmation"] = pack["confirmation"].clone();
    for _ in 0..5 {
        json_req(app, a.request("POST", CONFIRM), invalid.clone(), 400).await;
    }
    json_req(
        app,
        a.request("POST", CONFIRM),
        confirmation(&newer.value),
        400,
    )
    .await;
    assert_eq!(
        db.query_row("SELECT failures FROM recovery_batches", [], |r| r
            .get::<_, u8>(0))
            .unwrap(),
        5
    );
}

#[tokio::test]
async fn confirmation_expires_and_factors_require_the_original_private_key() {
    let mut lab = Lab::new().await;
    let a = lab.register("safety").await;
    let (pack, seed) = lab.bind(&a).await;
    let db = lab.db.db();
    db.execute("UPDATE recovery_batches SET issued_at=issued_at-600", [])
        .unwrap();
    json_req(
        &lab.app,
        a.request("POST", CONFIRM),
        confirmation(&pack),
        400,
    )
    .await;
    let raw: Vec<u8> = db
        .query_row("SELECT secret FROM account_factors", [], |r| r.get(0))
        .unwrap();
    assert_eq!(raw.len(), 48);
    assert!(
        !raw.windows(20)
            .any(|part| part == data_encoding::BASE32_NOPAD.decode(seed.as_bytes()).unwrap())
    );
    assert!(lab.root.0.join("mail.key").exists());
}

#[tokio::test]
async fn mail_and_factor_routes_do_not_exist_by_default() {
    let dir = short_data();
    let (app, mut mail, _controller) = setup(&dir).await;
    let reply = verified(&app, &mut mail, registration("ready")).await;
    json_req(&app, request("POST", FINISH), reply, 201).await;
    let browser = json_req(
        &app,
        request("POST", "auth/login"),
        json!({"email":"ready@dn7.cn","password":PASSWORD}),
        200,
    )
    .await
    .browser();
    for path in [STATE, "mail"] {
        empty(&app, browser.request("GET", path), 404).await;
    }
}

#[tokio::test]
async fn replays_and_an_unrelated_storage_key_never_open_the_inbox() {
    let mut lab = Lab::new().await;
    let b = lab.register("secondfactor").await;
    let seed = lab.activate(&b).await;
    let other = lab.login("secondfactor").await;
    let code = otp(&seed, 30);
    let proof = json!({"code":code});
    json_req(&lab.app, other.request("POST", UNLOCK), proof.clone(), 204).await;
    json_req(&lab.app, b.request("POST", UNLOCK), proof, 400)
        .await
        .error("verification_invalid");
    let data = short_data();
    let root = short_data();
    let (socket, _) = adapter(&root.0);
    key(&root.0);
    {
        let (app, control) = dn7_server::mailbox_control_plane(
            &data.0,
            ORIGIN,
            Default::default(),
            &socket,
            &root.0,
        )
        .await
        .unwrap();
        drop(control);
        drop(app);
    }
    let saved = fs::read(root.0.join("mail.key")).unwrap();
    key(&root.0);
    // The database owner releases the writer lock on a separate thread.
    // A busy database is never proof that the wrong key was refused.
    let mut rejected = false;
    for _ in 0..60 {
        match dn7_server::mailbox_control_plane(
            &data.0,
            ORIGIN,
            Default::default(),
            &socket,
            &root.0,
        )
        .await
        {
            Err(dn7_server::StartupError::Mail) => {
                rejected = true;
                break;
            }
            Err(dn7_server::StartupError::Storage) => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await
            }
            _ => panic!("expected a private inbox error"),
        }
    }
    assert!(rejected);
    fs::write(root.0.join("mail.key"), saved).unwrap();
    for _ in 0..60 {
        if dn7_server::mailbox_control_plane(&data.0, ORIGIN, Default::default(), &socket, &root.0)
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("original key did not reopen the service")
}
