//! Opt-in, same-origin enrollment. Delivery and platform assertions belong to
//! a private adapter. No verification code or MiniApp subject enters a reply.
mod auxiliary;
mod link;
pub(crate) mod notices;

use super::{Account, Session, User, check_password_length, names, security, time};
use crate::{
    State,
    error::{Error, Result},
    passwords::random,
    web::{Payload, canonical_id},
};
use axum::{Extension, Json, Router, extract::State as App, http::StatusCode, routing::post};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{digest, hmac};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct Adapter {
    path: Arc<Path>,
    uid: u32,
    key: Arc<hmac::Key>,
    clock: Clock,
}

/// The process id invalidates short-lived proofs on restart. Wall time is
/// checked independently by the account writer for every use.
#[derive(Clone)]
struct Clock {
    process: String,
    origin: Instant,
}

impl Clock {
    fn elapsed(&self) -> Result<i64> {
        i64::try_from(self.origin.elapsed().as_millis()).map_err(|_| Error::Unavailable)
    }
    fn deadline(&self, seconds: i64) -> Result<i64> {
        let ms = seconds.checked_mul(1000).ok_or(Error::Unavailable)?;
        self.elapsed()?.checked_add(ms).ok_or(Error::Unavailable)
    }
}

impl Adapter {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::InvalidInput);
        }
        let parent = path.parent().ok_or(Error::InvalidInput)?;
        let dir = parent.symlink_metadata().map_err(|_| Error::Unavailable)?;
        let sock = path.symlink_metadata().map_err(|_| Error::Unavailable)?;
        if !dir.is_dir()
            || dir.mode() & 0o077 != 0
            || !sock.file_type().is_socket()
            || sock.mode() & 0o077 != 0
            || sock.uid() != dir.uid()
            || parent.canonicalize().ok().as_deref() != Some(parent)
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            path: path.into(),
            uid: sock.uid(),
            key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &random::<32>()?)),
            clock: Clock {
                process: Uuid::new_v4().to_string(),
                origin: Instant::now(),
            },
        })
    }

    async fn exchange(&self, request: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
        let body = Zeroizing::new(serde_json::to_vec(request).map_err(|_| Error::Unavailable)?);
        timeout(Duration::from_secs(3), async {
            let mut stream = UnixStream::connect(&*self.path)
                .await
                .map_err(|_| Error::Unavailable)?;
            if stream.peer_cred().map_err(|_| Error::Unavailable)?.uid() != self.uid {
                return Err(Error::Unavailable);
            }
            stream
                .write_all(&body)
                .await
                .map_err(|_| Error::Unavailable)?;
            stream.shutdown().await.map_err(|_| Error::Unavailable)?;
            let mut out = Zeroizing::new(Vec::new());
            stream
                .take(257)
                .read_to_end(&mut out)
                .await
                .map_err(|_| Error::Unavailable)?;
            if out.len() > 256 {
                return Err(Error::Unavailable);
            }
            Ok(out)
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}

pub(crate) fn routes(adapter: Adapter, factors: Option<crate::mail::Keys>) -> Router<State> {
    let routes = link::routes(factors.clone(), adapter.clock.clone());
    let routes = match factors {
        Some(keys) => routes.merge(auxiliary::routes(keys)),
        None => routes,
    };
    routes
        .route("/api/v1/auth/mini/login", post(mini_login))
        .route("/api/v1/auth/signup/start", post(start))
        .route("/api/v1/auth/signup/verify", post(verify))
        .route("/api/v1/auth/signup/finish", post(finish))
        .layer(Extension(adapter))
}

#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "lowercase", deny_unknown_fields)]
enum Start {
    Web {
        name: String,
        auxiliary_email: String,
    },
    Mini {
        platform_code: Zeroizing<String>,
        auxiliary_email: String,
    },
}
#[derive(Serialize)]
struct Challenge {
    challenge_id: String,
    email: String,
    expires_at: i64,
}
#[derive(Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Delivery<'a> {
    VerifyMini {
        platform_code: &'a str,
    },
    SendAuxiliaryCode {
        to: &'a str,
        code: &'a str,
        challenge_id: &'a str,
        account: &'a str,
        purpose: &'a str,
        expires_at: i64,
    },
    SecurityNotice {
        delivery_id: &'a str,
        to: &'a str,
        account: &'a str,
        event: &'a str,
        occurred_at: i64,
    },
    SendLinkCode {
        to: &'a str,
        code: &'a str,
        challenge_id: &'a str,
        account: &'a str,
        expires_at: i64,
    },
    SendCode {
        to: &'a str,
        code: &'a str,
        challenge_id: &'a str,
        account: &'a str,
        expires_at: i64,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    subject: Zeroizing<String>,
}

// Rejection sampling keeps all 36 symbols equiprobable.
fn mini_name() -> Result<String> {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::from("wx");
    for _ in 0..4 {
        for byte in random::<16>()? {
            if byte < 252 {
                out.push(CHARS[usize::from(byte % 36)] as char)
            }
            if out.len() == 10 {
                return Ok(out);
            }
        }
    }
    Err(Error::Unavailable)
}

pub(super) const PLATFORM_WINDOW: i64 = 600;
impl Adapter {
    pub(super) async fn subject(
        &self,
        state: &State,
        code: Zeroizing<String>,
    ) -> Result<digest::Digest> {
        if code.starts_with(link::PROOF_PREFIX)
            || !(1..=256).contains(&code.len())
            || !code.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(Error::InvalidInput);
        }
        let fingerprint = digest::digest(&digest::SHA256, code.as_bytes());
        state
            .db
            .transaction(move |tx, now| {
                time::issue(tx, now)?;
                tx.execute("DELETE FROM mini_code_uses WHERE expires_at<=?", [now])?;
                if tx.execute(
                    "INSERT INTO mini_code_uses VALUES(?,?) ON CONFLICT DO NOTHING",
                    params![fingerprint.as_ref(), now + PLATFORM_WINDOW],
                )? != 1
                {
                    return Err(Error::VerificationInvalid);
                }
                Ok(())
            })
            .await?;
        let raw = self
            .exchange(&Delivery::VerifyMini {
                platform_code: &code,
            })
            .await?;
        let Subject { subject } =
            crate::json::read(&raw).map_err(|_| Error::VerificationInvalid)?;
        if !(1..=128).contains(&subject.len()) || !subject.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(Error::VerificationInvalid);
        }
        Ok(digest::digest(&digest::SHA256, subject.as_bytes()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MiniLogin {
    platform_code: Zeroizing<String>,
}

async fn mini_login(
    App(state): App<State>,
    Extension(adapter): Extension<Adapter>,
    headers: axum::http::HeaderMap,
    Payload(input): Payload<MiniLogin>,
) -> Result<axum::response::Response> {
    use axum::{http::header, response::IntoResponse};
    let previous = Session::previous(&headers)?;
    let hints = security::Hints::read(&headers);
    // A distinct, global sign-in budget also bounds adapter calls with
    // random platform codes. There is no account id in the request.
    let observed = state
        .db
        .transaction(|tx, now| {
            super::reserve_attempts(tx, now, &[(b"dn7:mini-login", 120)])?;
            // Capture the generation before asking the adapter. No database
            // lock spans the I/O, and no user identity comes from the caller.
            Ok(tx.query_row(
                "SELECT coalesce(max(serial),0) FROM mini_login_fences",
                [],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await?;
    let subject = adapter.subject(&state, input.platform_code).await?;
    let session = Session::generate()?;
    let hash = session.digest();
    let user = state
        .db
        .transaction(move |tx, now| {
            crate::membership::observe(tx, now)?;
            time::issue(tx, now)?;
            let (user, serial) = tx
                .query_row(
                    "SELECT a.id,a.email,a.plan,f.serial FROM address_profiles p
                 JOIN accounts a ON a.id=p.owner_id
                 LEFT JOIN mini_login_fences f ON f.owner_id=p.owner_id
                 WHERE p.mini_subject=? AND a.suspended=0",
                    [subject.as_ref()],
                    |r| {
                        Ok((
                            User {
                                id: r.get(0)?,
                                email: r.get(1)?,
                                plan: r.get(2)?,
                            },
                            r.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(Error::NotFound)?;
            if serial > observed {
                return Err(Error::VerificationInvalid);
            }
            if let Some(old) = previous {
                tx.execute(
                    "DELETE FROM browser_sessions WHERE token_hash=?",
                    [old.as_ref()],
                )?;
            }
            tx.execute(
                "INSERT INTO browser_sessions VALUES (?,?,?,?)",
                params![hash.as_ref(), user.id, now, now + super::TTL],
            )?;
            hints.save(tx, hash.as_ref())?;
            Ok(user)
        })
        .await?;
    let account = Account {
        user,
        csrf_token: session.csrf(),
    };
    Ok((
        [(header::SET_COOKIE, session.header(super::TTL)?)],
        Json(account),
    )
        .into_response())
}

fn otp() -> Result<Zeroizing<String>> {
    for _ in 0..8 {
        let bits = u32::from_ne_bytes(random()?);
        if bits < 4_294_000_000 {
            return Ok(Zeroizing::new(format!("{:06}", bits % 1_000_000)));
        }
    }
    Err(Error::Unavailable)
}

fn material(id: &str, code: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("dn7:signup:v1:{id}:{code}"))
}

fn limit(tx: &Transaction<'_>, now: i64, mail: &str) -> Result<()> {
    time::issue(tx, now)?;
    let global = b"dn7:signup";
    let personal = [
        global.as_slice(),
        digest::digest(&digest::SHA256, mail.as_bytes()).as_ref(),
    ]
    .concat();
    super::reserve_attempts(tx, now, &[(global, 60), (&personal, 3)])
}

fn pick_name(tx: &Transaction<'_>, requested: Option<String>) -> Result<String> {
    if let Some(name) = requested {
        names::available(tx, &name)?;
        return Ok(name);
    }
    for _ in 0..8 {
        let candidate = mini_name()?;
        match names::available(tx, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(Error::EmailTaken) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Error::Unavailable)
}

async fn start(
    App(state): App<State>,
    Extension(adapter): Extension<Adapter>,
    Payload(payload): Payload<Start>,
) -> Result<(StatusCode, Json<Challenge>)> {
    let (name, mail, mini_code) = match payload {
        Start::Web {
            name,
            auxiliary_email,
        } => (
            Some(names::normalize(&name)?),
            names::external(&auxiliary_email)?,
            None,
        ),
        Start::Mini {
            platform_code,
            auxiliary_email,
        } => (
            None,
            names::external(&auxiliary_email)?,
            Some(platform_code),
        ),
    };
    let address = mail.clone();
    state
        .db
        .transaction(move |tx, now| limit(tx, now, &address))
        .await?;
    let subject = match mini_code {
        Some(code) => Some(adapter.subject(&state, code).await?),
        None => None,
    };
    let id = Uuid::new_v4().to_string();
    let code = otp()?;
    let tag = hmac::sign(&adapter.key, material(&id, &code).as_bytes());
    let dest = mail.clone();
    let challenge = state
        .db
        .transaction(move |tx, now| {
            names::expire(tx, now)?;
            tx.execute(
                "DELETE FROM signup_challenges WHERE expires_at<=? OR attempts>=5",
                [now],
            )?;
            let subject = subject.as_ref().map(|d| d.as_ref());
            if subject.is_some()
                && tx
                    .prepare("SELECT 1 FROM address_profiles WHERE mini_subject=?")?
                    .exists([subject])?
            {
                // A bound subject can sign in with a new assertion. Never let
                // the signup path overwrite its recovery email or password.
                return Err(Error::OperationConflict);
            }
            let name = pick_name(tx, name)?;
            let expires_at = now + 600;
            tx.execute(
                "INSERT INTO signup_challenges
             (id,name,recovery_email,mini_subject,proof_tag,issued_at,expires_at)
             VALUES(?,?,?,?,?,?,?)",
                params![id, name, dest, subject, tag.as_ref(), now, expires_at],
            )?;
            Ok(Challenge {
                challenge_id: id,
                email: format!("{name}@dn7.cn"),
                expires_at,
            })
        })
        .await?;
    let sent = adapter
        .exchange(&Delivery::SendCode {
            to: &mail,
            code: &code,
            challenge_id: &challenge.challenge_id,
            account: &challenge.email,
            expires_at: challenge.expires_at,
        })
        .await;
    if !matches!(sent,Ok(raw) if *raw==b"OK") {
        let id = challenge.challenge_id;
        state
            .db
            .transaction(move |tx, _| {
                tx.execute("DELETE FROM signup_challenges WHERE id=?", [id])?;
                Ok(())
            })
            .await?;
        return Err(Error::Unavailable);
    }
    Ok((StatusCode::ACCEPTED, Json(challenge)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verify {
    challenge_id: String,
    code: Zeroizing<String>,
}

#[derive(Serialize)]
struct Verified {
    grant: Zeroizing<String>,
}

fn grant_tag(key: &hmac::Key, id: &str, grant: &str) -> hmac::Tag {
    let mut mac = hmac::Context::with_key(key);
    mac.update(b"dn7:signup:finish:v1:");
    mac.update(id.as_bytes());
    mac.update(grant.as_bytes());
    mac.sign()
}

async fn verify(
    App(state): App<State>,
    Extension(adapter): Extension<Adapter>,
    Payload(input): Payload<Verify>,
) -> Result<Json<Verified>> {
    let id = canonical_id(&input.challenge_id)?;
    if input.code.len() != 6 || !input.code.bytes().all(|x| x.is_ascii_digit()) {
        return Err(Error::VerificationInvalid);
    }
    let grant = Zeroizing::new(URL_SAFE_NO_PAD.encode(*Zeroizing::new(random::<32>()?)));
    let proof = grant_tag(&adapter.key, &id, &grant);
    let verified = state
        .db
        .transaction(move |tx, now| {
            time::issue(tx, now)?;
            let found = tx
                .query_row(
                    "SELECT proof_tag FROM signup_challenges
             WHERE id=?1 AND issued_at<=?2 AND expires_at>?2 AND attempts<5 AND verified=0",
                    params![id, now],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            let Some(tag) = found else { return Ok(false) };
            if hmac::verify(&adapter.key, material(&id, &input.code).as_bytes(), &tag).is_err() {
                tx.execute(
                    "UPDATE signup_challenges SET attempts=attempts+1 WHERE id=?",
                    [id],
                )?;
                // The failed attempt must commit.
                return Ok(false);
            }
            tx.execute(
                "UPDATE signup_challenges SET proof_tag=?,verified=1 WHERE id=?",
                params![proof.as_ref(), id],
            )?;
            Ok(true)
        })
        .await?;
    if !verified {
        return Err(Error::VerificationInvalid);
    }
    Ok(Json(Verified { grant }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    challenge_id: String,
    grant: Zeroizing<String>,
    password: Zeroizing<String>,
}
#[derive(Serialize)]
struct Registered {
    email: String,
}

async fn finish(
    App(state): App<State>,
    Extension(adapter): Extension<Adapter>,
    Payload(input): Payload<Finish>,
) -> Result<(StatusCode, Json<Registered>)> {
    let id = canonical_id(&input.challenge_id)?;
    check_password_length(&input.password)?;
    if input.grant.len() != 43 {
        return Err(Error::VerificationInvalid);
    }
    let tag = grant_tag(&adapter.key, &id, &input.grant);
    let challenge = id.clone();
    state
        .db
        .transaction(move |tx, now| {
            time::issue(tx, now)?;
            if !tx
                .prepare(
                    "SELECT 1 FROM signup_challenges
            WHERE id=?1 AND issued_at<=?2 AND expires_at>?2 AND verified=1 AND proof_tag=?3",
                )?
                .exists(params![challenge, now, tag.as_ref()])?
            {
                return Err(Error::VerificationInvalid);
            }
            Ok(())
        })
        .await?;
    let phc = state.passwords.hash(input.password).await?;
    let result = state
        .db
        .transaction(move |tx, now| {
            names::expire(tx, now)?;
            let (name, mail, subject) = tx
                .query_row(
                    "DELETE FROM signup_challenges WHERE id=?1
             AND issued_at<=?2 AND expires_at>?2 AND verified=1 AND proof_tag=?3
             RETURNING name,recovery_email,mini_subject",
                    params![id, now, tag.as_ref()],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<Vec<u8>>>(2)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(Error::VerificationInvalid)?;
            names::available(tx, &name)?;
            let email = format!("{name}@dn7.cn");
            let owner = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO accounts(id,email,password_hash,created_at,membership_started_at)
             VALUES(?1,?2,?3,?4,?4)",
                params![owner, email, phc, now],
            )?;
            names::register(tx, &owner, &name, &mail, subject.as_deref(), now)?;
            tx.execute(
            "DELETE FROM signup_challenges WHERE recovery_email=?1 OR name=?2 OR mini_subject=?3",
            params![mail, name, subject],
        )?;
            Ok(Registered { email })
        })
        .await?;
    Ok((StatusCode::CREATED, Json(result)))
}
