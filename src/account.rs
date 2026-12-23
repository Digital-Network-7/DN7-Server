//! Passwords are handled outside SQLite transactions. A browser holds an
//! opaque random session value. Its hash alone is stored in the database.

use crate::{
    State,
    error::{Error, Result},
    validation,
    web::{Payload, one},
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json,
    extract::{FromRequestParts, State as App},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest::{self, SHA256},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

const COOKIE: &str = "__Host-dn7_session";
const TTL: i64 = 24 * 60 * 60;
const CSRF_CONTEXT: &[u8] = b"dn7-server/browser-csrf/v1";

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}

fn password_hash(password: &[u8]) -> Result<String> {
    let salt = SaltString::encode_b64(&random::<16>()?).map_err(|_| Error::Unavailable)?;
    Argon2::default()
        .hash_password(password, &salt)
        .map(|phc| phc.to_string())
        .map_err(|_| Error::Unavailable)
}

#[derive(Clone)]
pub(crate) struct Passwords {
    slots: Arc<Semaphore>,
    dummy: Arc<String>,
}

impl Passwords {
    pub(crate) fn new() -> Result<Self> {
        Ok(Self {
            slots: Arc::new(Semaphore::new(2)),
            dummy: Arc::new(password_hash(&random::<32>()?)?),
        })
    }

    async fn compute<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::RateLimited)?;
        tokio::task::spawn_blocking(move || {
            // A cancelled HTTP request cannot release the slot while the hash runs.
            let _slot = permit;
            work()
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credentials {
    email: String,
    password: Zeroizing<String>,
}

#[derive(Serialize)]
pub(crate) struct User {
    pub(crate) id: String,
    email: String,
    plan: String,
}

#[derive(Serialize)]
pub(crate) struct Account {
    user: User,
    csrf_token: String,
}

pub(crate) struct Session(Zeroizing<[u8; 32]>);

impl Session {
    fn read(headers: &HeaderMap) -> Result<Option<Self>> {
        let mut found = None;
        for header in headers.get_all(header::COOKIE) {
            let cookies = header.to_str().map_err(|_| Error::InvalidInput)?;
            for cookie in cookies.split(';') {
                let Some((name, value)) = cookie.trim().split_once('=') else {
                    continue;
                };
                if name != COOKIE {
                    continue;
                }
                if found.is_some() {
                    return Err(Error::InvalidInput);
                }
                found = Some(value);
            }
        }
        let Some(value) = found else { return Ok(None) };
        let mut token = Zeroizing::new([0_u8; 32]);
        if URL_SAFE_NO_PAD.decode_slice(value, token.as_mut()).ok() != Some(32) {
            return Err(Error::Unauthorized);
        }
        Ok(Some(Self(token)))
    }

    fn digest(&self) -> digest::Digest {
        digest::digest(&SHA256, self.0.as_ref())
    }

    fn csrf_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref())
    }

    fn csrf(&self) -> String {
        URL_SAFE_NO_PAD.encode(hmac::sign(&self.csrf_key(), CSRF_CONTEXT))
    }

    fn check_csrf(&self, headers: &HeaderMap) -> Result<()> {
        let token = one(headers, "x-csrf-token")?.ok_or(Error::CsrfInvalid)?;
        let mut bytes = [0_u8; 32];
        if URL_SAFE_NO_PAD
            .decode_slice(token.as_bytes(), &mut bytes)
            .ok()
            != Some(32)
        {
            return Err(Error::CsrfInvalid);
        }
        hmac::verify(&self.csrf_key(), CSRF_CONTEXT, &bytes).map_err(|_| Error::CsrfInvalid)
    }

    /// Resolve the owner inside the same transaction as the requested action.
    /// No owner identifier supplied by the caller participates in this query.
    pub(crate) async fn access<T, F>(&self, state: &State, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, User) -> Result<T> + Send + 'static,
    {
        self.coordinated(state, move |tx, user, _, _, _| action(tx, user))
            .await
    }

    pub(crate) async fn coordinated<T, F>(&self, state: &State, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(
                &Transaction<'_>,
                User,
                digest::Digest,
                i64,
                &mut crate::terminal::Registry,
            ) -> Result<T>
            + Send
            + 'static,
    {
        let hash = self.digest();
        state
            .db
            .coordinated(move |tx, now, registry| {
                let user = tx
                    .query_row(
                        "SELECT a.id, a.email, a.plan FROM browser_sessions s
                 JOIN accounts a ON a.id = s.owner_id
                 WHERE s.token_hash = ? AND s.issued_at <= ? AND s.expires_at > ?",
                        params![hash.as_ref(), now, now],
                        |row| {
                            Ok(User {
                                id: row.get(0)?,
                                email: row.get(1)?,
                                plan: row.get(2)?,
                            })
                        },
                    )
                    .optional()?
                    .ok_or(Error::Unauthorized)?;
                action(tx, user, hash, now, registry)
            })
            .await
    }
}

impl FromRequestParts<State> for Session {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, _: &State) -> Result<Self> {
        let session = Self::read(&parts.headers)?.ok_or(Error::Unauthorized)?;
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            session.check_csrf(&parts.headers)?;
        }
        Ok(session)
    }
}

pub(crate) async fn me(App(state): App<State>, session: Session) -> Result<Json<Account>> {
    let user = session.access(&state, |_, user| Ok(user)).await?;
    Ok(Json(Account {
        user,
        csrf_token: session.csrf(),
    }))
}

fn cookie(value: &str, ttl: i64) -> Result<HeaderValue> {
    let raw = format!("{COOKIE}={value}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Strict");
    let mut header = HeaderValue::from_str(&raw).map_err(|_| Error::Unavailable)?;
    header.set_sensitive(true);
    Ok(header)
}

pub(crate) async fn logout(App(state): App<State>, session: Session) -> Result<Response> {
    let hash = session.digest();
    session
        .access(&state, move |tx, _| {
            tx.execute(
                "DELETE FROM browser_sessions WHERE token_hash=?",
                [hash.as_ref()],
            )?;
            Ok(())
        })
        .await?;
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie("", 0)?)],
    )
        .into_response())
}

pub(crate) async fn register(
    App(state): App<State>,
    headers: HeaderMap,
    Payload(input): Payload<Credentials>,
) -> Result<Response> {
    authenticate(state, headers, input, Flow::Register).await
}

pub(crate) async fn login(
    App(state): App<State>,
    headers: HeaderMap,
    Payload(input): Payload<Credentials>,
) -> Result<Response> {
    authenticate(state, headers, input, Flow::Login).await
}

#[derive(Clone, Copy)]
enum Flow {
    Register,
    Login,
}

/// Fixed windows on arbitrary account names and the entire instance. The
/// global bound also caps the number of new rows an unauthenticated caller
/// can allocate. Rejected credentials consume attempts, successful ones too.
async fn reserve(state: &State, email: &str) -> Result<()> {
    let key = digest::digest(&SHA256, email.as_bytes());
    state
        .db
        .transaction(move |tx, now| {
            tx.execute(
                "DELETE FROM auth_attempts WHERE started_at <= ? OR started_at > ?",
                params![now - 60, now],
            )?;
            for (bucket, cap) in [(&[][..], 240), (key.as_ref(), 10)] {
                if tx.execute(
                    "INSERT INTO auth_attempts VALUES (?,?,1) ON CONFLICT(bucket)
                 DO UPDATE SET attempts=attempts+1 WHERE attempts < ?",
                    params![bucket, now, cap],
                )? == 0
                {
                    return Err(Error::RateLimited);
                }
            }
            Ok(())
        })
        .await
}

async fn authenticate(
    state: State,
    headers: HeaderMap,
    input: Credentials,
    flow: Flow,
) -> Result<Response> {
    // A single malformed HttpOnly cookie cannot be cleared from JavaScript.
    // Fresh credentials may replace it. Multiple cookie values stay ambiguous.
    let previous = match Session::read(&headers) {
        Ok(Some(session)) => Some(session.digest()),
        Ok(None) | Err(Error::Unauthorized) => None,
        Err(error) => return Err(error),
    };
    let email = validation::email(&input.email)?;
    let password = input.password;
    if !(12..=128).contains(&password.len()) {
        return Err(Error::InvalidInput);
    }
    reserve(&state, &email).await?;
    let (id, phc, status) = match flow {
        Flow::Register => {
            let phc = state
                .passwords
                .compute(move || password_hash(password.as_bytes()))
                .await?;
            (Uuid::new_v4().to_string(), phc, StatusCode::CREATED)
        }
        Flow::Login => {
            let lookup = email.clone();
            let record: Option<(String, String)> = state
                .db
                .transaction(move |tx, _| {
                    Ok(tx
                        .query_row(
                            "SELECT id, password_hash FROM accounts WHERE email=?",
                            [lookup],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .optional()?)
                })
                .await?;
            let dummy = state.passwords.dummy.clone();
            let (id, phc) = state
                .passwords
                .compute(move || {
                    let encoded = record
                        .as_ref()
                        .map_or(dummy.as_str(), |(_, phc)| phc.as_str());
                    let hash = PasswordHash::new(encoded).map_err(|_| Error::Unavailable)?;
                    Argon2::default()
                        .verify_password(password.as_bytes(), &hash)
                        .map_err(|_| Error::InvalidCredentials)?;
                    record.ok_or(Error::InvalidCredentials)
                })
                .await?;
            (id, phc, StatusCode::OK)
        }
    };
    let session = Session(Zeroizing::new(random()?));
    let digest = session.digest();
    let user = state
        .db
        .transaction(move |tx, now| {
            if matches!(flow, Flow::Register)
                && tx.execute(
                    "INSERT INTO accounts (id,email,password_hash,created_at) VALUES (?,?,?,?)
             ON CONFLICT(email) DO NOTHING",
                    params![id, email, phc, now],
                )? == 0
            {
                return Err(Error::EmailTaken);
            }
            // Recheck after hashing. A deleted account or changed credential can
            // never authorize a new session from an older in-flight login.
            let plan = tx
                .query_row(
                    "SELECT plan FROM accounts WHERE id=? AND email=? AND password_hash=?",
                    params![id, email, phc],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(Error::InvalidCredentials)?;
            tx.execute("DELETE FROM browser_sessions WHERE expires_at<=?", [now])?;
            if let Some(old) = previous {
                tx.execute(
                    "DELETE FROM browser_sessions WHERE token_hash=?",
                    [old.as_ref()],
                )?;
            }
            tx.execute(
                "INSERT INTO browser_sessions VALUES (?,?,?,?)",
                params![digest.as_ref(), id, now, now + TTL],
            )?;
            Ok(User { id, email, plan })
        })
        .await?;
    let header = cookie(&URL_SAFE_NO_PAD.encode(session.0.as_ref()), TTL)?;
    let account = Account {
        user,
        csrf_token: session.csrf(),
    };
    Ok((status, [(header::SET_COOKIE, header)], Json(account)).into_response())
}
