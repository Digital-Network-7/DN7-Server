//! Same-origin user sessions. The account is resolved inside each transaction.
pub(crate) mod names;
pub(crate) mod protection;
pub(crate) mod security;
pub(crate) mod signup;
pub(crate) mod time;
pub(crate) use crate::session::Session;
use crate::{
    State,
    error::{Error, Result},
    validation,
    web::Payload,
};
use axum::{
    Json,
    extract::State as App,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use ring::digest::{self, SHA256};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;
const TTL: i64 = 24 * 60 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credentials {
    email: String,
    password: Zeroizing<String>,
}

#[derive(Serialize)]
pub(crate) struct User {
    pub(crate) id: String,
    pub(crate) email: String,
    pub(crate) plan: String,
}

#[derive(Serialize)]
pub(crate) struct Account {
    user: User,
    csrf_token: String,
}

impl Session {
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
                &mut crate::store::Registry,
            ) -> Result<T>
            + Send
            + 'static,
    {
        let hash = self.digest();
        state
            .db
            .coordinated(move |tx, now, registry| {
                crate::membership::observe(tx, now)?;
                let user = tx
                    .query_row(
                        "SELECT a.id, a.email, a.plan FROM browser_sessions s
                 JOIN accounts a ON a.id = s.owner_id
                 WHERE s.token_hash = ? AND s.issued_at <= ? AND s.expires_at > ? AND a.suspended=0",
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

pub(crate) async fn me(App(state): App<State>, session: Session) -> Result<Json<Account>> {
    let user = session.access(&state, |_, user| Ok(user)).await?;
    Ok(Json(Account {
        user,
        csrf_token: session.csrf(),
    }))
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
        [(header::SET_COOKIE, session.header(0)?)],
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

enum Window {
    SignIn,
    Recheck,
}

/// Preserve the empty and 32-byte buckets for login and registration. An
/// authenticated recheck has disjoint one- and 33-byte buckets and requires
/// the same browser cookie and CSRF protection as the eventual operation.
async fn reserve(state: &State, email: &str, window: Window) -> Result<()> {
    let (scope, total, personal): (&[u8], i64, i64) = match window {
        Window::SignIn => (&[], 240, 10),
        Window::Recheck => (&[1], 60, 5),
    };
    let key = [scope, digest::digest(&SHA256, email.as_bytes()).as_ref()].concat();
    state
        .db
        .transaction(move |tx, now| reserve_attempts(tx, now, &[(scope, total), (&key, personal)]))
        .await
}

/// Keep the budgets separate and charge them in the caller's transaction.
/// A backward wall clock cannot clear a still-active minute.
fn reserve_attempts(tx: &Transaction<'_>, now: i64, limits: &[(&[u8], i64)]) -> Result<()> {
    tx.execute(
        "DELETE FROM auth_attempts WHERE started_at <= ?",
        [now - 60],
    )?;
    for &(bucket, cap) in limits {
        if tx.execute(
            "INSERT INTO auth_attempts VALUES(?,?,1) ON CONFLICT(bucket)
             DO UPDATE SET attempts=attempts+1 WHERE attempts < ?",
            params![bucket, now, cap],
        )? != 1
        {
            return Err(Error::RateLimited);
        }
    }
    Ok(())
}

fn check_password_length(password: &str) -> Result<()> {
    if !(12..=128).contains(&password.len()) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

// Both sign-in and reauthentication use the same optimistic check after
// hashing outside the database owner. Neither counter replaces the other.
struct LoginVersion {
    id: String,
    management: i64,
    epoch: i64,
}

fn credentials(tx: &Transaction<'_>, email: &str) -> Result<Option<(LoginVersion, String)>> {
    let record = tx
        .query_row(
            "SELECT id, management_version, login_epoch, password_hash
         FROM accounts WHERE email=? AND suspended=0",
            [email],
            |row| {
                let version = LoginVersion {
                    id: row.get(0)?,
                    management: row.get(1)?,
                    epoch: row.get(2)?,
                };
                Ok((version, row.get(3)?))
            },
        )
        .optional()?;
    Ok(record)
}

fn authorized_plan(
    tx: &Transaction<'_>,
    version: &LoginVersion,
    email: &str,
    phc: &str,
) -> Result<String> {
    tx.query_row(
        "SELECT plan FROM accounts WHERE id=? AND email=? AND password_hash=?
           AND management_version=? AND login_epoch=? AND suspended=0",
        params![version.id, email, phc, version.management, version.epoch],
        |row| row.get(0),
    )
    .optional()?
    .ok_or(Error::InvalidCredentials)
}

async fn authenticate(
    state: State,
    headers: HeaderMap,
    input: Credentials,
    flow: Flow,
) -> Result<Response> {
    let previous = Session::previous(&headers)?;
    let email = match flow {
        Flow::Register => names::external(&input.email)?,
        Flow::Login => validation::email(&input.email)?,
    };
    let password = input.password;
    check_password_length(&password)?;
    let hints = security::Hints::read(&headers);
    reserve(&state, &email, Window::SignIn).await?;
    let (version, phc, status) = match flow {
        Flow::Register => {
            let phc = state.passwords.hash(password).await?;
            (
                LoginVersion {
                    id: Uuid::new_v4().to_string(),
                    management: 1,
                    epoch: 1,
                },
                phc,
                StatusCode::CREATED,
            )
        }
        Flow::Login => {
            let lookup = email.clone();
            let record = state
                .db
                .transaction(move |tx, _| credentials(tx, &lookup))
                .await?;
            let (version, phc) = state.passwords.verify(password, record).await?;
            (version, phc, StatusCode::OK)
        }
    };
    let session = Session::generate()?;
    let digest = session.digest();
    let user = state
        .db
        .transaction(move |tx, now| {
            crate::membership::observe(tx, now)?;
            let id = &version.id;
            if matches!(flow, Flow::Register)
                && tx.execute(
                    "INSERT INTO accounts (id,email,password_hash,created_at,membership_started_at) VALUES (?1,?2,?3,?4,?4)
             ON CONFLICT(email) DO NOTHING",
                    params![id, email, phc, now],
                )? == 0
            {
                return Err(Error::EmailTaken);
            }
            // Recheck after hashing. A deleted account or changed credential can
            // never authorize a new session from an older in-flight login.
            let plan = authorized_plan(tx, &version, &email, &phc)?;
            time::issue(tx, now)?;
            if let Some(old) = previous {
                tx.execute("DELETE FROM browser_sessions WHERE token_hash=?", [old.as_ref()])?;
            }
            tx.execute(
                "INSERT INTO browser_sessions VALUES (?,?,?,?)",
                params![digest.as_ref(), id, now, now + TTL],
            )?;
            hints.save(tx, digest.as_ref())?;
            Ok(User { id: version.id, email, plan })
        })
        .await?;
    let header = session.header(TTL)?;
    let account = Account {
        user,
        csrf_token: session.csrf(),
    };
    Ok((status, [(header::SET_COOKIE, header)], Json(account)).into_response())
}
