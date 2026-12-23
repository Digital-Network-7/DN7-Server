//! Same-origin user sessions. The account is resolved inside each transaction.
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
    email: String,
    plan: String,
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
                crate::membership::observe(tx,now)?;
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
    let previous = Session::previous(&headers)?;
    let email = validation::email(&input.email)?;
    let password = input.password;
    if !(12..=128).contains(&password.len()) {
        return Err(Error::InvalidInput);
    }
    reserve(&state, &email).await?;
    let (id, revision, phc, status) = match flow {
        Flow::Register => {
            let phc = state.passwords.hash(password).await?;
            (Uuid::new_v4().to_string(), 1, phc, StatusCode::CREATED)
        }
        Flow::Login => {
            let lookup = email.clone();
            let record: Option<((String, i64), String)> = state
                .db
                .transaction(move |tx, _| {
                    Ok(tx
                        .query_row(
                            "SELECT id, management_version, password_hash FROM accounts WHERE email=? AND suspended=0",
                            [lookup],
                            |row| Ok(((row.get(0)?, row.get(1)?), row.get(2)?)),
                        )
                        .optional()?)
                })
                .await?;
            let ((id, revision), phc) = state.passwords.verify(password, record).await?;
            (id, revision, phc, StatusCode::OK)
        }
    };
    let session = Session::generate()?;
    let digest = session.digest();
    let user = state
        .db
        .transaction(move |tx, now| {
            crate::membership::observe(tx,now)?;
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
            let plan = tx
                .query_row(
                    "SELECT plan FROM accounts WHERE id=? AND email=? AND password_hash=? AND management_version=? AND suspended=0",
                    params![id, email, phc, revision],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(Error::InvalidCredentials)?;
            tx.execute("DELETE FROM browser_sessions WHERE expires_at<=?", [now])?;
            if let Some(old) = previous {
                tx.execute("DELETE FROM browser_sessions WHERE token_hash=?", [old.as_ref()])?;
            }
            tx.execute("INSERT INTO browser_sessions VALUES (?,?,?,?)", params![digest.as_ref(), id, now, now + TTL])?;
            Ok(User { id, email, plan })
        })
        .await?;
    let header = session.header(TTL)?;
    let account = Account {
        user,
        csrf_token: session.csrf(),
    };
    Ok((status, [(header::SET_COOKIE, header)], Json(account)).into_response())
}
