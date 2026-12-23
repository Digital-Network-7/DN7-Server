//! A short-lived privileged session is always checked against the current
//! operator revision. Login and privilege changes cannot race each other.
use super::{
    Operator,
    audit::{Action, Event},
    valid_name, valid_password,
};
use crate::{
    State,
    error::{Error, Result},
    session::Token,
    store::Registry,
    web::Payload,
};
use axum::{
    Json,
    extract::State as App,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use ring::digest::{SHA256, digest};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const TTL: i64 = 30 * 60;
const IDLE: i64 = 15 * 60;
pub(super) type Admin = Token<true>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    username: String,
    password: Zeroizing<String>,
}

#[derive(Serialize)]
pub(super) struct Authenticated {
    operator: Operator,
    csrf_token: String,
    expires_at: i64,
}

async fn reserve(state: &State, username: &str) -> Result<()> {
    let key = digest(&SHA256, username.as_bytes());
    state
        .db
        .transaction(move |tx, now| {
            tx.execute("DELETE FROM admin_attempts WHERE started_at<=?", [now - 60])?;
            for (bucket, cap) in [(&[][..], 60), (key.as_ref(), 8)] {
                if tx.execute(
                    "INSERT INTO admin_attempts VALUES(?,?,1) ON CONFLICT(bucket)
          DO UPDATE SET attempts=attempts+1 WHERE attempts<?",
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

pub(super) async fn login(
    App(state): App<State>,
    headers: HeaderMap,
    Payload(input): Payload<Credentials>,
) -> Result<Response> {
    if !valid_name(&input.username) || !valid_password(&input.password) {
        return Err(Error::InvalidInput);
    }
    let prior = Admin::previous(&headers)?;
    reserve(&state, &input.username).await?;
    let username = input.username;
    let record: Option<((String, i64), String)> = state
        .db
        .transaction(move |tx, _| {
            Ok(tx
                .query_row("SELECT id,version,password_hash FROM admin_operators WHERE username=? AND enabled=1", [username], |r| {
                    Ok(((r.get(0)?, r.get(1)?), r.get(2)?))
                })
                .optional()?)
        })
        .await?;
    let verified = state.passwords.verify(input.password, record).await;
    let valid = match verified {
        Ok(record) => Some(record),
        Err(Error::InvalidCredentials) => None,
        Err(e) => return Err(e),
    };
    let session = Admin::generate()?;
    let digest = session.digest();
    let account = state
        .db
        .transaction(move |tx, now| {
            let event = Event::new(Action::Login);
            let operator = match valid {
                Some(((id, version), hash)) => tx
                    .query_row(
                        "SELECT id,username,role,enabled,version FROM admin_operators
          WHERE id=? AND enabled=1 AND version=? AND password_hash=?",
                        params![id, version, hash],
                        Operator::read,
                    )
                    .optional()?,
                None => None,
            };
            let Some(operator) = operator else {
                event.record(tx, now, None, "denied")?;
                return Ok(None);
            };
            tx.execute(
                "DELETE FROM admin_sessions WHERE expires_at<=? OR last_seen_at<=? OR issued_at>?",
                params![now, now - IDLE, now],
            )?;
            if let Some(old) = prior {
                tx.execute("DELETE FROM admin_sessions WHERE token_hash=?", [old.as_ref()])?;
            }
            let expires_at = now + TTL;
            tx.execute(
                "INSERT INTO admin_sessions(token_hash,operator_id,revision,issued_at,last_seen_at,expires_at)
      VALUES(?,?,?,?,?,?)",
                params![digest.as_ref(), operator.id, operator.version, now, now, expires_at],
            )?;
            event.record(tx, now, Some(&operator.id), "ok")?;
            Ok(Some((operator, expires_at)))
        })
        .await?;
    let (operator, expires_at) = account.ok_or(Error::InvalidCredentials)?;
    let account = Authenticated {
        operator,
        csrf_token: session.csrf(),
        expires_at,
    };
    Ok(([(header::SET_COOKIE, session.header(TTL)?)], Json(account)).into_response())
}

impl Admin {
    pub(super) async fn authorize<T, F>(&self, state: &State, event: Event, execute: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, &mut Registry, i64, Operator, &mut Event) -> Result<T>
            + Send
            + 'static,
    {
        self.authorize_projected(state, event, execute, |_, _, _| Ok(()))
            .await
    }

    pub(super) async fn authorize_projected<T, F>(
        &self,
        state: &State,
        mut event: Event,
        execute: F,
        project: crate::store::Projection<Result<T>>,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, &mut Registry, i64, Operator, &mut Event) -> Result<T>
            + Send
            + 'static,
    {
        let key = self.digest();
        state
            .db
            .coordinated_projected(move |tx, now, registry| {
                let operator = tx
                    .query_row(
                        "SELECT o.id,o.username,o.role,o.enabled,o.version FROM admin_sessions s
            JOIN admin_operators o ON s.operator_id=o.id AND s.revision=o.version AND o.enabled=1
            WHERE token_hash=? AND issued_at<=? AND last_seen_at<=? AND last_seen_at>? AND expires_at>?",
                        params![key.as_ref(), now, now, now - IDLE, now],
                        Operator::read,
                    )
                    .optional()?
                    .ok_or(Error::Unauthorized)?;
                crate::membership::observe(tx,now)?;
                let actor = operator.id.clone();
                if !event.action.allowed(operator.role) {
                    event.record(tx, now, Some(&actor), "denied")?;
                    return Ok(Err(Error::Forbidden));
                }
                tx.execute("UPDATE admin_sessions SET last_seen_at=? WHERE token_hash=?", params![now, key.as_ref()])?;
                // A rejected operation must leave no partial writes yet still be
                // auditable. Infrastructure failures abort the entire outer transaction.
                tx.execute_batch("SAVEPOINT admin_request")?;
                let result = execute(tx, registry, now, operator, &mut event);
                let outcome = match &result {
                    Ok(_) => "ok",
                    Err(Error::Unavailable) => return Err(Error::Unavailable),
                    Err(Error::Forbidden | Error::NotFound) => "denied",
                    Err(Error::OperationConflict | Error::VersionConflict) => "conflict",
                    Err(_) => "invalid",
                };
                if result.is_err() {
                    tx.execute_batch("ROLLBACK TO admin_request")?
                }
                tx.execute_batch("RELEASE admin_request")?;
                if result.is_err() || !matches!(event.action, Action::Me | Action::Overview) {
                    event.record(tx, now, Some(&actor), outcome)?;
                }
                Ok(result)
            },project)
            .await?
    }
}

pub(super) async fn me(App(state): App<State>, session: Admin) -> Result<Json<Authenticated>> {
    let key = session.digest();
    let csrf_token = session.csrf();
    let info = session
        .authorize(
            &state,
            Event::new(Action::Me),
            move |tx, _, _, operator, _| {
                let expires_at = tx.query_row(
                    "SELECT expires_at FROM admin_sessions WHERE token_hash=?",
                    [key.as_ref()],
                    |r| r.get(0),
                )?;
                Ok(Authenticated {
                    operator,
                    csrf_token,
                    expires_at,
                })
            },
        )
        .await?;
    Ok(Json(info))
}

pub(super) async fn logout(App(state): App<State>, session: Admin) -> Result<Response> {
    let key = session.digest();
    session
        .authorize(&state, Event::new(Action::Logout), move |tx, _, _, _, _| {
            tx.execute(
                "DELETE FROM admin_sessions WHERE token_hash=?",
                [key.as_ref()],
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
