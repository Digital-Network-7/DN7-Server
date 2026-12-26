//! Browser login management. Only public, independently assigned labels go
//! on the wire. The cookie hash stays in the serialized account transaction.
use super::{Session, State, authorized_plan, check_password_length, credentials, reserve};
use crate::{
    error::{Error, Result},
    web::{After, Id, Payload, canonical_id},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{State as App, rejection::BytesRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const PAGE: usize = 25;
const SELECT: &str = "SELECT l.public_id,l.browser,l.platform,s.issued_at,s.expires_at
    FROM browser_sessions s JOIN browser_login_details l USING(token_hash)
    WHERE s.owner_id=?1 AND s.issued_at<=?2 AND s.expires_at>?2";

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/account/logins", get(list))
        .route("/api/v1/account/logins/{id}", delete(revoke))
        .route("/api/v1/account/logins/revoke-others", post(others))
        .route("/api/v1/account/password", put(change))
}

// Whitelist coarse, unverified display hints. Never persist or echo the
// supplied string, version numbers, device model, IP or forwarding headers.
pub(super) struct Hints {
    browser: &'static str,
    platform: &'static str,
}
impl Hints {
    pub(super) fn read(headers: &HeaderMap) -> Self {
        let mut values = headers.get_all(header::USER_AGENT).iter();
        let ua = values
            .next()
            .filter(|v| v.as_bytes().len() <= 1024 && values.next().is_none())
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let has = |keys: &[&str]| keys.iter().any(|k| ua.contains(k));
        let browser = if has(&["Edg/", "EdgA/", "EdgiOS/"]) {
            "edge"
        } else if has(&["Firefox/", "FxiOS/"]) {
            "firefox"
        } else if has(&["OPR/", "SamsungBrowser/", "; wv)"]) {
            "other"
        } else if has(&["Chrome/", "CriOS/"]) {
            "chrome"
        } else if has(&["Safari/"]) && has(&["Version/"]) {
            "safari"
        } else {
            "other"
        };
        let platform = if has(&["iPhone", "iPad", "iPod"]) {
            "ios"
        } else if has(&["Android"]) {
            "android"
        } else if has(&["Windows NT"]) {
            "windows"
        } else if has(&["Macintosh", "Mac OS X"]) {
            "macos"
        } else if has(&["Linux"]) {
            "linux"
        } else {
            "other"
        };
        Self { browser, platform }
    }

    pub(super) fn save(self, tx: &Transaction<'_>, hash: &[u8]) -> Result<()> {
        tx.execute(
            "INSERT INTO browser_login_details(token_hash,public_id,browser,platform) VALUES(?,?,?,?)",
            params![hash, Uuid::new_v4().to_string(), self.browser, self.platform],
        )?;
        Ok(())
    }
}

#[derive(Serialize)]
struct Login {
    id: String,
    browser: String,
    platform: String,
    issued_at: i64,
    expires_at: i64,
}
impl Login {
    fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            browser: row.get(1)?,
            platform: row.get(2)?,
            issued_at: row.get(3)?,
            expires_at: row.get(4)?,
        })
    }
    fn check(&self) -> Result<()> {
        canonical_id(&self.id).map_err(|_| Error::Unavailable)?;
        if self.issued_at <= 0
            || self.issued_at.checked_add(super::TTL) != Some(self.expires_at)
            || self.expires_at > 9_007_199_254_740_991
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Page {
    current: Login,
    others: Vec<Login>,
    next_cursor: Option<String>,
}

async fn list(App(state): App<State>, session: Session, After(after): After) -> Result<Json<Page>> {
    session
        .coordinated(&state, move |tx, user, hash, now, _| {
            let current = tx.query_row(
                &format!("{SELECT} AND s.token_hash=?3"),
                params![user.id, now, hash.as_ref()],
                Login::row,
            )?;
            current.check()?;
            // Resolve the keyset cursor under the same owner's active logins.
            // A retired cursor requires a fresh list, never a guessed offset.
            let before = if after.is_empty() {
                now
            } else {
                tx.query_row(
                    &format!("{SELECT} AND s.token_hash<>?3 AND l.public_id=?4"),
                    params![user.id, now, hash.as_ref(), after],
                    |row| row.get::<_, i64>(3),
                )
                .optional()?
                .ok_or(Error::VersionConflict)?
            };
            let mut query = tx.prepare_cached(&format!(
                "{SELECT} AND s.token_hash<>?3
               AND (s.issued_at<?4 OR (s.issued_at=?4 AND l.public_id>?5))
             ORDER BY s.issued_at DESC,l.public_id ASC LIMIT ?6"
            ))?;
            let mut others = query
                .query_map(
                    params![user.id, now, hash.as_ref(), before, after, PAGE + 1],
                    Login::row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for row in &others {
                row.check()?;
            }
            let next_cursor = (others.len() > PAGE).then(|| others[PAGE - 1].id.clone());
            others.truncate(PAGE);
            Ok(Json(Page {
                current,
                others,
                next_cursor,
            }))
        })
        .await
}

async fn revoke(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    body: std::result::Result<Bytes, BytesRejection>,
) -> Result<StatusCode> {
    let body = body.map_err(|e| match e.status() {
        StatusCode::PAYLOAD_TOO_LARGE => Error::PayloadTooLarge,
        _ => Error::InvalidInput,
    })?;
    if !body.is_empty() {
        return Err(Error::InvalidInput);
    }
    session
        .coordinated(&state, move |tx, user, hash, now, _| {
            let current = tx
                .query_row(
                    "SELECT s.token_hash=?1 FROM browser_sessions s
             JOIN browser_login_details l USING(token_hash)
             WHERE s.owner_id=?2 AND l.public_id=?3 AND s.issued_at<=?4 AND s.expires_at>?4",
                    params![hash.as_ref(), user.id, id, now],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?
                .ok_or(Error::NotFound)?;
            if current {
                return Err(Error::OperationConflict);
            }
            let removed = tx.execute(
                "DELETE FROM browser_sessions WHERE owner_id=? AND token_hash<>?
             AND token_hash=(SELECT token_hash FROM browser_login_details WHERE public_id=?)",
                params![user.id, hash.as_ref(), id],
            )?;
            if removed != 1 {
                return Err(Error::NotFound);
            }
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    current_password: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    current_password: Zeroizing<String>,
    new_password: Zeroizing<String>,
}

async fn others(
    App(state): App<State>,
    session: Session,
    Payload(input): Payload<Verification>,
) -> Result<StatusCode> {
    secure(&state, &session, input.current_password, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change(
    App(state): App<State>,
    session: Session,
    Payload(input): Payload<Change>,
) -> Result<Response> {
    check_password_length(&input.new_password)?;
    if input.current_password == input.new_password {
        return Err(Error::InvalidInput);
    }
    let clear = session.header(0)?;
    secure(
        &state,
        &session,
        input.current_password,
        Some(input.new_password),
    )
    .await?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}

// Recheck the live session and both account epochs in the writer transaction.
// This proof never leaves the current request and cannot authorize another UID.
pub(crate) struct CurrentPassword {
    version: super::LoginVersion,
    email: String,
    phc: String,
}
impl CurrentPassword {
    pub(crate) fn check(&self, tx: &Transaction<'_>, user: &super::User) -> Result<()> {
        if user.id != self.version.id || user.email != self.email {
            return Err(Error::Unauthorized);
        }
        authorized_plan(tx, &self.version, &self.email, &self.phc).map_err(|e| match e {
            Error::InvalidCredentials => Error::VersionConflict,
            other => other,
        })?;
        Ok(())
    }
}

pub(crate) async fn verify_current(
    state: &State,
    session: &Session,
    password: Zeroizing<String>,
) -> Result<CurrentPassword> {
    check_password_length(&password)?;
    let (email, record) = session
        .access(state, |tx, user| {
            let record = credentials(tx, &user.email)?.ok_or(Error::Unauthorized)?;
            if record.0.id != user.id {
                return Err(Error::Unauthorized);
            }
            Ok((user.email, record))
        })
        .await?;
    reserve(state, &email, super::Window::Recheck).await?;
    let (version, phc) = state
        .passwords
        .verify(password, Some(record))
        .await
        .map_err(|e| match e {
            Error::InvalidCredentials => Error::CurrentPasswordInvalid,
            other => other,
        })?;
    Ok(CurrentPassword {
        version,
        email,
        phc,
    })
}

async fn secure(
    state: &State,
    session: &Session,
    password: Zeroizing<String>,
    replacement: Option<Zeroizing<String>>,
) -> Result<()> {
    let proof = verify_current(state, session, password).await?;
    let next = match replacement {
        Some(value) => Some(state.passwords.hash(value).await?),
        None => None,
    };
    session
        .coordinated(state, move |tx, user, hash, _, _| {
            proof.check(tx, &user)?;
            match next {
                Some(phc) => retire_all(tx, &user.id, Some(&phc)),
                None => retire(tx, &user.id, None, Some(hash.as_ref())),
            }
        })
        .await
}

/// Revoke all ordinary sessions and fence password verification already in
/// the worker pool. Call in the very same transaction as the account change.
pub(crate) fn retire_all(
    tx: &Transaction<'_>,
    owner: &str,
    replacement: Option<&str>,
) -> Result<()> {
    retire(tx, owner, replacement, None)
}

fn retire(
    tx: &Transaction<'_>,
    owner: &str,
    replacement: Option<&str>,
    keep: Option<&[u8]>,
) -> Result<()> {
    let changed = tx.execute(
        "UPDATE accounts SET login_epoch=login_epoch+1, password_hash=coalesce(?1,password_hash)
         WHERE id=?2 AND login_epoch<9007199254740991",
        params![replacement, owner],
    )?;
    if changed != 1 {
        return Err(Error::OperationConflict);
    }
    tx.execute(
        "DELETE FROM browser_sessions WHERE owner_id=?1 AND (?2 IS NULL OR token_hash<>?2)",
        params![owner, keep],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unverified_hints_are_bounded_and_never_guess_from_ambiguous_values() {
        let values = [
            (
                "iPhone OS like Mac OS X CriOS/100 Safari/1",
                "chrome",
                "ios",
            ),
            ("Macintosh Version/17 Safari/1", "safari", "macos"),
            ("Linux Firefox/2", "firefox", "linux"),
            ("Windows NT Chrome/1 Edg/2", "edge", "windows"),
            ("Linux Android Chrome/1; wv)", "other", "android"),
            ("future browser", "other", "other"),
        ];
        for (ua, want_browser, want_platform) in values {
            let mut headers = HeaderMap::new();
            headers.insert(header::USER_AGENT, ua.parse().unwrap());
            let got = Hints::read(&headers);
            assert_eq!((got.browser, got.platform), (want_browser, want_platform));
            headers.append(header::USER_AGENT, "Firefox/2".parse().unwrap());
            let got = Hints::read(&headers);
            assert_eq!((got.browser, got.platform), ("other", "other"));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::USER_AGENT,
            "Linux Chrome/123".repeat(100).parse().unwrap(),
        );
        let got = Hints::read(&headers);
        assert_eq!((got.browser, got.platform), ("other", "other"));
    }

    #[test]
    fn a_verification_captured_before_retirement_cannot_issue_a_late_login() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::store::test_schema(&db);
        let tx = db.transaction().unwrap();
        let email = "old@example.invalid";
        tx.execute(
            "INSERT INTO accounts(id,email,password_hash,created_at) VALUES('old',?,'test',123)",
            [email],
        )
        .unwrap();
        let (captured, phc) = credentials(&tx, email).unwrap().unwrap();
        assert_eq!(
            authorized_plan(&tx, &captured, email, &phc).unwrap(),
            "free"
        );
        // Revoke-others does not change the password or operator revision.
        tx.execute("UPDATE accounts SET login_epoch=login_epoch+1", [])
            .unwrap();
        assert_eq!(
            authorized_plan(&tx, &captured, email, &phc),
            Err(Error::InvalidCredentials)
        );
        let (current, _) = credentials(&tx, email).unwrap().unwrap();
        assert_eq!(authorized_plan(&tx, &current, email, &phc).unwrap(), "free");
        tx.execute("UPDATE accounts SET password_hash='other'", [])
            .unwrap();
        assert_eq!(
            authorized_plan(&tx, &current, email, &phc),
            Err(Error::InvalidCredentials)
        );
        tx.execute(
            "UPDATE accounts SET password_hash='test',management_version=management_version+1",
            [],
        )
        .unwrap();
        assert_eq!(
            authorized_plan(&tx, &current, email, &phc),
            Err(Error::InvalidCredentials)
        );
    }
}
