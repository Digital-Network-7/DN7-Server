//! The mailbox second factor is distinct from a DN7 login. Never store a
//! TOTP seed in plaintext or replay a recovery-code delivery on refresh.
use super::{Session, security, time};
use crate::{
    State,
    error::{Error, Result},
    mail::Keys,
    passwords::random,
    web::{Payload, canonical_id},
};
use axum::{
    Extension, Json, Router,
    extract::State as App,
    http::StatusCode,
    routing::{get, post},
};
use data_encoding::BASE32_NOPAD;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use totp_rs::{Builder, Secret};
use uuid::Uuid;
use zeroize::Zeroizing;

const WINDOW: i64 = 600;
pub(crate) const UNLOCK: i64 = 600;
const MAX_ATTEMPTS: i64 = 5;

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/account/protection", get(status))
        .route("/api/v1/account/protection/setup", post(setup))
        .route("/api/v1/account/protection/enroll", post(enroll))
        .route("/api/v1/account/protection/unlock", post(unlock))
        .route("/api/v1/account/protection/lock", post(lock))
        .route("/api/v1/account/recovery/confirm", post(confirm))
        .route("/api/v1/account/recovery/replace", post(replace))
}

#[derive(Serialize)]
struct Status {
    authenticator: bool,
    recovery_confirmed: bool,
    remaining_codes: u8,
    unlocked_until: Option<i64>,
    observed_at: i64,
}

pub(crate) fn unlocked_until(
    tx: &Transaction<'_>,
    owner: &str,
    hash: &[u8],
    now: i64,
) -> Result<Option<i64>> {
    Ok(tx
        .query_row(
            "SELECT min(u.verified_at+?4,s.expires_at) FROM mail_unlocks u
        JOIN recovery_batches b ON b.id=u.batch_id
        JOIN browser_sessions s ON s.token_hash=u.session_hash AND s.owner_id=b.owner_id
        WHERE b.owner_id=?1 AND b.confirmed_at<=?3 AND u.session_hash=?2
          AND u.verified_at<=?3 AND u.verified_at+?4>?3 AND s.issued_at<=?3 AND s.expires_at>?3",
            params![owner, hash, now, UNLOCK],
            |r| r.get(0),
        )
        .optional()?)
}
fn state_of(tx: &Transaction<'_>, owner: &str, hash: &[u8], now: i64) -> Result<Status> {
    time::issue(tx, now)?;
    let (authenticator, recovery_confirmed, remaining_codes) = tx
        .query_row(
            "SELECT f.owner_id IS NOT NULL,
                coalesce(b.confirmed_at<=?2,0),
                (SELECT count(*) FROM recovery_codes c WHERE c.batch_id=b.id
                 AND b.confirmed_at<=?2 AND c.used_at IS NULL)
         FROM address_profiles p LEFT JOIN account_factors f USING(owner_id)
         LEFT JOIN recovery_batches b USING(owner_id)
         WHERE p.owner_id=?1 AND p.verified_at<=?2",
            params![owner, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(Status {
        authenticator,
        recovery_confirmed,
        remaining_codes,
        unlocked_until: unlocked_until(tx, owner, hash, now)?,
        observed_at: now,
    })
}

async fn status(App(state): App<State>, session: Session) -> Result<Json<Status>> {
    session
        .coordinated(&state, |tx, user, hash, now, _| {
            state_of(tx, &user.id, hash.as_ref(), now).map(Json)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    current_password: Zeroizing<String>,
}
#[derive(Serialize)]
struct Setup {
    challenge_id: String,
    secret: Zeroizing<String>,
    expires_at: i64,
}

async fn setup(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Payload(input): Payload<Password>,
) -> Result<Json<Setup>> {
    let proof = security::verify_current(&state, &session, input.current_password).await?;
    let raw = Zeroizing::new(random::<20>()?);
    let id = Uuid::new_v4().to_string();
    session
        .coordinated(&state, move |tx, user, hash, now, _| {
            proof.check(tx, &user)?;
            if state_of(tx, &user.id, hash.as_ref(), now)?.authenticator {
                return Err(Error::OperationConflict);
            }
            let sealed = keys.protect_factor(&user.id, raw.as_slice())?;
            tx.execute(
                "DELETE FROM factor_setup WHERE issued_at<=?",
                [now - WINDOW],
            )?;
            tx.execute(
                "INSERT INTO factor_setup(owner_id,session_hash,challenge,secret,issued_at)
             VALUES(?,?,?,?,?) ON CONFLICT(owner_id) DO UPDATE SET
             session_hash=excluded.session_hash,challenge=excluded.challenge,secret=excluded.secret,
             issued_at=excluded.issued_at,attempts=0",
                params![user.id, hash.as_ref(), id, sealed, now],
            )?;
            Ok(Json(Setup {
                challenge_id: id,
                secret: Zeroizing::new(BASE32_NOPAD.encode(raw.as_slice())),
                expires_at: now + WINDOW,
            }))
        })
        .await
}

// Store the matched step instead of the six digits. Do not accept the same
// time step twice, even if a different action or browser submits it.
fn verified_step(
    keys: &Keys,
    owner: &str,
    sealed: Vec<u8>,
    code: &str,
    now: i64,
) -> Result<Option<i64>> {
    if code.len() != 6 || !code.bytes().all(|v| v.is_ascii_digit()) {
        return Ok(None);
    }
    let secret = keys.open_factor(owner, sealed)?;
    let totp = Builder::new()
        .with_secret(Secret::from(secret.as_slice()))
        .with_skew(1)
        .build()
        .map_err(|_| Error::Unavailable)?;
    Ok(totp
        .check(code, now.try_into().map_err(|_| Error::BrowserClockBehind)?)
        .and_then(|v| v.try_into().ok()))
}

fn attempt(tx: &Transaction<'_>, owner: &str, now: i64) -> Result<()> {
    time::issue(tx, now)?;
    let bucket = format!("dn7:factor:{owner}");
    super::reserve_attempts(tx, now, &[(bucket.as_bytes(), MAX_ATTEMPTS)])
}

/// A false result must commit the bounded attempt. Never turn that result
/// into a transaction error until after the writer has committed.
pub(crate) fn consume_step(
    tx: &Transaction<'_>,
    keys: &Keys,
    owner: &str,
    code: &str,
    now: i64,
) -> Result<bool> {
    attempt(tx, owner, now)?;
    let Some(sealed) = tx
        .query_row(
            "SELECT secret FROM account_factors WHERE owner_id=? AND bound_at<=?",
            params![owner, now],
            |r| r.get(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    let Some(step) = verified_step(keys, owner, sealed, code, now)? else {
        return Ok(false);
    };
    Ok(tx.execute(
        "UPDATE account_factors SET last_step=?1 WHERE owner_id=?2 AND last_step<?1",
        params![step, owner],
    )? == 1)
}

#[derive(Serialize)]
struct Pack {
    batch_id: String,
    codes: Vec<Zeroizing<String>>,
    confirmation: Zeroizing<String>,
    expires_at: i64,
}
fn proof_input(batch: &str, kind: &str, code: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("DN7:recovery:v1:{batch}:{kind}:{code}"))
}
/// A confirmed recovery code is charged exactly once in the same
/// transaction as the operation it authorizes. Never refund cancellation.
pub(super) fn consume_recovery(
    tx: &Transaction<'_>,
    keys: &Keys,
    owner: &str,
    batch: &str,
    code: &str,
    now: i64,
) -> Result<bool> {
    let normalized = Zeroizing::new(code.to_ascii_uppercase());
    if normalized.len() != 26
        || !normalized
            .bytes()
            .all(|c| c.is_ascii_uppercase() || matches!(c, b'2'..=b'7'))
    {
        return Ok(false);
    }
    let tag = keys.tag(proof_input(batch, "recover", &normalized).as_bytes());
    Ok(tx.execute(
        "UPDATE recovery_codes SET used_at=?1 WHERE batch_id=?2 AND tag=?3 AND used_at IS NULL
         AND EXISTS(SELECT 1 FROM recovery_batches WHERE id=?2 AND owner_id=?4 AND confirmed_at<=?1)",
        params![now,batch,tag.as_ref(),owner],
    )?==1)
}

fn issue(tx: &Transaction<'_>, keys: &Keys, owner: &str, hash: &[u8], now: i64) -> Result<Pack> {
    let batch_id = Uuid::new_v4().to_string();
    let confirmation = Zeroizing::new(BASE32_NOPAD.encode(&random::<10>()?));
    let tag = keys.tag(proof_input(&batch_id, "confirm", &confirmation).as_bytes());
    // Replacing a batch invalidates the old codes, old confirmation and all
    // inbox unlocks in the same transaction. Issuance is never a read.
    tx.execute("DELETE FROM recovery_batches WHERE owner_id=?", [owner])?;
    tx.execute(
        "INSERT INTO recovery_batches(owner_id,id,session_hash,issued_at,tag)
        VALUES(?,?,?,?,?)",
        params![owner, batch_id, hash, now, tag.as_ref()],
    )?;
    let mut codes = Vec::with_capacity(10);
    for _ in 0..10 {
        let code = Zeroizing::new(BASE32_NOPAD.encode(&random::<16>()?));
        let tag = keys.tag(proof_input(&batch_id, "recover", &code).as_bytes());
        tx.execute(
            "INSERT INTO recovery_codes(batch_id,tag) VALUES(?,?)",
            params![batch_id, tag.as_ref()],
        )?;
        codes.push(code)
    }
    Ok(Pack {
        batch_id,
        codes,
        confirmation,
        expires_at: now + WINDOW,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enroll {
    challenge_id: String,
    code: Zeroizing<String>,
}
async fn enroll(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Payload(input): Payload<Enroll>,
) -> Result<Json<Pack>> {
    let id = canonical_id(&input.challenge_id)?;
    let pack = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            attempt(tx, &user.id, now)?;
            let secret = tx
                .query_row(
                    "SELECT secret FROM factor_setup
                 WHERE owner_id=?1 AND challenge=?2 AND session_hash=?3
                 AND issued_at<=?4 AND issued_at+?5>?4 AND attempts<?6",
                    params![user.id, id, hash.as_ref(), now, WINDOW, MAX_ATTEMPTS],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            let Some(sealed) = secret else {
                return Ok(None);
            };
            let Some(step) = verified_step(&keys, &user.id, sealed.clone(), &input.code, now)?
            else {
                tx.execute(
                    "UPDATE factor_setup SET attempts=attempts+1 WHERE owner_id=?",
                    [user.id],
                )?;
                return Ok(None);
            };
            tx.execute("DELETE FROM factor_setup WHERE owner_id=?", [&user.id])?;
            tx.execute(
                "INSERT INTO account_factors(owner_id,secret,bound_at,last_step) VALUES(?,?,?,?)",
                params![user.id, sealed, now, step],
            )?;
            issue(tx, &keys, &user.id, hash.as_ref(), now).map(Some)
        })
        .await?;
    pack.map(Json).ok_or(Error::VerificationInvalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replace {
    current_password: Zeroizing<String>,
    code: Zeroizing<String>,
}
async fn replace(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Payload(input): Payload<Replace>,
) -> Result<Json<Pack>> {
    let proof = security::verify_current(&state, &session, input.current_password).await?;
    let pack = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            proof.check(tx, &user)?;
            if !consume_step(tx, &keys, &user.id, &input.code, now)? {
                return Ok(None);
            }
            issue(tx, &keys, &user.id, hash.as_ref(), now).map(Some)
        })
        .await?;
    pack.map(Json).ok_or(Error::VerificationInvalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    batch_id: String,
    confirmation: Zeroizing<String>,
}
fn authorize(tx: &Transaction<'_>, hash: &[u8], batch: &str, now: i64) -> Result<()> {
    tx.execute("INSERT INTO mail_unlocks(session_hash,batch_id,verified_at) VALUES(?,?,?)
        ON CONFLICT(session_hash) DO UPDATE SET batch_id=excluded.batch_id,verified_at=excluded.verified_at",
        params![hash,batch,now])?;
    Ok(())
}

fn confirm_batch(
    tx: &Transaction<'_>,
    keys: &Keys,
    owner: &str,
    hash: &[u8],
    now: i64,
    input: Confirmation,
) -> Result<bool> {
    time::issue(tx, now)?;
    let tag = tx
        .query_row(
            "SELECT tag FROM recovery_batches WHERE id=?1 AND owner_id=?2 AND session_hash=?3
        AND issued_at<=?4 AND issued_at+?5>?4 AND failures<?6 AND confirmed_at IS NULL",
            params![input.batch_id, owner, hash, now, WINDOW, MAX_ATTEMPTS],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    let Some(tag) = tag else { return Ok(false) };
    let value = proof_input(&input.batch_id, "confirm", &input.confirmation);
    if !keys.matches(value.as_bytes(), &tag) {
        tx.execute(
            "UPDATE recovery_batches SET failures=failures+1 WHERE id=?",
            [input.batch_id],
        )?;
        return Ok(false);
    }
    tx.execute(
        "UPDATE recovery_batches SET confirmed_at=?,tag=NULL,session_hash=NULL WHERE id=?",
        params![now, input.batch_id],
    )?;
    authorize(tx, hash, &input.batch_id, now)?;
    Ok(true)
}
async fn confirm(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Payload(mut input): Payload<Confirmation>,
) -> Result<StatusCode> {
    input.batch_id = canonical_id(&input.batch_id)?;
    let accepted = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            confirm_batch(tx, &keys, &user.id, hash.as_ref(), now, input)
        })
        .await?;
    accepted
        .then_some(StatusCode::NO_CONTENT)
        .ok_or(Error::VerificationInvalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    code: Zeroizing<String>,
}
async fn unlock(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Payload(input): Payload<Code>,
) -> Result<StatusCode> {
    let accepted = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            let batch = tx
                .query_row(
                    "SELECT id FROM recovery_batches WHERE owner_id=? AND confirmed_at<=?",
                    params![user.id, now],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .ok_or(Error::Forbidden)?;
            if !consume_step(tx, &keys, &user.id, &input.code, now)? {
                return Ok(false);
            }
            authorize(tx, hash.as_ref(), &batch, now)?;
            Ok(true)
        })
        .await?;
    accepted
        .then_some(StatusCode::NO_CONTENT)
        .ok_or(Error::VerificationInvalid)
}

async fn lock(App(state): App<State>, session: Session) -> Result<StatusCode> {
    session
        .coordinated(&state, |tx, _, hash, _, _| {
            tx.execute(
                "DELETE FROM mail_unlocks WHERE session_hash=?",
                [hash.as_ref()],
            )?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}
