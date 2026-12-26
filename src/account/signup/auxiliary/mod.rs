//! Loss of access to a verified external mailbox. Only a confirmed batch
//! and the original authenticator can initiate a delayed replacement.
mod challenge;
mod finish;

use super::{Adapter, Clock, Delivery, notices, otp};
use crate::{
    State,
    account::{Session, names, protection, reserve_attempts, security, time},
    error::{Error, Result},
    mail::Keys,
    web::{Payload, canonical_id},
};
use axum::{
    Extension, Json, Router,
    extract::State as App,
    http::StatusCode,
    routing::{get, post},
};
use ring::{digest, hmac};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const WAIT: i64 = 72 * 3600;
const REVIEW: i64 = 24 * 3600;
const PROOF: i64 = 300;

pub(super) fn routes(keys: Keys) -> Router<State> {
    Router::new()
        .route("/api/v1/account/auxiliary", get(status))
        .route("/api/v1/account/auxiliary/start", post(challenge::start))
        .route("/api/v1/account/auxiliary/request", post(finish::request))
        .route("/api/v1/account/auxiliary/review", post(challenge::review))
        .route("/api/v1/account/auxiliary/confirm", post(finish::confirm))
        .route("/api/v1/account/auxiliary/cancel", post(cancel))
        .layer(Extension(keys))
}

pub(super) fn expire(tx: &Transaction<'_>, now: i64, clock: &Clock) -> Result<()> {
    tx.execute(
        "DELETE FROM auxiliary_changes WHERE coalesce(notified_at+345600,created_at+86400)<=?",
        [now],
    )?;
    tx.execute(
        "DELETE FROM auxiliary_challenges WHERE boot<>?1 OR expires_at<=?2 OR deadline_ms<=?3",
        params![clock.process, now, clock.elapsed()?],
    )?;
    Ok(())
}

pub(super) fn notified(tx: &Transaction<'_>, request: &str, now: i64, clock: &Clock) -> Result<()> {
    expire(tx, now, clock)?;
    tx.execute(
        "UPDATE auxiliary_changes SET notified_at=?1,notice_boot=?2,review_ms=?3
         WHERE request_id=?4 AND created_at<=?1 AND notified_at IS NULL",
        params![now, clock.process, clock.deadline(WAIT)?, request],
    )?;
    Ok(())
}

#[derive(Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Notifying,
    Waiting,
    Review,
}

#[derive(Serialize)]
struct Pending {
    request_id: String,
    created_at: i64,
    review_at: Option<i64>,
    expires_at: i64,
    stage: Stage,
}

struct Record {
    id: String,
    destination: String,
    batch: String,
    created: i64,
    notified: Option<i64>,
    boot: Option<String>,
    review_ms: Option<i64>,
}

impl Record {
    fn status(&self, now: i64, clock: &Clock) -> Result<Pending> {
        if now < self.created {
            return Err(Error::BrowserClockBehind);
        }
        let (stage, review_at, expires_at) = match self.notified {
            None => (Stage::Notifying, None, self.created + REVIEW),
            Some(sent) => {
                let opens = sent + WAIT;
                let during_boot = self.boot.as_deref() == Some(clock.process.as_str());
                if now < sent
                    || (now >= opens
                        && during_boot
                        && clock.elapsed()? < self.review_ms.ok_or(Error::Unavailable)?)
                {
                    return Err(Error::BrowserClockBehind);
                }
                let stage = if now < opens {
                    Stage::Waiting
                } else {
                    Stage::Review
                };
                (stage, Some(opens), opens + REVIEW)
            }
        };
        if now >= expires_at {
            return Err(Error::OperationConflict);
        }
        Ok(Pending {
            request_id: self.id.clone(),
            created_at: self.created,
            review_at,
            expires_at,
            stage,
        })
    }
}

fn pending(tx: &Transaction<'_>, owner: &str) -> Result<Option<Record>> {
    Ok(tx
        .query_row(
            "SELECT request_id,destination,batch_id,created_at,notified_at,notice_boot,review_ms
        FROM auxiliary_changes WHERE owner_id=?",
            [owner],
            |r| {
                Ok(Record {
                    id: r.get(0)?,
                    destination: r.get(1)?,
                    batch: r.get(2)?,
                    created: r.get(3)?,
                    notified: r.get(4)?,
                    boot: r.get(5)?,
                    review_ms: r.get(6)?,
                })
            },
        )
        .optional()?)
}

struct Profile {
    old: String,
    batch: Option<String>,
    available: bool,
}

fn profile(tx: &Transaction<'_>, owner: &str, now: i64) -> Result<Profile> {
    tx.query_row(
        "SELECT p.recovery_email,b.id,EXISTS(
            SELECT 1 FROM recovery_codes c WHERE c.batch_id=b.id AND c.used_at IS NULL)
         FROM address_profiles p JOIN accounts a ON a.id=p.owner_id
         JOIN address_claims n ON n.owner_id=p.owner_id AND n.active=1 AND a.email=n.name||'@dn7.cn'
         LEFT JOIN recovery_batches b ON b.owner_id=p.owner_id AND b.confirmed_at<=?2
         WHERE p.owner_id=?1 AND p.verified_at<=?2 AND a.suspended=0",
        params![owner, now],
        |r| {
            Ok(Profile {
                old: r.get(0)?,
                batch: r.get(1)?,
                available: r.get(2)?,
            })
        },
    )
    .optional()?
    .ok_or(Error::NotFound)
}

fn destination_free(tx: &Transaction<'_>, email: &str) -> Result<()> {
    if tx
        .prepare("SELECT 1 FROM address_profiles WHERE recovery_email=?")?
        .exists([email])?
    {
        return Err(Error::OperationConflict);
    }
    Ok(())
}

#[derive(Serialize)]
pub(super) struct Status {
    account: String,
    observed_at: i64,
    eligible: bool,
    pending: Option<Pending>,
}

fn snapshot(
    tx: &Transaction<'_>,
    user: crate::account::User,
    now: i64,
    clock: &Clock,
) -> Result<Status> {
    time::issue(tx, now)?;
    expire(tx, now, clock)?;
    let current = profile(tx, &user.id, now)?;
    let pending = pending(tx, &user.id)?
        .map(|row| row.status(now, clock))
        .transpose()?;
    Ok(Status {
        account: user.email,
        observed_at: now,
        eligible: current.available,
        pending,
    })
}

async fn status(
    App(state): App<State>,
    session: Session,
    Extension(adapter): Extension<Adapter>,
) -> Result<Json<Status>> {
    session
        .coordinated(&state, move |tx, user, _, now, _| {
            Ok(Json(snapshot(tx, user, now, &adapter.clock)?))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancellation {
    request_id: String,
    confirm: bool,
}

async fn cancel(
    App(state): App<State>,
    session: Session,
    Extension(adapter): Extension<Adapter>,
    Payload(input): Payload<Cancellation>,
) -> Result<StatusCode> {
    if !input.confirm {
        return Err(Error::InvalidInput);
    }
    let id = canonical_id(&input.request_id)?;
    session
        .coordinated(&state, move |tx, user, _, now, _| {
            time::issue(tx, now)?;
            expire(tx, now, &adapter.clock)?;
            let current = profile(tx, &user.id, now)?;
            if tx.execute(
                "DELETE FROM auxiliary_changes WHERE owner_id=? AND request_id=?",
                params![user.id, id],
            )? != 1
            {
                return Err(Error::OperationConflict);
            }
            notices::queue(
                tx,
                &user.id,
                &user.email,
                &current.old,
                &id,
                notices::CANCELLED,
                now,
            )?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

fn digits(value: &str) -> bool {
    value.len() == 6 && value.bytes().all(|b| b.is_ascii_digit())
}

fn material(id: &str, code: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("dn7:auxiliary:v1:{id}:{code}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn review_is_half_open_and_both_clocks_protect_the_wait() {
        let clock = Clock {
            process: "active".into(),
            origin: std::time::Instant::now(),
        };
        let mut record = Record {
            id: "test".into(),
            batch: "batch".into(),
            destination: "target@example.invalid".into(),
            created: 100,
            notified: None,
            boot: None,
            review_ms: None,
        };
        assert_eq!(
            record.status(99, &clock).err(),
            Some(Error::BrowserClockBehind)
        );
        assert_eq!(
            record.status(100 + REVIEW - 1, &clock).unwrap().stage,
            Stage::Notifying
        );
        assert_eq!(
            record.status(100 + REVIEW, &clock).err(),
            Some(Error::OperationConflict)
        );
        let sent = 110;
        record.notified = Some(sent);
        record.boot = Some(clock.process.clone());
        record.review_ms = Some(clock.deadline(WAIT).unwrap());
        let opens = sent + WAIT;
        assert_eq!(
            record.status(opens - 1, &clock).unwrap().stage,
            Stage::Waiting
        );
        assert_eq!(
            record.status(opens, &clock).err(),
            Some(Error::BrowserClockBehind)
        );
        record.review_ms = Some(0);
        assert_eq!(record.status(opens, &clock).unwrap().stage, Stage::Review);
        assert_eq!(
            record.status(opens + REVIEW - 1, &clock).unwrap().stage,
            Stage::Review
        );
        assert_eq!(
            record.status(opens + REVIEW, &clock).err(),
            Some(Error::OperationConflict)
        );
    }
}
