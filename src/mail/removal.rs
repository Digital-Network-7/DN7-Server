//! Two-phase permanent removal. A prepared decision neither hides the
//! message nor permits an unversioned retry. Keep ciphertext until a separate
//! retention policy explicitly authorizes destruction.
use super::{Keys, LEASE, MAX_REV, api::permit};
use crate::{
    State,
    account::{Session, protection, security},
    error::{Error, Result},
    web::{Id, Payload, Revision, canonical_id},
};
use axum::{
    Extension, Json, Router,
    extract::State as App,
    routing::{get, post},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(super) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/mail/messages/{id}/removal", post(prepare))
        .route("/api/v1/mail/removals/{id}", get(lookup).post(commit))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    operation_id: String,
    current_password: Zeroizing<String>,
    code: Zeroizing<String>,
}
#[derive(Serialize)]
struct Status {
    operation_id: String,
    message_id: String,
    revision: i64,
    expires_at: i64,
    state: &'static str,
}

fn status(tx: &Transaction<'_>, owner: &str, hash: &[u8], op: &str, now: i64) -> Result<Status> {
    tx.query_row(
        "SELECT d.message_id,d.revision,d.expires_at,d.committed_at IS NOT NULL,
            d.cancelled=0 AND d.session_hash=?3 AND d.issued_at<=?4 AND d.expires_at>?4 AND
            m.revision=d.revision AND m.folder='trash' AND
            EXISTS(SELECT 1 FROM mail_unlocks u WHERE u.session_hash=?3 AND u.batch_id=d.batch_id)
         FROM mail_removals d JOIN mail_items m ON m.id=d.message_id AND m.owner_id=d.owner_id
         WHERE d.id=?1 AND d.owner_id=?2",
        params![op, owner, hash, now],
        |r| {
            Ok(Status {
                operation_id: op.to_owned(),
                message_id: r.get(0)?,
                revision: r.get(1)?,
                expires_at: r.get(2)?,
                state: if r.get::<_, bool>(3)? {
                    "committed"
                } else if r.get::<_, bool>(4)? {
                    "prepared"
                } else {
                    "expired"
                },
            })
        },
    )
    .optional()?
    .ok_or(Error::NotFound)
}

async fn prepare(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Id(id): Id,
    Revision(revision): Revision,
    Payload(input): Payload<Approval>,
) -> Result<Json<Status>> {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::BrowserClockBehind)?
        .as_secs() as i64;
    let op = canonical_id(&input.operation_id)?;
    let proof = security::verify_current(&state, &session, input.current_password).await?;
    let result =
        session
            .coordinated(&state, move |tx, user, hash, now, _| {
                proof.check(tx, &user)?;
                let owner = &user.id;
                let hash = hash.as_ref();
                let deadline = permit(tx, owner, hash, now)?.min(started + LEASE);
                if now < started || deadline <= now {
                    return Err(Error::InboxLocked);
                }
                if tx
                    .prepare("SELECT 1 FROM mail_removals WHERE id=?")?
                    .exists([&op])?
                {
                    return Err(Error::OperationConflict);
                }
                let active = tx.query_row(
                "SELECT revision FROM mail_items WHERE owner_id=? AND id=? AND folder='trash'",
                params![owner, id],
                |r| r.get::<_, i64>(0),
            ).optional()?.ok_or(Error::NotFound)?;
                if active != revision || revision >= MAX_REV {
                    return Err(Error::VersionConflict);
                }
                if !protection::consume_step(tx, &keys, owner, &input.code, now)? {
                    return Ok(None);
                }
                tx.execute(
                "INSERT INTO mail_removals(id,owner_id,message_id,revision,session_hash,batch_id,
                    issued_at,expires_at)
                 SELECT ?1,?2,?3,?4,?5,batch_id,?6,?7 FROM mail_unlocks WHERE session_hash=?5",
                params![op, owner, id, revision, hash, now, deadline],
            )?;
                status(tx, owner, hash, &op, now).map(Some)
            })
            .await?;
    result.map(Json).ok_or(Error::VerificationInvalid)
}

async fn lookup(App(state): App<State>, session: Session, Id(op): Id) -> Result<Json<Status>> {
    session
        .coordinated(&state, move |tx, user, hash, now, _| {
            permit(tx, &user.id, hash.as_ref(), now)?;
            status(tx, &user.id, hash.as_ref(), &op, now).map(Json)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    message_id: String,
}
async fn commit(
    App(state): App<State>,
    session: Session,
    Id(op): Id,
    Revision(revision): Revision,
    Payload(input): Payload<Decision>,
) -> Result<Json<Status>> {
    let message = canonical_id(&input.message_id)?;
    session
        .coordinated(&state, move |tx, user, hash, now, _| {
            let owner = &user.id;
            let hash = hash.as_ref();
            permit(tx, owner, hash, now)?;
            let target = status(tx, owner, hash, &op, now)?;
            if target.revision != revision || target.message_id != message {
                return Err(Error::VersionConflict);
            }
            match target.state {
                "committed" => return Ok(Json(target)),
                "prepared" => {}
                _ => return Err(Error::OperationConflict),
            }
            if tx.execute(
                "UPDATE mail_items SET folder='removed',revision=revision+1
            WHERE id=? AND owner_id=? AND revision=? AND folder='trash'",
                params![message, owner, revision],
            )? != 1
            {
                return Err(Error::VersionConflict);
            }
            if tx.execute(
                "UPDATE mail_removals SET committed_at=? WHERE id=? AND committed_at IS NULL",
                params![now, op],
            )? != 1
            {
                return Err(Error::OperationConflict);
            }
            status(tx, owner, hash, &op, now).map(Json)
        })
        .await
}
