//! Verify and consume a session-bound challenge, then either enqueue the
//! warning or apply an explicitly reviewed change. Nothing runs on expiry.
use super::*;
use axum::{
    http::header,
    response::{IntoResponse, Response},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Submit {
    challenge_id: String,
    email_code: Zeroizing<String>,
    recovery_code: Zeroizing<String>,
    confirm: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Confirm {
    challenge_id: String,
    request_id: String,
    email_code: Zeroizing<String>,
    confirm: bool,
}

struct Attempt {
    id: String,
    code: Zeroizing<String>,
    grant: Grant,
}
enum Grant {
    Begin(Zeroizing<String>),
    Review(String),
}

struct Ticket {
    batch: String,
    destination: String,
    expected: Vec<u8>,
    deadline: i64,
    expires: i64,
}

fn claim(
    tx: &Transaction<'_>,
    owner: &str,
    hash: &[u8],
    now: i64,
    adapter: &Adapter,
    keys: &Keys,
    input: &Attempt,
) -> Result<Option<Ticket>> {
    time::issue(tx, now)?;
    expire(tx, now, &adapter.clock)?;
    let request = match &input.grant {
        Grant::Begin(_) => None,
        Grant::Review(id) => Some(id),
    };
    let ticket = tx
        .query_row(
            "SELECT batch_id,destination,code_tag,deadline_ms,expires_at
         FROM auxiliary_challenges WHERE owner_id=? AND session_hash=? AND challenge_id=?
         AND request_id IS ? AND issued_at<=? AND failures<5",
            params![owner, hash, input.id, request, now],
            |r| {
                Ok(Ticket {
                    batch: r.get(0)?,
                    destination: r.get(1)?,
                    expected: r.get(2)?,
                    deadline: r.get(3)?,
                    expires: r.get(4)?,
                })
            },
        )
        .optional()?
        .ok_or(Error::VerificationInvalid)?;
    match (request, pending(tx, owner)?) {
        (None, None) => {}
        (Some(id), Some(record))
            if record.id == *id
                && record.destination == ticket.destination
                && record.batch == ticket.batch
                && record.status(now, &adapter.clock)?.stage == Stage::Review => {}
        _ => return Err(Error::OperationConflict),
    }
    let limit = format!("dn7:auxiliary:code:{owner}");
    reserve_attempts(tx, now, &[(limit.as_bytes(), 5)])?;
    let email = hmac::verify(
        &adapter.key,
        material(&input.id, &input.code).as_bytes(),
        &ticket.expected,
    )
    .is_ok();
    let approved = email
        && match &input.grant {
            Grant::Begin(recovery) => {
                protection::consume_recovery(tx, keys, owner, &ticket.batch, recovery, now)?
            }
            Grant::Review(_) => true,
        };
    if !approved {
        tx.execute(
            "UPDATE auxiliary_challenges SET failures=failures+1 WHERE challenge_id=?",
            [&input.id],
        )?;
        tx.execute(
            "DELETE FROM auxiliary_challenges WHERE challenge_id=? AND failures>=5",
            [&input.id],
        )?;
        return Ok(None);
    }
    let checked_at = crate::store::wall()?;
    if checked_at < now
        || checked_at >= ticket.expires
        || adapter.clock.elapsed()? >= ticket.deadline
    {
        // Roll back consumption of a recovery code if its grant expired.
        return Err(Error::VerificationInvalid);
    }
    destination_free(tx, &ticket.destination)?;
    if tx.execute(
        "DELETE FROM auxiliary_challenges WHERE challenge_id=?",
        [&input.id],
    )? != 1
    {
        return Err(Error::VerificationInvalid);
    }
    Ok(Some(ticket))
}

pub(super) async fn request(
    App(state): App<State>,
    session: Session,
    Extension(adapter): Extension<Adapter>,
    Extension(keys): Extension<Keys>,
    Payload(input): Payload<Submit>,
) -> Result<Response> {
    if !input.confirm || !digits(&input.email_code) {
        return Err(Error::InvalidInput);
    }
    let attempt = Attempt {
        id: canonical_id(&input.challenge_id)?,
        code: input.email_code,
        grant: Grant::Begin(input.recovery_code),
    };
    let status = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            let current = profile(tx, &user.id, now)?;
            let Some(ticket) = claim(tx, &user.id, hash.as_ref(), now, &adapter, &keys, &attempt)?
            else {
                return Ok(None);
            };
            let id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO auxiliary_changes(owner_id,request_id,batch_id,destination,created_at)
             VALUES(?,?,?,?,?)",
                params![user.id, id, ticket.batch, ticket.destination, now],
            )?;
            notices::queue(
                tx,
                &user.id,
                &user.email,
                &current.old,
                &id,
                notices::REQUESTED,
                now,
            )?;
            Ok(Some(snapshot(tx, user, now, &adapter.clock)?))
        })
        .await?
        .ok_or(Error::VerificationInvalid)?;
    Ok((StatusCode::ACCEPTED, Json(status)).into_response())
}

pub(super) async fn confirm(
    App(state): App<State>,
    session: Session,
    Extension(adapter): Extension<Adapter>,
    Extension(keys): Extension<Keys>,
    Payload(input): Payload<Confirm>,
) -> Result<Response> {
    if !input.confirm || !digits(&input.email_code) {
        return Err(Error::InvalidInput);
    }
    let request_id = canonical_id(&input.request_id)?;
    let attempt = Attempt {
        id: canonical_id(&input.challenge_id)?,
        code: input.email_code,
        grant: Grant::Review(request_id.clone()),
    };
    let clear = session.header(0)?;
    let accepted = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            let current = profile(tx, &user.id, now)?;
            let Some(ticket) = claim(tx, &user.id, hash.as_ref(), now, &adapter, &keys, &attempt)?
            else {
                return Ok(false);
            };
            // Profile trigger deletes the active request. No DN7 username,
            // mailbox contents, address generation or device trust changes.
            if tx.execute(
                "UPDATE address_profiles SET recovery_email=?1,verified_at=?2
             WHERE owner_id=?3 AND recovery_email=?4 AND EXISTS(
                 SELECT 1 FROM auxiliary_changes WHERE owner_id=?3 AND request_id=?5
                 AND destination=?1 AND batch_id=?6)",
                params![
                    ticket.destination,
                    now,
                    user.id,
                    current.old,
                    request_id,
                    ticket.batch
                ],
            )? != 1
            {
                return Err(Error::OperationConflict);
            }
            tx.execute(
                "DELETE FROM signup_challenges WHERE recovery_email IN (?,?)",
                params![current.old, ticket.destination],
            )?;
            for recipient in [&current.old, &ticket.destination] {
                notices::queue(
                    tx,
                    &user.id,
                    &user.email,
                    recipient,
                    &request_id,
                    notices::CHANGED,
                    now,
                )?;
            }
            security::retire_all(tx, &user.id, None)?;
            Ok(true)
        })
        .await?;
    if !accepted {
        return Err(Error::VerificationInvalid);
    }
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}
