//! Password verification happens outside the writer. A short, single-use
//! code is bound to one current session and one phase of the change.
use super::*;
use axum::response::{IntoResponse, Response};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    current_password: Zeroizing<String>,
    authenticator_code: Zeroizing<String>,
    new_email: String,
    confirm: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    request_id: String,
    current_password: Zeroizing<String>,
    authenticator_code: Zeroizing<String>,
    new_email: String,
    confirm: bool,
}

#[derive(Serialize)]
struct Short {
    challenge_id: String,
    observed_at: i64,
    expires_at: i64,
}

struct Message {
    attempt: Short,
    code: Zeroizing<String>,
    account: String,
    destination: String,
    purpose: &'static str,
}

pub(super) async fn start(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Extension(adapter): Extension<Adapter>,
    Payload(input): Payload<Start>,
) -> Result<Response> {
    send(&state, session, keys, adapter, None, input).await
}

pub(super) async fn review(
    App(state): App<State>,
    session: Session,
    Extension(keys): Extension<Keys>,
    Extension(adapter): Extension<Adapter>,
    Payload(input): Payload<Review>,
) -> Result<Response> {
    let request = canonical_id(&input.request_id)?;
    let start = Start {
        current_password: input.current_password,
        authenticator_code: input.authenticator_code,
        new_email: input.new_email,
        confirm: input.confirm,
    };
    send(&state, session, keys, adapter, Some(request), start).await
}

fn limit(tx: &Transaction<'_>, now: i64, owner: &str, to: &str) -> Result<()> {
    let scope = b"dn7:auxiliary:send";
    let user = format!("dn7:auxiliary:{owner}");
    let target = [
        scope.as_slice(),
        digest::digest(&digest::SHA256, to.as_bytes()).as_ref(),
    ]
    .concat();
    reserve_attempts(tx, now, &[(scope, 60), (user.as_bytes(), 3), (&target, 3)])
}

async fn send(
    state: &State,
    session: Session,
    keys: Keys,
    adapter: Adapter,
    request: Option<String>,
    input: Start,
) -> Result<Response> {
    if !input.confirm || !digits(&input.authenticator_code) {
        return Err(Error::InvalidInput);
    }
    let destination = names::external(&input.new_email)?;
    let proof = security::verify_current(state, &session, input.current_password).await?;
    let mac = adapter.clone();
    let msg = session
        .coordinated(state, move |tx, user, hash, now, _| {
            proof.check(tx, &user)?;
            time::issue(tx, now)?;
            expire(tx, now, &mac.clock)?;
            let current = profile(tx, &user.id, now)?;
            let batch = current.batch.ok_or(Error::OperationConflict)?;
            let session_end: i64 = tx.query_row(
                "SELECT expires_at FROM browser_sessions WHERE token_hash=?",
                [hash.as_ref()],
                |r| r.get(0),
            )?;
            let expires_at = session_end.min(now + PROOF);
            let (purpose, expires_at) = match (request.as_deref(), pending(tx, &user.id)?) {
                (None, None) if current.available => ("request", expires_at),
                (Some(id), Some(record))
                    if record.id == id
                        && record.batch == batch
                        && record.destination == destination =>
                {
                    let status = record.status(now, &mac.clock)?;
                    if status.stage != Stage::Review {
                        return Err(Error::OperationConflict);
                    }
                    ("review", expires_at.min(status.expires_at))
                }
                _ => return Err(Error::OperationConflict),
            };
            if !protection::consume_step(tx, &keys, &user.id, &input.authenticator_code, now)? {
                return Ok(None);
            }
            destination_free(tx, &destination)?;
            limit(tx, now, &user.id, &destination)?;
            let id = Uuid::new_v4().to_string();
            let code = otp()?;
            let tag = hmac::sign(&mac.key, material(&id, &code).as_bytes());
            tx.execute(
                "DELETE FROM auxiliary_challenges WHERE owner_id=?",
                [&user.id],
            )?;
            tx.execute(
                "INSERT INTO auxiliary_challenges(owner_id,session_hash,batch_id,challenge_id,
               request_id,destination,issued_at,expires_at,boot,deadline_ms,code_tag)
             VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    user.id,
                    hash.as_ref(),
                    batch,
                    id,
                    request,
                    destination,
                    now,
                    expires_at,
                    mac.clock.process,
                    mac.clock.deadline(expires_at - now)?,
                    tag.as_ref()
                ],
            )?;
            Ok(Some(Message {
                attempt: Short {
                    challenge_id: id,
                    observed_at: now,
                    expires_at,
                },
                code,
                account: user.email,
                destination,
                purpose,
            }))
        })
        .await?
        .ok_or(Error::VerificationInvalid)?;

    let receipt = adapter
        .exchange(&Delivery::SendAuxiliaryCode {
            to: &msg.destination,
            code: &msg.code,
            challenge_id: &msg.attempt.challenge_id,
            account: &msg.account,
            purpose: msg.purpose,
            expires_at: msg.attempt.expires_at,
        })
        .await;
    let mut attempt = msg.attempt;
    if !matches!(receipt, Ok(bytes) if *bytes == b"OK") {
        state
            .db
            .transaction(move |tx, _| {
                tx.execute(
                    "DELETE FROM auxiliary_challenges WHERE challenge_id=?",
                    [attempt.challenge_id],
                )?;
                Ok(())
            })
            .await?;
        return Err(Error::Unavailable);
    }
    session.coordinated(state,move|tx,user,hash,now,_|{
        time::issue(tx,now)?;
        expire(tx,now,&adapter.clock)?;
        let active=tx.prepare(
            "SELECT 1 FROM auxiliary_challenges WHERE owner_id=? AND session_hash=? AND challenge_id=?"
        )?.exists(params![user.id,hash.as_ref(),attempt.challenge_id])?;
        if !active || now<attempt.observed_at || now>=attempt.expires_at{
            return Err(Error::VerificationInvalid)
        }
        attempt.observed_at=now;
        Ok((StatusCode::CREATED,Json(attempt)).into_response())
    }).await
}
