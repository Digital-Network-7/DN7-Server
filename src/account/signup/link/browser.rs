//! Authenticated side. No client selects the owner or the external address.
use super::*;
use axum::{
    http::header,
    response::{IntoResponse, Response},
};

#[derive(Serialize)]
pub(super) struct Status {
    account: String,
    linked: bool,
    method: &'static str,
}

struct Profile {
    status: Status,
    revision: i64,
    email: String,
}

fn profile(tx: &Transaction<'_>, owner: &str, now: i64) -> Result<Profile> {
    tx.query_row(
        "SELECT a.email,p.mini_subject IS NOT NULL,p.recovery_email,p.revision,
          EXISTS(SELECT 1 FROM account_factors f WHERE f.owner_id=p.owner_id)
         FROM address_profiles p JOIN accounts a ON p.owner_id=a.id
         JOIN address_claims c ON p.owner_id=c.owner_id AND c.active=1 AND a.email=c.name||'@dn7.cn'
         WHERE p.owner_id=? AND p.verified_at<=? AND a.suspended=0",
        params![owner, now],
        |row| {
            Ok(Profile {
                status: Status {
                    account: row.get(0)?,
                    linked: row.get(1)?,
                    method: if row.get::<_, bool>(4)? {
                        "authenticator"
                    } else {
                        "email"
                    },
                },
                revision: row.get(3)?,
                email: row.get(2)?,
            })
        },
    )
    .optional()?
    .ok_or(Error::NotFound)
}

pub(super) async fn status(App(state): App<State>, session: Session) -> Result<Json<Status>> {
    session
        .coordinated(&state, |tx, user, _, now, _| {
            Ok(Json(profile(tx, &user.id, now)?.status))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    current_password: Zeroizing<String>,
    confirm: bool,
}
#[derive(Serialize)]
struct Started {
    challenge_id: String,
    link_code: Zeroizing<String>,
    observed_at: i64,
    expires_at: i64,
    #[serde(flatten)]
    status: Status,
}

pub(super) async fn start(
    App(state): App<State>,
    session: Session,
    Extension(adapter): Extension<Adapter>,
    Extension(ctx): Extension<Context>,
    Payload(input): Payload<Start>,
) -> Result<Response> {
    if !input.confirm {
        return Err(Error::InvalidInput);
    }
    let proof = security::verify_current(&state, &session, input.current_password).await?;
    let mac = adapter.clone();
    let after_send = ctx.clone();
    let (started, delivery) = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            proof.check(tx, &user)?;
            ctx.prune(tx, now)?;
            let profile = profile(tx, &user.id, now)?;
            if profile.status.linked {
                return Err(Error::OperationConflict);
            }
            let account_limit = format!("dn7:mini-link:{}", user.id);
            reserve_attempts(
                tx,
                now,
                &[(b"dn7:mini-link:start", 60), (account_limit.as_bytes(), 3)],
            )?;
            let session_end: i64 = tx.query_row(
                "SELECT expires_at FROM browser_sessions WHERE token_hash=?",
                [hash.as_ref()],
                |row| row.get(0),
            )?;
            let expires_at = session_end.min(now + TTL);
            let deadline = ctx
                .elapsed()?
                .checked_add((expires_at - now) * 1000)
                .ok_or(Error::Unavailable)?;
            let id = Uuid::new_v4().to_string();
            let link = code()?;
            let delivery = if profile.status.method == "email" {
                Some((profile.email, otp()?))
            } else {
                // A deployment without the factor key must never silently
                // authorize an email fallback for an enrolled authenticator.
                ctx.factors.as_ref().ok_or(Error::Unavailable)?;
                None
            };
            let email_tag = delivery
                .as_ref()
                .map(|(_, value)| tag(&mac, "email", &id, value));
            // Replace only this owner's prior challenge after password recheck.
            tx.execute("DELETE FROM mini_links WHERE owner_id=?", [&user.id])?;
            tx.execute(
                "INSERT INTO mini_links(owner_id,session_hash,challenge_id,revision,process_id,
                issued_at,expires_at,deadline_ms,link_tag,email_tag)
             VALUES(?,?,?,?,?,?,?,?,?,?)",
                params![
                    user.id,
                    hash.as_ref(),
                    id,
                    profile.revision,
                    ctx.process,
                    now,
                    expires_at,
                    deadline,
                    tag(&mac, "entry", "", &link).as_ref(),
                    email_tag.as_ref().map(|t| t.as_ref())
                ],
            )?;
            Ok((
                Started {
                    challenge_id: id,
                    link_code: link,
                    observed_at: now,
                    expires_at,
                    status: profile.status,
                },
                delivery,
            ))
        })
        .await?;
    if let Some((email, code)) = delivery {
        let sent = adapter
            .exchange(&Delivery::SendLinkCode {
                to: &email,
                code: &code,
                challenge_id: &started.challenge_id,
                account: &started.status.account,
                expires_at: started.expires_at,
            })
            .await;
        if !matches!(sent, Ok(reply) if *reply == b"OK") {
            let id = started.challenge_id;
            state
                .db
                .transaction(move |tx, _| {
                    tx.execute("DELETE FROM mini_links WHERE challenge_id=?", [id])?;
                    Ok(())
                })
                .await?;
            return Err(Error::Unavailable);
        }
    }
    // The adapter runs outside the writer. Suppress a code invalidated by
    // another browser, a rename, a factor enrollment, or logout while waiting.
    session
        .coordinated(&state, move |tx, user, hash, now, _| {
            after_send.prune(tx, now)?;
            let current = tx.prepare(
                "SELECT 1 FROM mini_links WHERE owner_id=? AND session_hash=? AND challenge_id=?"
            )?.exists(params![user.id, hash.as_ref(), started.challenge_id])?;
            if !current || now < started.observed_at || now >= started.expires_at {
                return Err(Error::VerificationInvalid);
            }
            let checked = Started {
                observed_at: now,
                ..started
            };
            Ok((StatusCode::CREATED, Json(checked)).into_response())
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Challenge {
    challenge_id: String,
}

pub(super) async fn cancel(
    App(state): App<State>,
    session: Session,
    Payload(input): Payload<Challenge>,
) -> Result<StatusCode> {
    let id = canonical_id(&input.challenge_id)?;
    session
        .coordinated(&state, move |tx, user, hash, _, _| {
            tx.execute(
                "DELETE FROM mini_links WHERE owner_id=? AND session_hash=? AND challenge_id=?",
                params![user.id, hash.as_ref(), id],
            )?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Confirmation {
    challenge_id: String,
    approval_code: Zeroizing<String>,
    factor_code: Zeroizing<String>,
    confirm: bool,
}

struct Pending {
    subject: Vec<u8>,
    approval: Vec<u8>,
    email: Option<Vec<u8>>,
    revision: i64,
    expires_at: i64,
    deadline_ms: i64,
}

pub(super) async fn confirm(
    App(state): App<State>,
    session: Session,
    Extension(adapter): Extension<Adapter>,
    Extension(ctx): Extension<Context>,
    Payload(input): Payload<Confirmation>,
) -> Result<Response> {
    let id = canonical_id(&input.challenge_id)?;
    if !input.confirm
        || !valid_code(&input.approval_code)
        || input.factor_code.len() != 6
        || !input.factor_code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidInput);
    }
    let linked = session
        .coordinated(&state, move |tx, user, hash, now, _| {
            ctx.prune(tx, now)?;
            let pending = tx
                .query_row(
                    "SELECT mini_subject,approval_tag,email_tag,revision,expires_at,deadline_ms
                 FROM mini_links WHERE owner_id=? AND session_hash=? AND challenge_id=?
                 AND approval_tag IS NOT NULL",
                    params![user.id, hash.as_ref(), id],
                    |r| {
                        Ok(Pending {
                            subject: r.get(0)?,
                            approval: r.get(1)?,
                            email: r.get(2)?,
                            revision: r.get(3)?,
                            expires_at: r.get(4)?,
                            deadline_ms: r.get(5)?,
                        })
                    },
                )
                .optional()?
                .ok_or(Error::VerificationInvalid)?;
            let profile = profile(tx, &user.id, now)?;
            if profile.status.linked
                || profile.revision != pending.revision
                || pending.email.is_some() != (profile.status.method == "email")
            {
                return Err(Error::OperationConflict);
            }
            let approved = matches(
                &adapter,
                "approval",
                &id,
                &input.approval_code,
                &pending.approval,
            );
            let permitted = approved
                && match pending.email {
                    Some(tag) => matches(&adapter, "email", &id, &input.factor_code, &tag),
                    None => protection::consume_step(
                        tx,
                        ctx.factors.as_ref().ok_or(Error::Unavailable)?,
                        &user.id,
                        &input.factor_code,
                        now,
                    )?,
                };
            if !permitted {
                // Commit every failed attempt even when the one-time code
                // was wrong. The public error is constructed after commit.
                tx.execute(
                    "UPDATE mini_links SET failures=failures+1 WHERE challenge_id=?",
                    [&id],
                )?;
                tx.execute(
                    "DELETE FROM mini_links WHERE challenge_id=? AND failures>=5",
                    [&id],
                )?;
                return Ok(false);
            }
            let checked_at = crate::store::wall()?;
            if checked_at < now
                || checked_at >= pending.expires_at
                || ctx.elapsed()? >= pending.deadline_ms
            {
                tx.execute("DELETE FROM mini_links WHERE challenge_id=?", [&id])?;
                return Ok(false);
            }
            // This neither spends a rename nor changes mailbox ownership.
            // The trigger consumes the reviewed challenge.
            let assigned = tx.execute(
                "UPDATE address_profiles SET mini_subject=?1 WHERE owner_id=?2 AND revision=?3
                 AND mini_subject IS NULL AND NOT EXISTS(
                     SELECT 1 FROM address_profiles WHERE mini_subject=?1)",
                params![pending.subject, user.id, pending.revision],
            )?;
            if assigned != 1 {
                return Err(Error::OperationConflict);
            }
            tx.execute(
                "DELETE FROM signup_challenges WHERE mini_subject=?",
                [&pending.subject],
            )?;
            tx.execute("DELETE FROM browser_sessions WHERE owner_id=?", [&user.id])?;
            Ok(true)
        })
        .await?;
    if !linked {
        return Err(Error::VerificationInvalid);
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, session.header(0)?)],
    )
        .into_response())
}
