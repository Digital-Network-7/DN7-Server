//! The unbound side never inherits a browser session or receives an access
//! token. Both app actions require independent verified platform assertions.
use super::*;
use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

async fn identify(
    state: &State,
    adapter: &Adapter,
    headers: &HeaderMap,
    assertion: Zeroizing<String>,
) -> Result<digest::Digest> {
    let previous = Session::previous(headers)?;
    state
        .db
        .transaction(move |tx, now| {
            time::issue(tx, now)?;
            if let Some(previous) = previous
                && tx
                    .prepare("SELECT 1 FROM browser_sessions WHERE token_hash=?")?
                    .exists([previous.as_ref()])?
            {
                return Err(Error::OperationConflict);
            }
            reserve_attempts(tx, now, &[(b"dn7:mini-link:identify", 120)])
        })
        .await?;
    adapter.subject(state, assertion).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preview {
    link_code: Zeroizing<String>,
    platform_code: Zeroizing<String>,
}

#[derive(Serialize)]
pub(super) struct Review {
    proof: Zeroizing<String>,
    account: String,
    expires_at: i64,
    observed_at: i64,
}

fn proof_tag(adapter: &Adapter, proof: &str) -> Result<hmac::Tag> {
    let mut buffer = Zeroizing::new([0u8; 32]);
    let token = proof
        .strip_prefix(PROOF_PREFIX)
        .ok_or(Error::VerificationInvalid)?;
    if token.len() != 43 || URL_SAFE_NO_PAD.decode_slice(token, buffer.as_mut()).ok() != Some(32) {
        return Err(Error::VerificationInvalid);
    }
    Ok(tag(adapter, "mini", "", proof))
}

pub(super) async fn preview(
    App(state): App<State>,
    Extension(adapter): Extension<Adapter>,
    Extension(ctx): Extension<Context>,
    headers: HeaderMap,
    Payload(input): Payload<Preview>,
) -> Result<Json<Review>> {
    if !valid_code(&input.link_code) {
        return Err(Error::InvalidInput);
    }
    let subject = identify(&state, &adapter, &headers, input.platform_code).await?;
    let entry = tag(&adapter, "entry", "", &input.link_code);
    let mut proof = Zeroizing::new(String::with_capacity(PROOF_PREFIX.len() + 43));
    proof.push_str(PROOF_PREFIX);
    URL_SAFE_NO_PAD.encode_string(Zeroizing::new(random::<32>()?).as_ref(), &mut proof);
    let verifier = proof_tag(&adapter, &proof)?;
    state
        .db
        .transaction(move |tx, now| {
            ctx.prune(tx, now)?;
            if tx
                .prepare(
                    "SELECT 1 FROM address_profiles WHERE mini_subject=?1
            UNION ALL SELECT 1 FROM mini_links WHERE mini_subject=?1",
                )?
                .exists([subject.as_ref()])?
            {
                return Err(Error::OperationConflict);
            }
            let (owner, expires_at): (String, i64) = tx
                .query_row(
                    "UPDATE mini_links SET mini_subject=?1,proof_tag=?2
             WHERE link_tag=?3 AND proof_tag IS NULL AND EXISTS(
                SELECT 1 FROM address_profiles p JOIN accounts a ON p.owner_id=a.id
                WHERE p.owner_id=mini_links.owner_id AND p.revision=mini_links.revision
                AND p.mini_subject IS NULL AND a.suspended=0)
             RETURNING owner_id,expires_at",
                    params![subject.as_ref(), verifier.as_ref(), entry.as_ref()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or(Error::VerificationInvalid)?;
            let account = tx.query_row("SELECT email FROM accounts WHERE id=?", [owner], |r| {
                r.get(0)
            })?;
            Ok(Json(Review {
                proof,
                account,
                expires_at,
                observed_at: now,
            }))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Approval {
    proof: Zeroizing<String>,
    platform_code: Zeroizing<String>,
    account: String,
    confirm: bool,
}
#[derive(Serialize)]
pub(super) struct Approved {
    approval_code: Zeroizing<String>,
    observed_at: i64,
    expires_at: i64,
}

pub(super) async fn approve(
    App(state): App<State>,
    Extension(adapter): Extension<Adapter>,
    Extension(ctx): Extension<Context>,
    headers: HeaderMap,
    Payload(input): Payload<Approval>,
) -> Result<Json<Approved>> {
    if !input.confirm {
        return Err(Error::InvalidInput);
    }
    let verifier = proof_tag(&adapter, &input.proof)?;
    let subject = identify(&state, &adapter, &headers, input.platform_code).await?;
    let approval_code = code()?;
    state
        .db
        .transaction(move |tx, now| {
            ctx.prune(tx, now)?;
            let (id, expires_at): (String, i64) = tx
                .query_row(
                    "SELECT l.challenge_id,l.expires_at FROM mini_links l
             JOIN address_profiles p ON p.owner_id=l.owner_id AND p.revision=l.revision
             JOIN accounts a ON a.id=l.owner_id AND a.suspended=0
             WHERE l.proof_tag=? AND l.mini_subject=? AND l.approval_tag IS NULL
               AND p.mini_subject IS NULL AND a.email=?",
                    params![verifier.as_ref(), subject.as_ref(), input.account],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or(Error::VerificationInvalid)?;
            let approval = tag(&adapter, "approval", &id, &approval_code);
            let count = tx.execute(
            "UPDATE mini_links SET approval_tag=? WHERE challenge_id=? AND approval_tag IS NULL",
            params![approval.as_ref(), id],
        )?;
            if count != 1 {
                return Err(Error::VerificationInvalid);
            }
            Ok(Json(Approved {
                approval_code,
                observed_at: now,
                expires_at,
            }))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cancel {
    proof: Zeroizing<String>,
}

pub(super) async fn cancel(
    App(state): App<State>,
    Extension(adapter): Extension<Adapter>,
    Payload(input): Payload<Cancel>,
) -> Result<StatusCode> {
    let verifier = proof_tag(&adapter, &input.proof)?;
    state
        .db
        .transaction(move |tx, _| {
            tx.execute(
                "DELETE FROM mini_links WHERE proof_tag=?",
                [verifier.as_ref()],
            )?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}
