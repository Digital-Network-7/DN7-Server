//! User review is an additional gate on an immutable operator assignment.
//! Only the existing SSH owner can confirm a profile. No route, new host,
//! credential or ticket is constructed by this module.
use crate::{
    State,
    account::Session,
    assignment::Binding,
    error::{Error, Result},
    store::Registry,
    web::{self, Id, Revision},
};
use axum::{
    extract::{FromRequest, Request, State as App},
    http::header,
    response::{IntoResponse, Response},
};
use dn7_protocol::host_keys::v1::{self, Decision, Review, State as Status, Target};
use rusqlite::{OptionalExtension, Transaction, params};

fn target(b: &Binding) -> Result<Target> {
    let target = Target {
        device_id: b.device_id,
        device_version: b
            .device_version
            .try_into()
            .map_err(|_| Error::Unavailable)?,
        identity_id: b.identity_id,
        identity_version: b
            .identity_version
            .try_into()
            .map_err(|_| Error::Unavailable)?,
        host: b.host.clone(),
        port: b.port.get(),
        algorithm: b.algorithm.clone(),
        fingerprint: b.fingerprint.clone(),
    };
    target.validate().map_err(|_| Error::Unavailable)?;
    Ok(target)
}

struct Stored {
    review: Review,
    // When a proposed change returns to the last accepted profile, the wire
    // state is pending. Retain that provenance across the next proposal.
    confirmed_before: bool,
}

impl Stored {
    fn reconcile(self, proposal: Target) -> Result<Self> {
        let mut review = self
            .review
            .reconcile(proposal)
            .map_err(|_| Error::Unavailable)?;
        if self.confirmed_before
            && self.review.state == Status::Pending
            && self.review.target != review.target
        {
            review.state = Status::Changed;
            review.previous = Some(self.review.target);
        }
        Ok(Self { review, ..self })
    }
}

fn read(tx: &Transaction<'_>, owner: &str, device: &str) -> Result<Option<Stored>> {
    let mut stmt=tx.prepare_cached(
        "SELECT review_json,confirmed_before FROM host_key_reviews WHERE owner_id=? AND device_id=?"
    )?;
    let row: Option<(String, bool)> = stmt
        .query_row(params![owner, device], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((json, confirmed_before)) = row else {
        return Ok(None);
    };
    let review = v1::decode_review(json.as_bytes()).map_err(|_| Error::Unavailable)?;
    if review.target.device_id.to_string() != device {
        return Err(Error::Unavailable);
    }
    Ok(Some(Stored {
        review,
        confirmed_before,
    }))
}

fn write(tx: &Transaction<'_>, owner: &str, entry: &Stored) -> Result<()> {
    let body = v1::encode_review(&entry.review).map_err(|_| Error::Unavailable)?;
    let document = std::str::from_utf8(&body).map_err(|_| Error::Unavailable)?;
    let changed = tx.execute(
        "INSERT INTO host_key_reviews(owner_id,device_id,review_json,confirmed_before)
         VALUES (?1,?2,?3,?4)
         ON CONFLICT(owner_id,device_id) DO UPDATE SET review_json=excluded.review_json,
           confirmed_before=excluded.confirmed_before
         WHERE host_key_reviews.version+1=excluded.version
           AND host_key_reviews.confirmed_before<=excluded.confirmed_before",
        params![
            owner,
            entry.review.target.device_id.to_string(),
            document,
            entry.confirmed_before
        ],
    )?;
    if changed != 1 {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn bindings(registry: &Registry) -> impl Iterator<Item = &Binding> {
    registry
        .terminals
        .bindings()
        .chain(registry.transfers.bindings())
}

/// Reconcile only actual, current inventory. The two roles must agree on the
/// entire binding at startup. Repeated identical enrollments are inert.
pub(crate) fn prepare(tx: &Transaction<'_>, registry: &Registry) -> Result<()> {
    reconcile(tx, bindings(registry))
}

/// A pre-enrolled future version may first match as a result of an asset
/// write. Materialize its gate in the same transaction as that change.
pub(crate) fn asset_written(
    tx: &Transaction<'_>,
    registry: &Registry,
    owner: &str,
    asset: &str,
) -> Result<()> {
    let owner = owner
        .parse::<dn7_protocol::types::AccountId>()
        .map_err(|_| Error::Unavailable)?;
    let asset = uuid::Uuid::parse_str(asset).map_err(|_| Error::Unavailable)?;
    reconcile(
        tx,
        bindings(registry).filter(|b| {
            b.owner_id == owner
                && (b.device_id.as_uuid() == &asset || b.identity_id.as_uuid() == &asset)
        }),
    )
}

fn reconcile<'a>(
    tx: &Transaction<'_>,
    assignments: impl Iterator<Item = &'a Binding>,
) -> Result<()> {
    for binding in assignments {
        let owner = binding.owner_id.to_string();
        let device = binding.device_id.to_string();
        let saved = read(tx, &owner, &device)?;
        if saved.is_none() && !binding.require_owner_confirmation {
            continue;
        }
        // Validate every protected assignment at boot, even when its asset
        // version is still in the future. Defer only the durable transition.
        let proposal = target(binding)?;
        if !binding.matches_inventory(tx)? {
            continue;
        }
        let entry = match saved {
            Some(saved) if saved.review.target == proposal => continue,
            Some(saved) => saved.reconcile(proposal)?,
            None => Stored {
                review: Review::pending(proposal).map_err(|_| Error::Unavailable)?,
                confirmed_before: false,
            },
        };
        write(tx, &owner, &entry)?;
    }
    Ok(())
}

/// Existing operator-only installations have no row. Once a decision is
/// required, removing the opt-in flag cannot remove the durable gate.
pub(crate) fn permits(tx: &Transaction<'_>, binding: &Binding) -> Result<bool> {
    let stored = read(
        tx,
        &binding.owner_id.to_string(),
        &binding.device_id.to_string(),
    )?;
    match stored {
        None => Ok(!binding.require_owner_confirmation),
        Some(saved) => {
            Ok(saved.review.state == Status::Trusted && saved.review.target == target(binding)?)
        }
    }
}

fn current(tx: &Transaction<'_>, registry: &Registry, owner: &str, device: &str) -> Result<Stored> {
    let binding = bindings(registry)
        .find(|b| b.owner_id.to_string() == owner && b.device_id.to_string() == device)
        .ok_or(Error::NotFound)?;
    if !binding.matches_inventory(tx)? {
        return Err(Error::NotFound);
    }
    let record = read(tx, owner, device)?.ok_or(Error::NotFound)?;
    if record.review.target != target(binding)? {
        return Err(Error::NotFound);
    }
    Ok(record)
}

fn response(review: Review) -> Result<Response> {
    let bytes = v1::encode_review(&review).map_err(|_| Error::Unavailable)?;
    let tag = format!("\"{}\"", review.version);
    Ok((
        [
            (header::ETAG, tag.as_str()),
            (header::CONTENT_TYPE, "application/json"),
        ],
        bytes,
    )
        .into_response())
}

pub(crate) async fn inspect(
    App(state): App<State>,
    session: Session,
    Id(device): Id,
) -> Result<Response> {
    let review = session
        .coordinated(&state, move |tx, user, _, _, registry| {
            Ok(current(tx, registry, &user.id, &device)?.review)
        })
        .await?;
    response(review)
}

pub(crate) struct Submission(Decision);
impl FromRequest<State> for Submission {
    type Rejection = Error;
    async fn from_request(request: Request, state: &State) -> Result<Self> {
        let bytes = web::raw_json(request, state).await?;
        v1::decode_decision(&bytes)
            .map(Self)
            .map_err(|error| match error {
                v1::Error::Oversize => Error::PayloadTooLarge,
                _ => Error::InvalidInput,
            })
    }
}

pub(crate) async fn update(
    App(state): App<State>,
    session: Session,
    Id(device): Id,
    Revision(version): Revision,
    Submission(decision): Submission,
) -> Result<Response> {
    let review = session
        .coordinated(&state, move |tx, user, _, _, registry| {
            let current = current(tx, registry, &user.id, &device)?;
            let review =
                current
                    .review
                    .decide(version as u64, &decision)
                    .map_err(|err| match err {
                        v1::Error::Stale => Error::VersionConflict,
                        v1::Error::Conflict | v1::Error::Exhausted => Error::OperationConflict,
                        _ => Error::Unavailable,
                    })?;
            let entry = Stored {
                review,
                confirmed_before: true,
            };
            // Store maintenance observes the change, retires any outstanding
            // sessions and transfers, and emits their revocations after commit.
            write(tx, &user.id, &entry)?;
            Ok(entry.review)
        })
        .await?;
    response(review)
}
