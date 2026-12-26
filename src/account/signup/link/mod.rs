//! An existing account and a platform identity must approve the same
//! transaction. A link is never a login, a registration grant, or a ticket.
mod browser;
mod mobile;

use super::{Adapter, Delivery, otp};
use crate::{
    State,
    account::{Session, protection, reserve_attempts, security, time},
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
use ring::{digest, hmac};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

const TTL: i64 = 120;
pub(super) const PROOF_PREFIX: &str = "ml1.";

#[derive(Clone)]
struct Context {
    factors: Option<Keys>,
    process: String,
    origin: Instant,
}

pub(super) fn routes(factors: Option<Keys>) -> Router<State> {
    Router::new()
        .route("/api/v1/account/mini", get(browser::status))
        .route("/api/v1/account/mini/start", post(browser::start))
        .route("/api/v1/account/mini/cancel", post(browser::cancel))
        .route("/api/v1/account/mini/confirm", post(browser::confirm))
        .route("/api/v1/auth/mini/link/preview", post(mobile::preview))
        .route("/api/v1/auth/mini/link/approve", post(mobile::approve))
        .route("/api/v1/auth/mini/link/cancel", post(mobile::cancel))
        .layer(Extension(Context {
            factors,
            process: Uuid::new_v4().to_string(),
            origin: Instant::now(),
        }))
}

impl Context {
    fn elapsed(&self) -> Result<i64> {
        i64::try_from(self.origin.elapsed().as_millis()).map_err(|_| Error::Unavailable)
    }

    // A persisted wall-clock high-water mark rejects clock rollback. A
    // process-local deadline also bounds a stopped clock. Never reuse an
    // instant or an HMAC from a previous process after restart or restore.
    fn prune(&self, tx: &Transaction<'_>, now: i64) -> Result<()> {
        time::issue(tx, now)?;
        tx.execute(
            "DELETE FROM mini_links WHERE process_id<>?1 OR issued_at>?2 OR expires_at<=?2
             OR deadline_ms<=?3 OR failures>=5",
            params![self.process, now, self.elapsed()?],
        )?;
        Ok(())
    }
}

// Both human-entered codes have 40 independent random bits. They have
// separate domains from each other, from signup and from app-side proofs.
fn code() -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(BASE32_NOPAD.encode(&random::<5>()?)))
}

fn valid_code(value: &str) -> bool {
    value.len() == 8
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7'))
}

fn material(purpose: &str, challenge: &str, value: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("dn7:mini-link:v1:{purpose}:{challenge}:{value}"))
}

fn tag(adapter: &Adapter, purpose: &str, challenge: &str, value: &str) -> hmac::Tag {
    hmac::sign(&adapter.key, material(purpose, challenge, value).as_bytes())
}

fn matches(
    adapter: &Adapter,
    purpose: &str,
    challenge: &str,
    value: &str,
    expected: &[u8],
) -> bool {
    hmac::verify(
        &adapter.key,
        material(purpose, challenge, value).as_bytes(),
        expected,
    )
    .is_ok()
}
