//! Optional local inbox. Only the private delivery socket accepts mail.
//! The normal browser can search and manage its owner's inbox.
mod api;
mod delivery;
mod ingress;
mod keys;
mod removal;
use crate::{
    State,
    error::{Error, Result},
};
use axum::{Extension, Router};
pub(crate) use ingress::Service;
pub(crate) use keys::Keys;
use rusqlite::{Transaction, params};

pub(crate) fn routes(keys: Keys) -> Router<State> {
    crate::account::protection::routes()
        .merge(api::routes())
        .merge(removal::routes())
        .layer(Extension(keys))
}

const MAX_MESSAGE: usize = 10_000_000;
const PART: usize = 65_536;
const LEASE: i64 = 60;
const MAX_REV: i64 = 9_007_199_254_740_991;

// Decimal bytes. These are integration capacities, deliberately independent
// from network credit, price and monthly subscription periods.
fn quota(plan: &str) -> Result<i64> {
    match plan {
        "free" => Ok(100_000_000),
        "pro" => Ok(1_000_000_000),
        "ultra" => Ok(10_000_000_000),
        _ => Err(Error::Unavailable),
    }
}

fn provision(tx: &Transaction<'_>, now: i64) -> Result<()> {
    let mut stmt =
        tx.prepare_cached("SELECT owner_id FROM mailbox_queue ORDER BY rowid LIMIT 32")?;
    let owners = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for owner in owners {
        // Re-read the live binding rather than applying an old job's contents.
        // Access is still gated on the live account and batch for every call.
        let processed = tx.execute(
            "INSERT INTO mailboxes(owner_id,address_revision,provisioned_at)
             SELECT p.owner_id,p.revision,?2 FROM address_profiles p
             JOIN address_claims c ON c.owner_id=p.owner_id AND c.active=1
             JOIN accounts a ON a.id=p.owner_id AND a.email=c.name||'@dn7.cn'
             JOIN recovery_batches b ON b.owner_id=p.owner_id
             WHERE p.owner_id=?1 AND b.confirmed_at<=?2 AND p.verified_at<=?2
             ON CONFLICT(owner_id) DO UPDATE SET address_revision=excluded.address_revision",
            params![owner, now],
        )?;
        // Keep the job during a clock regression. A real future confirmation
        // will enqueue its own job after a batch was replaced.
        if processed == 1
            || !tx
                .prepare(
                    "SELECT 1 FROM recovery_batches WHERE owner_id=? AND confirmed_at IS NOT NULL",
                )?
                .exists([&owner])?
        {
            tx.execute("DELETE FROM mailbox_queue WHERE owner_id=?", [owner])?;
        }
    }
    Ok(())
}
