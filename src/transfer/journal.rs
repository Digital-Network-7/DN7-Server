//! Durable task intent and last acknowledged state. An active row carries
//! the exact Grant needed to conservatively restore the Core machine after
//! a crash. No credential or positive acknowledgment is reissued from disk.
use super::policy::Policy;
use crate::error::{Error, Result};
use dn7_protocol::transfer::v1::{self, Create, Grant, Machine, Status, TransferId};
use ring::digest::{Digest, SHA256, digest};
use rusqlite::{OptionalExtension, Transaction, params};
use uuid::Uuid;

pub(super) struct Caller {
    pub owner: String,
    pub login: Digest,
}
pub(super) struct Intent {
    pub key: Digest,
    pub request: Create,
}

pub(super) fn check_new(tx: &Transaction<'_>, caller: &Caller, op: &Intent) -> Result<()> {
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM transfer_tasks WHERE owner_id=?1 AND operation_hash=?2)
           OR EXISTS(SELECT 1 FROM transfer_fences WHERE owner_id=?1 AND operation_hash=?2)",
        params![caller.owner, op.key.as_ref()],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(Error::OperationConflict);
    }
    Ok(())
}

// A status read alone can race the original creation. A user choosing to
// close that race either gets the original status or prevents a late insert.
// No ticket is issued or cancelled. Creation and this decision share the
// same SQLite writer and authenticated login check.
pub(super) fn reconcile(
    tx: &Transaction<'_>,
    caller: &Caller,
    op: &Intent,
) -> Result<Option<Status>> {
    match resolve(tx, caller, op) {
        Ok(status) => return Ok(Some(status)),
        Err(Error::NotFound) => (),
        Err(other) => return Err(other),
    }
    let canonical = v1::encode(&op.request).map_err(|_| Error::InvalidInput)?;
    let body_hash = digest(&SHA256, &canonical);
    let found = tx
        .query_row(
            "SELECT login_hash=?3 AND request_digest=?4 FROM transfer_fences
            WHERE owner_id=?1 AND operation_hash=?2",
            params![
                caller.owner,
                op.key.as_ref(),
                caller.login.as_ref(),
                body_hash.as_ref()
            ],
            |row| row.get::<_, bool>(0),
        )
        .optional()?;
    if let Some(same) = found {
        return if same {
            Ok(None)
        } else {
            Err(Error::OperationConflict)
        };
    }
    // A 404 may also mean that a different login owns this operation.
    // Never confirm absence or disclose status across logins.
    check_new(tx, caller, op)?;
    if tx
        .prepare_cached("SELECT 1 FROM transfer_fences WHERE login_hash=? LIMIT 1 OFFSET 255")?
        .exists([caller.login.as_ref()])?
    {
        return Err(Error::RateLimited);
    }
    tx.execute(
        "INSERT INTO transfer_fences(owner_id,login_hash,operation_hash,request_digest)
                VALUES(?,?,?,?)",
        params![
            caller.owner,
            caller.login.as_ref(),
            op.key.as_ref(),
            body_hash.as_ref()
        ],
    )?;
    Ok(None)
}

pub(super) struct Admission<'a> {
    pub caller: &'a Caller,
    pub intent: &'a Intent,
    pub policy: &'a Policy,
    pub channel: Uuid,
    pub allocation: &'a Grant,
    pub status: Status,
    pub wall: i64,
}

pub(super) fn create(tx: &Transaction<'_>, admit: Admission<'_>) -> Result<()> {
    let Admission {
        caller,
        intent,
        policy,
        channel,
        allocation,
        status,
        wall,
    } = admit;
    let request = v1::encode(&intent.request).map_err(|_| Error::Unavailable)?;
    let bytes = serde_json::to_vec(allocation).map_err(|_| Error::Unavailable)?;
    let status = v1::encode(&status).map_err(|_| Error::Unavailable)?;
    tx.execute(
        "INSERT INTO transfer_tasks(transfer_id,owner_id,login_hash,operation_hash,request,
        device_id,device_version,identity_id,identity_version,relay_id,instance_id,channel_id,
        allocation,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            allocation.transfer_id.to_string(),
            caller.owner,
            caller.login.as_ref(),
            intent.key.as_ref(),
            request,
            allocation.device_id.to_string(),
            allocation.device_version.get(),
            allocation.identity_id.to_string(),
            allocation.identity_version.get(),
            policy.relay_id.to_string(),
            policy.instance_id,
            channel.to_string(),
            bytes,
            status,
            wall
        ],
    )?;
    Ok(())
}

/// Commit redemption before the grant is returned. The clipped lease TTL
/// may differ from the original maximum near login or certificate expiry.
pub(super) fn redeem(tx: &Transaction<'_>, allocation: &Grant, wall: i64) -> Result<()> {
    let bytes = serde_json::to_vec(allocation).map_err(|_| Error::Unavailable)?;
    if tx.execute(
        "UPDATE transfer_tasks SET allocation=?,redeemed_at=? WHERE transfer_id=?
         AND completed_at IS NULL AND redeemed_at IS NULL",
        params![bytes, wall, allocation.transfer_id.to_string()],
    )? != 1
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn decode(id: &str, raw: &[u8]) -> Result<Status> {
    let value: Status = v1::decode(raw).map_err(|_| Error::Unavailable)?;
    if value.transfer_id.to_string() != id {
        return Err(Error::Unavailable);
    }
    Ok(value)
}

pub(super) fn resolve(tx: &Transaction<'_>, caller: &Caller, op: &Intent) -> Result<Status> {
    let (id,request,status):(String,Vec<u8>,Vec<u8>)=tx.query_row(
        "SELECT transfer_id,request,status FROM transfer_tasks WHERE owner_id=? AND login_hash=? AND operation_hash=?",
        params![caller.owner,caller.login.as_ref(),op.key.as_ref()],
        |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))
    ).optional()?.ok_or(Error::NotFound)?;
    if request != v1::encode(&op.request).map_err(|_| Error::InvalidInput)? {
        return Err(Error::OperationConflict);
    }
    decode(&id, &status)
}

pub(super) fn read(tx: &Transaction<'_>, owner: &str, id: TransferId) -> Result<Status> {
    let raw: Vec<u8> = tx
        .query_row(
            "SELECT status FROM transfer_tasks WHERE owner_id=? AND transfer_id=?",
            params![owner, id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    decode(&id.to_string(), &raw)
}

pub(super) fn save(tx: &Transaction<'_>, status: Status, wall: i64) -> Result<()> {
    let raw = v1::encode(&status).map_err(|_| Error::Unavailable)?;
    let end = status.phase.stopped().then_some(wall);
    if tx.execute(
        "UPDATE transfer_tasks SET status=?1,completed_at=?2,
       allocation=CASE WHEN ?2 IS NULL THEN allocation ELSE NULL END
       WHERE transfer_id=?3 AND completed_at IS NULL",
        params![raw, end, status.transfer_id.to_string()],
    )? != 1
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

/// Treat every active row as interrupted, even if the new process has the
/// same configuration. A persisted publication attempt is never replayed.
pub(super) fn recover(tx: &Transaction<'_>, wall: i64) -> Result<()> {
    let mut query = tx.prepare(
        "SELECT transfer_id,allocation,status FROM transfer_tasks WHERE completed_at IS NULL",
    )?;
    let records = query
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(query);
    for (id, grant, raw) in records {
        let allocation = serde_json::from_slice(&grant).map_err(|_| Error::Unavailable)?;
        let status = decode(&id, &raw)?;
        let stopped = Machine::restore(allocation, status)
            .map_err(|_| Error::Unavailable)?
            .status();
        save(tx, stopped, wall)?;
    }
    Ok(())
}

/// Account suspension, stale versions, unlink, deletion, logout and session
/// rotation are observed in the same transaction as the triggering write.
pub(super) fn revoked(tx: &Transaction<'_>, wall: i64) -> Result<Vec<TransferId>> {
    let mut query = tx.prepare_cached(
        "SELECT t.transfer_id FROM transfer_tasks t
       JOIN accounts a ON a.id=t.owner_id
       LEFT JOIN browser_sessions b ON b.token_hash=t.login_hash AND b.owner_id=t.owner_id
       LEFT JOIN devices d ON d.id=t.device_id AND d.owner_id=t.owner_id
       LEFT JOIN identities i ON i.id=t.identity_id AND i.owner_id=t.owner_id
       LEFT JOIN host_key_reviews h ON h.device_id=t.device_id AND h.owner_id=t.owner_id
       WHERE t.completed_at IS NULL AND
        (a.suspended OR b.token_hash IS NULL OR b.expires_at<=?1 OR b.issued_at>?1
         OR d.id IS NULL OR i.id IS NULL OR d.identity_id IS NOT i.id
         OR (h.device_id IS NOT NULL AND h.state!='trusted')
         OR d.version!=t.device_version OR i.version!=t.identity_version)",
    )?;
    query
        .query_map([wall], |row| row.get::<_, String>(0))?
        .map(|x| x?.parse::<TransferId>().map_err(|_| Error::Unavailable))
        .collect()
}
