//! Only durable authorization belongs here. Pairing, preview challenges,
//! metrics and control connections are bounded to their live transports.
use super::{fresh, policy::Installation};
use crate::error::{Error, Result};
use dn7_protocol::{
    agent::v1::{Binding, BrowserContext},
    types::{AccountId, DeviceId, RequestId},
};
use rusqlite::{OptionalExtension, Transaction, params};

pub(super) fn context(
    tx: &Transaction<'_>,
    owner: &str,
    token_hash: &[u8],
) -> Result<BrowserContext> {
    let account = owner.parse().map_err(|_| Error::Unavailable)?;
    let current: Option<String> = tx
        .query_row(
            "SELECT generation FROM agent_logins WHERE token_hash=?",
            [token_hash],
            |r| r.get(0),
        )
        .optional()?;
    let login = if let Some(id) = current {
        id.parse().map_err(|_| Error::Unavailable)?
    } else {
        let id = fresh::<RequestId>()?;
        tx.execute(
            "INSERT INTO agent_logins(token_hash,generation) VALUES(?,?)",
            params![token_hash, id.to_string()],
        )?;
        id
    };
    Ok(BrowserContext { account, login })
}

pub(super) fn allow_lookup(tx: &Transaction<'_>, owner: AccountId, now: i64) -> Result<bool> {
    // Count failures and successful previews alike. A rejected lookup returns
    // a typed reply, so the counter commits with the HTTP operation.
    tx.execute("DELETE FROM agent_lookups WHERE started_at<=?", [now - 60])?;
    for (bucket, limit) in [(owner.to_string(), 8), ("all".to_string(), 120)] {
        if tx.execute(
            "INSERT INTO agent_lookups(bucket,started_at,attempts) VALUES(?,?,1)
     ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1 WHERE attempts<?",
            params![bucket, now, limit],
        )? == 0
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn unused(
    tx: &Transaction<'_>,
    slot: RequestId,
    installation: &Installation,
) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM agent_bindings WHERE installation_id=?)
        AND NOT EXISTS(SELECT 1 FROM agent_keys WHERE key_digest IN (?,?))",
        params![
            slot.to_string(),
            installation.control.key,
            installation.enrollment.key
        ],
        |r| r.get(0),
    )?)
}

pub(crate) fn owns(tx: &Transaction<'_>, owner: AccountId, binding: Binding) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_bindings
          WHERE owner_id=? AND device_id=? AND agent_id=? AND revoked_at IS NULL)",
        params![
            owner.to_string(),
            binding.device_id.to_string(),
            binding.agent_id.to_string()
        ],
        |r| r.get(0),
    )?)
}

pub(super) fn authenticated(
    tx: &Transaction<'_>,
    slot: RequestId,
    installation: &Installation,
    binding: Binding,
) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_bindings b
    JOIN accounts a ON b.owner_id=a.id AND a.suspended=0
    JOIN agent_keys e ON e.installation_id=b.installation_id AND e.role='enrollment'
    JOIN agent_keys c ON c.installation_id=b.installation_id AND c.role='control'
    WHERE b.installation_id=? AND b.device_id=? AND b.agent_id=? AND b.revoked_at IS NULL
      AND e.leaf_digest=? AND e.key_digest=? AND c.leaf_digest=? AND c.key_digest=?)",
        params![
            slot.to_string(),
            binding.device_id.to_string(),
            binding.agent_id.to_string(),
            installation.enrollment.leaf,
            installation.enrollment.key,
            installation.control.leaf,
            installation.control.key
        ],
        |r| r.get(0),
    )?)
}

pub(super) fn bind(
    tx: &Transaction<'_>,
    owner: AccountId,
    slot: RequestId,
    installation: &Installation,
    binding: Binding,
    name: &str,
    now: i64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO agent_bindings(
             installation_id, owner_id, device_id, agent_id, device_name, bound_at
         ) VALUES(?,?,?,?,?,?)",
        params![
            slot.to_string(),
            owner.to_string(),
            binding.device_id.to_string(),
            binding.agent_id.to_string(),
            name,
            now
        ],
    )?;
    for (role, pin) in [
        ("control", installation.control),
        ("enrollment", installation.enrollment),
    ] {
        tx.execute(
            "INSERT INTO agent_keys(installation_id,role,key_digest,leaf_digest) VALUES(?,?,?,?)",
            params![slot.to_string(), role, pin.key, pin.leaf],
        )?;
    }
    Ok(())
}

pub(super) fn revoke(
    tx: &Transaction<'_>,
    owner: AccountId,
    binding: Binding,
    now: i64,
) -> Result<bool> {
    Ok(tx.execute(
        "UPDATE agent_bindings SET revoked_at=?
    WHERE owner_id=? AND device_id=? AND agent_id=? AND revoked_at IS NULL",
        params![
            now,
            owner.to_string(),
            binding.device_id.to_string(),
            binding.agent_id.to_string()
        ],
    )? == 1)
}

// This bounds one owner response, independently of the trusted slot budget.
const PAGE_SIZE: usize = 128;

pub(super) struct Page {
    pub items: Vec<(Binding, String)>,
    pub next: Option<DeviceId>,
}

pub(super) fn devices(
    tx: &Transaction<'_>,
    owner: &str,
    start: &str,
    inclusive: bool,
) -> Result<Page> {
    let mut statement = tx.prepare_cached(
        "SELECT device_id,agent_id,device_name FROM agent_bindings
         WHERE owner_id=?1 AND revoked_at IS NULL AND device_id>=?2
           AND (?3 OR device_id<>?2)
         ORDER BY device_id LIMIT ?4",
    )?;
    let mut rows = statement.query(params![owner, start, inclusive, PAGE_SIZE + 1])?;
    let mut items = Vec::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let agent: String = row.get(1)?;
        let binding = Binding {
            device_id: id.parse().map_err(|_| Error::Unavailable)?,
            agent_id: agent.parse().map_err(|_| Error::Unavailable)?,
        };
        items.push((binding, row.get(2)?));
    }
    let next = if items.len() > PAGE_SIZE {
        items.truncate(PAGE_SIZE);
        items.last().map(|(binding, _)| binding.device_id)
    } else {
        None
    };
    Ok(Page { items, next })
}

/// Look up only the bounded set of live controls. Do not scan a possibly
/// large offline directory to find the devices eligible for a request.
pub(super) fn online(tx: &Transaction<'_>, owner: &str, controls: &[Binding]) -> Result<Page> {
    let mut statement = tx.prepare_cached(
        "SELECT device_name FROM agent_bindings
         WHERE owner_id=? AND device_id=? AND agent_id=? AND revoked_at IS NULL",
    )?;
    let mut items = Vec::new();
    for binding in controls {
        let name = statement
            .query_row(
                params![
                    owner,
                    binding.device_id.to_string(),
                    binding.agent_id.to_string()
                ],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(name) = name {
            items.push((*binding, name));
        }
    }
    items.sort_unstable_by_key(|(binding, _)| *binding.device_id.as_uuid());
    if items.len() > PAGE_SIZE {
        return Err(Error::Unavailable);
    }
    Ok(Page { items, next: None })
}
