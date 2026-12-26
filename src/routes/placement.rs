//! Device identity persists across installation changes. Control generations,
//! leases and credentials never do. Use the same writer as the route journal.
use crate::{
    error::{Error, Result},
    transport::Validity,
};
use dn7_policy::networks::Region;
use dn7_policy::{
    MAX_TIME,
    binding::{Binding, Node},
};
use dn7_protocol::types::{DeviceId, RelayId};
use rusqlite::{OptionalExtension, Transaction, params};
use std::time::Instant;

pub(super) fn partition(tx: &Transaction<'_>, relay: RelayId) -> Result<Option<Region>> {
    let name: Option<String> = tx
        .query_row(
            "SELECT region FROM route_partitions WHERE relay_id=?",
            [relay.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    match name.as_deref() {
        Some("mainland") => Ok(Some(Region::Mainland)),
        Some("overseas") => Ok(Some(Region::Overseas)),
        None => Ok(None),
        _ => Err(Error::Unavailable),
    }
}

/// Configuration changes cannot move a published node across partitions.
pub(super) fn remember(tx: &Transaction<'_>, relay: RelayId, region: Option<Region>) -> Result<()> {
    if let Some(saved) = partition(tx, relay)? {
        if Some(saved) != region {
            return Err(Error::InvalidInput);
        }
    } else if let Some(region) = region {
        let value = match region {
            Region::Mainland => "mainland",
            Region::Overseas => "overseas",
        };
        changed(tx.execute(
            "INSERT INTO route_partitions(relay_id,region) VALUES(?,?)",
            params![relay.to_string(), value],
        )?)?;
    }
    Ok(())
}

pub(super) struct Retirement {
    node: Node,
    // An unbounded identity has no retirement clock. The certificate,
    // capacity and revocation checks still independently apply.
    bound: Option<Validity>,
    retired: bool,
}

impl Retirement {
    pub fn new(relay: RelayId, expires_at: Option<u64>) -> Result<Self> {
        let node = Node { relay, expires_at };
        if !node.available(0) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            node,
            bound: None,
            retired: false,
        })
    }

    pub fn node(&self) -> Node {
        self.node
    }

    pub fn retired(&self) -> bool {
        self.retired
    }

    pub fn recover(&mut self, tx: &Transaction<'_>, now: u64) -> Result<()> {
        let id = self.node.relay.to_string();
        let prior: Option<(u64, bool)> = tx
            .query_row(
                "SELECT expires_at,retired FROM route_retirements WHERE relay_id=?",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some(end) = self
            .node
            .expires_at
            .into_iter()
            .chain(prior.map(|v| v.0))
            .min()
        else {
            return Ok(());
        };
        if !(1..=MAX_TIME).contains(&end) {
            return Err(Error::Unavailable);
        }
        self.node.expires_at = Some(end);
        let retired = self.retired || prior.is_some_and(|v| v.1) || now >= end;
        // Never extend the monotonic guard during an in-process authority reset.
        let bound = if retired {
            None
        } else {
            Validity::seconds(0, end as i64)
                .ok()
                .map(|v| self.bound.map_or(v, |b| v.intersect(b)))
        };
        let retired = retired || !bound.is_some_and(|v| v.live(Instant::now()));
        if prior != Some((end, retired)) {
            changed(tx.execute(
                "INSERT INTO route_retirements(relay_id,expires_at,retired) VALUES (?,?,?)
                 ON CONFLICT(relay_id) DO UPDATE SET expires_at=excluded.expires_at,retired=excluded.retired",
                params![id,end,retired],
            )?)?;
        }
        self.retired = retired;
        self.bound = bound;
        Ok(())
    }

    /// Seal the observed retirement even if the system clock later regresses.
    pub fn maintain(&mut self, tx: &Transaction<'_>) -> Result<()> {
        if !self.retired && self.bound.is_some_and(|b| !b.live(Instant::now())) {
            changed(tx.execute(
                "UPDATE route_retirements SET retired=1 WHERE relay_id=? AND retired=0",
                [self.node.relay.to_string()],
            )?)?;
            self.retired = true;
        }
        Ok(())
    }

    /// Clip not just the send deadline, but also each ticket and renewal.
    pub fn restrict(&self, validity: Validity) -> Option<Validity> {
        if self.retired {
            return None;
        }
        let v = match self.node.expires_at {
            Some(_) => validity.intersect(self.bound?),
            None => validity,
        };
        v.live(Instant::now()).then_some(v)
    }
}

fn changed(n: usize) -> Result<()> {
    if n == 1 {
        Ok(())
    } else {
        Err(Error::Unavailable)
    }
}

/// The last device observation can predate a tighter retirement announced
/// while it was offline. Removing a listener must not discard that decision.
pub(super) fn without_listener(tx: &Transaction<'_>, mut node: Node) -> Result<Node> {
    let remembered: Option<u64> = tx
        .query_row(
            "SELECT expires_at FROM route_retirements WHERE relay_id=?",
            [node.relay.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    node.expires_at = node.expires_at.into_iter().chain(remembered).min();
    Ok(node)
}

pub(super) fn get(tx: &Transaction<'_>, device: DeviceId) -> Result<Option<Binding>> {
    let Some((revision,current,end,successor,next))=tx.query_row(
        "SELECT revision,current_id,current_end,successor_id,successor_end FROM device_placements WHERE device_id=?",
        [device.to_string()],|r|Ok((r.get(0)?,r.get::<_,String>(1)?,r.get(2)?,r.get::<_,Option<String>>(3)?,r.get(4)?))
    ).optional()? else {return Ok(None)};
    let node = |id: String, expires_at| -> Result<Node> {
        Ok(Node {
            relay: id.parse().map_err(|_| Error::Unavailable)?,
            expires_at,
        })
    };
    let binding = Binding {
        device,
        revision,
        current: node(current, end)?,
        successor: successor.map(|id| node(id, next)).transpose()?,
    };
    binding
        .check(device, None)
        .map_err(|_| Error::Unavailable)?;
    Ok(Some(binding))
}

/// Only call this for a locally authenticated, approved route. The caller
/// determines whether the proposed change is an initial selection, schedule
/// update or proved handover. Repeated reads do not consume a revision.
pub(super) fn publish(
    tx: &Transaction<'_>,
    device: DeviceId,
    previous: Option<Binding>,
    current: Node,
    successor: Option<Node>,
) -> Result<Binding> {
    if let Some(old) = previous
        && old.device == device
        && old.current == current
        && old.successor == successor
    {
        return Ok(old);
    }
    let revision = previous.map_or(1, |v| v.revision.saturating_add(1));
    let binding = Binding {
        device,
        revision,
        current,
        successor,
    };
    binding
        .check(device, previous)
        .map_err(|_| Error::Unavailable)?;
    let key = device.to_string();
    let relay = current.relay.to_string();
    let next = successor.map(|n| n.relay.to_string());
    let next_end = successor.and_then(|n| n.expires_at);
    changed(if let Some(old) = previous {
        tx.execute("UPDATE device_placements SET revision=?,current_id=?,current_end=?,successor_id=?,successor_end=?
            WHERE device_id=? AND revision=?",params![revision,relay,current.expires_at,next,next_end,key,old.revision])?
    } else {
        tx.execute("INSERT INTO device_placements(device_id,revision,current_id,current_end,successor_id,successor_end)
            VALUES (?,?,?,?,?,?)",params![key,revision,relay,current.expires_at,next,next_end])?
    })?;
    Ok(binding)
}

#[cfg(test)]
mod tests;
