//! A metering channel alone grants no task authority. Only a successful
//! grant write publishes its task guard. Final receipts grant no new I/O.
use super::{Registry, Service};
use crate::{
    error::{Error, Result},
    metering::ledger,
    transport::Gate,
};
use dn7_protocol::metering::v1::{AllocationId, Kind, Task, TaskId};
use rusqlite::{OptionalExtension, Transaction, params};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::sync::watch;

pub(crate) enum Proof {
    Live,
    Final,
}
pub(crate) enum Access {
    Allowed(Option<Gate>),
    Denied,
}
pub(super) struct Delivery {
    published: Arc<AtomicBool>,
    stopped: watch::Sender<()>,
}
impl Delivery {
    pub(super) fn new(entry: &ledger::Pending) -> Self {
        Self {
            published: entry.sent.clone(),
            stopped: watch::channel(()).0,
        }
    }
}

impl Registry {
    pub(crate) fn business(
        &self,
        tx: &Transaction<'_>,
        kind: Kind,
        id: impl ToString,
        proof: Proof,
    ) -> Result<Access> {
        if !self.enabled() {
            return Ok(Access::Allowed(None));
        }
        let role = if kind == Kind::Terminal {
            Service::Terminal
        } else {
            Service::Files
        };
        let Some(policy) = self.policies.values().find(|p| p.service == role) else {
            return Ok(Access::Denied);
        };
        let Some(peer) = self.links.get(&policy.open.instance_id) else {
            return Ok(Access::Denied);
        };
        if self.require(role).is_err() {
            return Ok(Access::Denied);
        }
        let id = id.to_string();
        let row = tx
            .prepare_cached(
                "SELECT t.allocation_id,t.complete,a.phase
            FROM traffic_tasks t JOIN traffic_allocations a ON a.allocation_id=t.allocation_id
            WHERE t.kind=? AND t.task_id=? AND a.control_id=?
            AND t.withdrawn_ms IS NULL AND a.withdrawn_ms IS NULL",
            )?
            .query_row(
                params![ledger::kind(kind), id, peer.control.control_id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((allocation, complete, phase)) = row else {
            return Ok(Access::Denied);
        };
        if complete || phase != "active" {
            return Ok(match proof {
                Proof::Live => Access::Denied,
                Proof::Final => Access::Allowed(None),
            });
        }
        let allocation: AllocationId = allocation.parse().map_err(|_| Error::Unavailable)?;
        let task_id: TaskId = id.parse().map_err(|_| Error::Unavailable)?;
        let Some(live) = self.live.get(&allocation) else {
            return Ok(Access::Denied);
        };
        let task = Task {
            scope: live.scope,
            kind,
            task_id,
        };
        let Some(delivery) = live.tasks.get(&task) else {
            return Ok(Access::Denied);
        };
        if live.scope.control() != peer.control || !delivery.published.load(Ordering::Acquire) {
            return Ok(Access::Denied);
        }
        if matches!(proof, Proof::Final) {
            return Ok(Access::Allowed(None));
        }
        let now = Instant::now();
        if now >= live.until || !live.validity.live(now) {
            return Ok(Access::Denied);
        }
        Ok(Access::Allowed(Some(Gate {
            stopped: delivery.stopped.subscribe(),
            validity: live.validity,
            until: live.until,
        })))
    }
}
