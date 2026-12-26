//! Serialized owner of the single file control generation. Registering a new
//! channel invalidates the previous generation. Admission only gates new work.
use super::{
    CAPACITY,
    journal::{self, Caller, Intent},
    policy::Policy,
    task::Task,
};
use crate::error::{Error, Result};
use crate::transport::{Admission, Gate, Validity};
use dn7_protocol::{
    transfer::v1::{
        Body, Denied, Interruption, Issued, Lease, Message, Operation, Outcome, Report, Status,
        TransferId,
    },
    types::{ByteCount, DeviceId, IdentityId},
};
use ring::{hmac, rand::SystemRandom};
use rusqlite::Transaction;
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

pub(crate) struct Registry {
    policy: Option<Policy>,
    key: hmac::Key,
    base: Instant,
    link: Option<Link>,
    active: HashMap<TransferId, Task>,
    // Only final receipts can outlive the active allocation. None of these
    // acknowledge streaming, renewal or a commit intention.
    receipts: VecDeque<(Report, Instant)>,
    outbox: Vec<Lease>,
    failed: bool,
}
struct Link {
    epoch: Uuid,
    admission: Admission,
    events: mpsc::Sender<Lease>,
    _stop: watch::Sender<()>,
}
pub(super) struct Channel {
    pub validity: Validity,
    pub epoch: Uuid,
    pub admission: Admission,
    pub events: mpsc::Receiver<Lease>,
    pub stopped: watch::Receiver<()>,
}
pub(super) struct Reply {
    pub message: Message,
    pub guards: crate::transport::Guards,
}
#[derive(Serialize)]
pub(super) struct Capability {
    device_id: DeviceId,
    device_version: i64,
    identity_id: IdentityId,
    identity_version: i64,
    relay_origin: String,
    operations: Vec<Operation>,
    max_bytes: ByteCount,
}

impl Registry {
    pub(crate) fn dormant() -> Result<Self> {
        Self::new(None)
    }
    pub(crate) fn compatible(&self, instance: &str, addresses: &[std::net::SocketAddr]) -> bool {
        self.policy.as_ref().is_none_or(|p| {
            p.instance_id != instance && !p.addresses.iter().any(|a| addresses.contains(a))
        })
    }

    pub(super) fn new(policy: Option<Policy>) -> Result<Self> {
        Ok(Self {
            policy,
            base: Instant::now(),
            key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .map_err(|_| Error::Unavailable)?,
            link: None,
            active: HashMap::new(),
            receipts: VecDeque::new(),
            outbox: Vec::new(),
            failed: false,
        })
    }
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
    pub(crate) fn fence(&mut self) {
        self.link = None;
        self.active.clear();
        self.outbox.clear();
        self.receipts.clear();
        self.failed = true;
    }
    pub(crate) fn reset(&mut self, tx: &Transaction<'_>, wall: i64) -> Result<()> {
        self.fence();
        journal::recover(tx, wall)?;
        self.failed = false;
        Ok(())
    }
    pub(super) fn connect(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        admission: Admission,
    ) -> Result<Channel> {
        if !self
            .policy
            .as_ref()
            .is_some_and(|p| p.validity.live(Instant::now()))
        {
            return Err(Error::RelayUnavailable);
        }
        self.reset(tx, wall)?;
        let epoch = Uuid::new_v4();
        let (send, events) = mpsc::channel(CAPACITY);
        let (stop, stopped) = watch::channel(());
        self.link = Some(Link {
            epoch,
            admission: admission.clone(),
            events: send,
            _stop: stop,
        });
        Ok(Channel {
            validity: self.policy.as_ref().ok_or(Error::Unavailable)?.validity,
            epoch,
            admission,
            events,
            stopped,
        })
    }
    pub(super) fn disconnect(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        epoch: Uuid,
    ) -> Result<()> {
        if self.link.as_ref().is_some_and(|l| l.epoch == epoch) {
            self.reset(tx, wall)?
        }
        Ok(())
    }
    fn live(&self, now: Instant) -> Option<(&Policy, &Link)> {
        let (policy, link) = (self.policy.as_ref()?, self.link.as_ref()?);
        (!self.failed && policy.validity.live(now) && !link.events.is_closed())
            .then_some((policy, link))
    }
    /// File control connectivity is independent of terminal control and admission.
    pub(crate) fn connection_status(&self) -> (bool, Option<&Admission>) {
        (
            self.policy.is_some(),
            self.live(Instant::now()).map(|(_, link)| &link.admission),
        )
    }
    pub(crate) fn needs_maintenance(&self) -> bool {
        self.failed
            || !self.active.is_empty()
            || (self.link.is_some() && self.live(Instant::now()).is_none())
    }
    pub(crate) fn maintain(&mut self, tx: &Transaction<'_>, wall: i64, now: Instant) -> Result<()> {
        if self.failed || (self.link.is_some() && self.live(now).is_none()) {
            return self.reset(tx, wall);
        }
        if self.active.is_empty() {
            return Ok(());
        }
        for id in journal::revoked(tx, wall)? {
            self.interrupt(tx, id, Interruption::Cancel, wall)?;
        }
        let expired: Vec<_> = self
            .active
            .iter_mut()
            .filter_map(|(id, task)| task.expired(self.base, now).then_some(*id))
            .collect();
        for id in expired {
            self.interrupt(tx, id, Interruption::Lost, wall)?;
        }
        Ok(())
    }

    pub(crate) fn enforce(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        node: crate::node::Window,
        metering: &crate::metering::Registry,
    ) -> Result<()> {
        use crate::{
            metering::{Access, Proof},
            node::Window,
        };
        use dn7_protocol::{metering::v1::Kind, transfer::v1::Phase};
        let mode = node.current();
        if matches!(mode, Window::Unmanaged | Window::Open(_)) {
            return Ok(());
        }
        let mut stopped = Vec::new();
        for (id, task) in &mut self.active {
            if let Window::Draining { cutoff, fence, .. } = mode
                && matches!(task.status().phase, Phase::Streaming | Phase::Committing)
            {
                // An initial Streaming ACK can precede the first allocation.
                // Require evidence of delivery for a metered file, but allow
                // its already completed traffic to be followed by the result.
                let kind = match task.grant.operation {
                    Operation::Upload => Some(Kind::Upload),
                    Operation::Download => Some(Kind::Download),
                    Operation::List => None,
                };
                let established = match kind {
                    Some(kind) => matches!(
                        metering.business(tx, kind, id, Proof::Final)?,
                        Access::Allowed(_)
                    ),
                    None => true,
                };
                if established && task.drain(self.base, cutoff, fence) {
                    continue;
                }
            }
            stopped.push(*id);
        }
        for id in stopped {
            self.interrupt(tx, id, Interruption::Lost, wall)?;
        }
        Ok(())
    }

    fn interrupt(
        &mut self,
        tx: &Transaction<'_>,
        id: TransferId,
        why: Interruption,
        wall: i64,
    ) -> Result<Status> {
        let task = self.active.remove(&id).ok_or(Error::Unavailable)?;
        let (status, event) = task.interrupt(why);
        journal::save(tx, status, wall)?;
        if let Some(lease) = event {
            self.outbox.push(lease)
        }
        Ok(status)
    }
    /// An undeliverable revocation requires closing the entire generation.
    /// The next operation recovers all interrupted rows before serving reads.
    pub(crate) fn committed(&mut self) {
        for event in std::mem::take(&mut self.outbox) {
            if self
                .link
                .as_ref()
                .is_none_or(|l| l.events.try_send(event).is_err())
            {
                self.fence();
                break;
            }
        }
    }
    pub(super) fn cancel(
        &mut self,
        tx: &Transaction<'_>,
        owner: &str,
        id: TransferId,
        wall: i64,
    ) -> Result<Status> {
        let status = journal::read(tx, owner, id)?;
        if status.phase.stopped() {
            return Ok(status);
        }
        self.interrupt(tx, id, Interruption::Cancel, wall)
    }
    pub(super) fn capabilities(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
    ) -> Result<Vec<Capability>> {
        let mut items = Vec::new();
        if let Some((policy, link)) = self.live(Instant::now())
            && link.admission.allows()
        {
            for approval in &policy.bindings {
                let target = &approval.target;
                if target.owner_id.to_string() == owner && target.current(tx)? {
                    items.push(Capability {
                        device_id: target.device_id,
                        device_version: target.device_version,
                        identity_id: target.identity_id,
                        identity_version: target.identity_version,
                        relay_origin: policy.origin.clone(),
                        operations: approval.operations.clone(),
                        max_bytes: approval.max_bytes,
                    })
                }
            }
        }
        Ok(items)
    }
    pub(super) fn create(
        &mut self,
        tx: &Transaction<'_>,
        caller: &Caller,
        intent: Intent,
        wall: i64,
    ) -> Result<Issued> {
        journal::check_new(tx, caller, &intent)?;
        let (policy, link) = self.live(Instant::now()).ok_or(Error::RelayUnavailable)?;
        if !link.admission.allows() {
            return Err(Error::RelayUnavailable);
        }
        let binding = policy
            .bindings
            .iter()
            .find(|b| {
                let target = &b.target;
                target.owner_id.to_string() == caller.owner
                    && target.device_id == intent.request.device_id
                    && target.identity_id == intent.request.identity_id
                    && b.operations.contains(&intent.request.operation)
            })
            .ok_or(Error::TransferDenied)?;
        if !binding.target.current(tx)? {
            return Err(Error::TransferDenied);
        }
        if self.active.len() >= CAPACITY {
            return Err(Error::RelayUnavailable);
        }
        let (task, issued) = Task::issue(
            &self.key,
            binding,
            &intent.request,
            &policy.origin,
            crate::assignment::window(tx, &caller.owner, caller.login, policy.validity)?,
            Instant::now(),
        )?;
        journal::create(
            tx,
            journal::Admission {
                caller,
                intent: &intent,
                policy,
                channel: link.epoch,
                allocation: &task.grant,
                status: task.status(),
                wall,
            },
        )?;
        self.active.insert(issued.transfer_id, task);
        Ok(issued)
    }

    fn report(
        &mut self,
        tx: &Transaction<'_>,
        report: Report,
        wall: i64,
        now: Instant,
    ) -> Result<Option<ReplyBody>> {
        let id = report.transfer_id;
        let Some(task) = self.active.get_mut(&id) else {
            // A Relay may retry a lost final ACK on the same live connection.
            // A stopped task can never produce an ACK that authorizes more I/O.
            return Ok(self
                .receipts
                .iter()
                .any(|(last, until)| *last == report && now < *until)
                .then_some((Body::Recorded(report), None)));
        };
        let Some(outcome) = task.record(report, self.base, now) else {
            return Ok(None);
        };
        let status = task.status();
        if outcome == Outcome::Applied {
            journal::save(tx, status, wall)?
        }
        let gate = task.gate(self.base)?;
        if status.phase.stopped() {
            self.active.remove(&id);
            if self.receipts.len() >= CAPACITY * 2 {
                self.receipts.pop_front();
            }
            self.receipts.push_back((report, gate.until));
            return Ok(Some((Body::Recorded(report), None)));
        }
        Ok(Some((Body::Recorded(report), Some(gate))))
    }

    pub(super) fn handle(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        epoch: Uuid,
        request: Message,
        metering: &crate::metering::Registry,
        node: crate::node::Window,
    ) -> Result<Reply> {
        let now = Instant::now();
        let (_, link) = self
            .live(now)
            .filter(|(_, link)| link.epoch == epoch)
            .ok_or(Error::RelayUnavailable)?;
        let request_id = request.request_id.ok_or(Error::InvalidInput)?;
        let traffic = match self.traffic(tx, metering, &request.body)? {
            crate::metering::Access::Allowed(guard) => guard,
            crate::metering::Access::Denied => {
                let id = match request.body {
                    Body::Renew(r) => r.transfer_id,
                    Body::Report(r) => r.transfer_id,
                    _ => return Err(Error::InvalidInput),
                };
                return Ok(Reply {
                    message: Message {
                        request_id: Some(request_id),
                        body: Body::Denied(Denied { transfer_id: id }),
                    },
                    guards: Default::default(),
                });
            }
        };
        let (id, result) = match request.body {
            Body::Redeem(r) => {
                let id = r.transfer_id;
                let result = if node.admitting()
                    && link.admission.allows()
                    && let Some(task) = self.active.get_mut(&id)
                    && let Some(grant) = task.redeem(&self.key, r, self.base, now)
                {
                    journal::redeem(tx, &grant, wall)?;
                    Some((Body::Granted(grant), Some(task.gate(self.base)?)))
                } else {
                    None
                };
                (id, result)
            }
            Body::Renew(r) => {
                let result = if let Some(task) = self.active.get_mut(&r.transfer_id)
                    && let Some(renewed) = task.renew(request_id, r, self.base, now)
                {
                    Some((Body::Renewed(renewed), Some(task.gate(self.base)?)))
                } else {
                    None
                };
                (r.transfer_id, result)
            }
            Body::Report(r) => (r.transfer_id, self.report(tx, r, wall, now)?),
            _ => return Err(Error::InvalidInput),
        };
        let (body, gate) = result.unwrap_or((Body::Denied(Denied { transfer_id: id }), None));
        Ok(Reply {
            message: Message {
                request_id: Some(request_id),
                body,
            },
            guards: crate::transport::Guards::new(gate.map(|g| node.clip(g)), traffic),
        })
    }

    fn traffic(
        &self,
        tx: &Transaction<'_>,
        metering: &crate::metering::Registry,
        request: &Body,
    ) -> Result<crate::metering::Access> {
        use crate::metering::{Access, Proof};
        use dn7_protocol::{metering::v1::Kind, transfer::v1::Phase};
        let (id, proof) = match request {
            Body::Renew(r) => (r.transfer_id, Proof::Live),
            Body::Report(r) => {
                // The initial zero-byte transition precedes acquire. A
                // rejected task must still be able to report its cleanup.
                if r.confirmed_bytes.get() == 0
                    && (r.phase == Phase::Streaming && r.sequence.get() == 1
                        || matches!(r.phase, Phase::Failed | Phase::Cancelled))
                {
                    return Ok(Access::Allowed(None));
                }
                let proof = if r.phase.stopped() {
                    Proof::Final
                } else {
                    Proof::Live
                };
                (r.transfer_id, proof)
            }
            _ => return Ok(Access::Allowed(None)),
        };
        let Some(task) = self.active.get(&id) else {
            // Only the exact previous final ACK can be replayed without a
            // live task. The receipt cache below validates the full report.
            return Ok(Access::Allowed(None));
        };
        let kind = match task.grant.operation {
            Operation::List => return Ok(Access::Allowed(None)),
            Operation::Upload => Kind::Upload,
            Operation::Download => Kind::Download,
        };
        metering.business(tx, kind, id, proof)
    }
}
type ReplyBody = (Body, Option<Gate>);

impl Registry {
    pub(crate) fn bindings(&self) -> impl Iterator<Item = &crate::assignment::Binding> {
        self.policy
            .iter()
            .flat_map(|p| p.bindings.iter().map(|b| &b.target))
    }

    pub(crate) fn meter_profile(&self) -> Option<crate::metering::Profile<'_>> {
        let p = self.policy.as_ref()?;
        Some((
            p.relay_id,
            p.instance_id.as_str(),
            p.bindings.iter().map(|b| &b.target).collect(),
        ))
    }

    pub(crate) fn meter_task(
        &self,
        tx: &Transaction<'_>,
        q: &dn7_protocol::metering::v1::Acquire,
        owner: dn7_protocol::types::AccountId,
    ) -> Result<Option<(Gate, ByteCount)>> {
        use dn7_protocol::{metering::v1::Kind, transfer::v1::Phase};
        let (Some(policy), Some(link)) = (&self.policy, &self.link) else {
            return Ok(None);
        };
        let task = q.task_id.to_string();
        let Some(live) = self
            .active
            .get(&task.parse::<TransferId>().map_err(|_| Error::Unavailable)?)
        else {
            return Ok(None);
        };
        if link.events.is_closed()
            || q.control.relay_id != policy.relay_id
            || q.control.instance_id.to_string() != policy.instance_id
            || !matches!(
                (q.kind, live.grant.operation),
                (Kind::Upload, Operation::Upload) | (Kind::Download, Operation::Download)
            )
            || live.grant.budget_ref != q.budget_ref
            || !matches!(live.status().phase, Phase::Streaming | Phase::Committing)
        {
            return Ok(None);
        }
        let approved: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM transfer_tasks WHERE
            transfer_id=? AND owner_id=? AND relay_id=? AND instance_id=? AND channel_id=?
            AND redeemed_at IS NOT NULL AND completed_at IS NULL)",
            rusqlite::params![
                task,
                owner.to_string(),
                policy.relay_id.to_string(),
                policy.instance_id,
                link.epoch.to_string()
            ],
            |row| row.get(0),
        )?;
        if approved {
            Ok(Some((live.gate(self.base)?, live.grant.max_bytes)))
        } else {
            Ok(None)
        }
    }
}
