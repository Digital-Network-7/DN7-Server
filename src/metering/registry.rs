//! Volatile liveness and durable reservations share the same owner. Only the
//! current metering generation can change its journal. Disconnecting the
//! meter also withdraws the corresponding business connection.
mod boundary;
#[cfg(test)]
mod clock_tests;
#[cfg(test)]
mod pressure;
use super::{
    Service,
    ledger::{self, Failure, Ledger},
    policy::{Budget, Policy},
};
use crate::{
    error::{self, Error, Result},
    membership::{Catalog, Membership},
    store, terminal, transfer,
    transport::{Gate, Validity},
};
pub(crate) use boundary::{Access, Proof};
use dn7_protocol::{
    metering::v1::{
        self as v1, Acquire, Allocation, AllocationId, Body, Control, Denial, Denied, Granted,
        InstanceId, Kind, Message, Open, Scope,
    },
    types::RequestId,
};
use rusqlite::Transaction;
use std::{
    collections::HashMap,
    num::NonZeroU32,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, watch};

#[derive(Default)]
pub(crate) struct Registry {
    retention: Option<ledger::Clock>,
    pending_retention: Option<ledger::Clock>,
    policies: HashMap<InstanceId, Policy>,
    links: HashMap<InstanceId, Link>,
    live: HashMap<AllocationId, Live>,
    outbox: Vec<Scope>,
    failed: bool,
}
struct Link {
    control: Control,
    events: mpsc::Sender<Scope>,
    _stop: watch::Sender<()>,
}
struct Live {
    scope: Scope,
    until: Instant,
    validity: Validity,
    stop: watch::Sender<()>,
    budget: String,
    expires_ms: i64,
    tasks: HashMap<dn7_protocol::metering::v1::Task, boundary::Delivery>,
}
pub(super) struct Channel {
    pub control: Control,
    pub events: mpsc::Receiver<Scope>,
    pub stopped: watch::Receiver<()>,
    pub validity: Validity,
}
pub(super) struct Reply {
    pub message: Message,
    pub gate: Option<Permission>,
}
pub(super) struct Permission {
    pub share: Gate,
    pub tasks: Vec<Gate>,
    pub pending: Option<ledger::Pending>,
}

fn wall_ms() -> Result<i64> {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?;
    i64::try_from(n.as_millis()).map_err(|_| Error::Unavailable)
}

pub(crate) fn clock_trusted(tx: &Transaction<'_>, now: i64) -> Result<bool> {
    let wall = wall_ms()?;
    let prior: i64 = tx.query_row(
        "SELECT observed_ms FROM traffic_clock WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    Ok(wall >= prior && wall / 1000 >= now)
}

impl Registry {
    pub(super) fn new(policies: HashMap<InstanceId, Policy>) -> Self {
        Self {
            policies,
            ..Default::default()
        }
    }

    pub(crate) fn enforce_mode(&self, tx: &Transaction<'_>, business: bool) -> Result<()> {
        let required: bool = tx.query_row(
            "SELECT required FROM traffic_clock WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        if required && business && !self.enabled() {
            return Err(Error::InvalidInput);
        }
        if self.enabled() && !required {
            tx.execute("UPDATE traffic_clock SET required=1 WHERE singleton=1", [])?;
        }
        Ok(())
    }
    pub(super) fn withdraw(
        &mut self,
        tx: &Transaction<'_>,
        pending: ledger::Pending,
    ) -> Result<()> {
        let task = pending.task;
        if let Some(scope) = pending.withdraw(tx, wall_ms()?)? {
            self.live.remove(&scope.allocation_id);
        } else if let Some(live) = self.live.get_mut(&task.scope.allocation_id) {
            live.tasks.remove(&task);
        }
        Ok(())
    }
    pub(crate) fn enabled(&self) -> bool {
        !self.policies.is_empty()
    }
    pub(crate) fn dates_paused(&self) -> bool {
        self.retention.as_ref().is_some_and(ledger::Clock::paused)
    }
    /// Sample inside the overview transaction. Its response can only be
    /// returned after the same transaction has committed successfully.
    pub(crate) fn dates_active(&self) -> Option<bool> {
        self.enabled().then(|| {
            self.pending_retention
                .as_ref()
                .or(self.retention.as_ref())
                .is_some_and(|clock| !clock.paused())
        })
    }
    pub(crate) fn tick_archive(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        mono: Instant,
    ) -> Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        let now = store::clock::Reading { wall, mono };
        // A rollback must not publish a new anchor, checkpoint or epoch.
        // The next observation always starts at the last committed state.
        self.pending_retention = None;
        self.pending_retention = Some(match self.retention {
            Some(mut clock) => {
                clock.tick(tx, now)?;
                clock
            }
            None => ledger::Clock::start(tx, now)?,
        });
        Ok(())
    }
    pub(crate) fn needs_maintenance(&self) -> bool {
        self.failed || !self.links.is_empty() || !self.live.is_empty()
    }
    pub(crate) fn fence(&mut self) {
        self.pending_retention = None;
        if let Some(clock) = &mut self.retention {
            clock.interrupt();
        }
        self.links.clear();
        self.live.clear();
        self.outbox.clear();
        self.failed = self.enabled();
    }
    pub(crate) fn committed(&mut self) {
        if let Some(clock) = self.pending_retention.take() {
            self.retention = Some(clock);
        }
        for scope in self.outbox.drain(..) {
            if let Some(link) = self.links.get(&scope.instance_id)
                && link.control == scope.control()
                && link.events.try_send(scope).is_err()
            {
                self.failed = true;
            }
        }
        if self.failed {
            self.fence()
        }
    }

    pub(crate) fn require(&self, service: Service) -> Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        let p = self
            .policies
            .values()
            .find(|p| p.service == service)
            .ok_or(Error::RelayUnavailable)?;
        if self.failed
            || !p.validity.live(Instant::now())
            || self
                .links
                .get(&p.open.instance_id)
                .is_none_or(|link| link.events.is_closed())
        {
            return Err(Error::RelayUnavailable);
        }
        Ok(())
    }

    /// Browser discovery is conservative. Only acquire can reserve an
    /// exact atomic account share against concurrent requests.
    pub(crate) fn permits(
        &self,
        tx: &Transaction<'_>,
        catalog: &Catalog,
        service: Service,
        owner: &str,
    ) -> Result<bool> {
        if !self.enabled() {
            return Ok(true);
        }
        if self.require(service).is_err() {
            return Ok(false);
        }
        let Some(policy) = self.policies.values().find(|p| p.service == service) else {
            return Ok(false);
        };
        let Some(spec) = policy
            .budgets
            .iter()
            .find(|b| b.owner_id.to_string() == owner)
        else {
            return Ok(false);
        };
        let Some(plan) = catalog.policy(Membership::current(tx, owner)?.plan) else {
            return Ok(false);
        };
        let now = wall_ms()?;
        Ok(now < spec.expires_at.unix_millis()
            && spec.bps <= plan.bps
            && spec
                .overage
                .is_none_or(|o| o.bps <= plan.reduced_bps.unwrap_or(0))
            && (plan.monthly > 0 || spec.overage.is_some())
            && ledger::advance(tx, now)?)
    }

    fn close(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        control: Control,
        terminals: &mut terminal::Registry,
        transfers: &mut transfer::Registry,
    ) -> Result<()> {
        if self
            .links
            .get(&control.instance_id)
            .is_none_or(|l| l.control != control)
        {
            return Ok(());
        }
        self.links.remove(&control.instance_id);
        self.live.retain(|_, v| v.scope.control() != control);
        ledger::disconnect(tx, control, wall)?;
        match self
            .policies
            .get(&control.instance_id)
            .ok_or(Error::Unavailable)?
            .service
        {
            Service::Terminal => terminals.reset(tx),
            Service::Files => transfers.reset(tx, wall),
        }
    }

    pub(crate) fn maintain(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        terminals: &mut terminal::Registry,
        transfers: &mut transfer::Registry,
        node: crate::node::Window,
    ) -> Result<()> {
        if self.failed {
            ledger::recover(tx)?;
            terminals.reset(tx)?;
            transfers.reset(tx, wall)?;
            self.failed = false;
        }
        let now = Instant::now();
        let gone: Vec<_> = self
            .links
            .iter()
            .filter_map(|(id, l)| {
                (l.events.is_closed()
                    || self.policies.get(id).is_none_or(|p| !p.validity.live(now)))
                .then_some(l.control)
            })
            .collect();
        for id in gone {
            self.close(tx, wall, id, terminals, transfers)?
        }
        if self.live.is_empty() {
            return Ok(());
        }
        ledger::advance(tx, wall_ms()?)?;
        for item in self.live.values_mut() {
            use crate::node::Window;
            let stopped = match node.current() {
                Window::Locked => true,
                Window::Draining { cutoff, fence, .. } => {
                    if fence {
                        item.stop = watch::channel(()).0;
                    }
                    item.validity = item.validity.intersect(cutoff);
                    item.until = item.until.min(cutoff.deadline());
                    // On entry, stop an allocation whose tasks never got ready.
                    // A normal close after entry may precede the final meter report.
                    if !fence || item.tasks.is_empty() {
                        false
                    } else {
                        let policy = self
                            .policies
                            .get(&item.scope.instance_id)
                            .ok_or(Error::Unavailable)?;
                        let business = Business {
                            tx,
                            terminals,
                            transfers,
                            policy,
                        };
                        let active = business
                            .spec(&item.budget)
                            .and_then(|spec| business.outstanding(item.scope, spec))
                            .map_err(|_| Error::Unavailable)?;
                        active.is_empty()
                    }
                }
                _ => false,
            };
            if stopped || now >= item.until || !item.validity.live(now) {
                ledger::drain(tx, item.scope)?
            }
        }
        // Include both the durable changes made by this transaction and
        // every deadline or node-driven drain above before publishing stops.
        self.outbox.extend(ledger::inactive(
            tx,
            self.live.values().map(|item| item.scope),
        )?);
        for scope in &self.outbox {
            self.live.remove(&scope.allocation_id);
        }
        Ok(())
    }

    pub(super) fn connect(
        db: &mut store::Registry,
        tx: &Transaction<'_>,
        wall: i64,
        open: Open,
    ) -> Result<Channel> {
        let registry = &mut db.metering;
        let id = open.instance_id;
        let role = registry.policies.get(&id).ok_or(Error::RelayUnavailable)?;
        let validity = role.validity;
        if open != role.open || !validity.live(Instant::now()) {
            return Err(Error::RelayUnavailable);
        }
        if let Some(old) = registry.links.get(&id) {
            registry.close(tx, wall, old.control, &mut db.terminals, &mut db.transfers)?;
        }
        let control = Control {
            relay_id: open.relay_id,
            instance_id: id,
            control_id: uuid::Uuid::new_v4()
                .to_string()
                .parse()
                .map_err(|_| Error::Unavailable)?,
        };
        ledger::register(tx, control)?;
        let (send, events) = mpsc::channel(128);
        let (stop, stopped) = watch::channel(());
        registry.links.insert(
            id,
            Link {
                control,
                events: send,
                _stop: stop,
            },
        );
        Ok(Channel {
            control,
            validity,
            events,
            stopped,
        })
    }

    pub(super) fn disconnect(
        db: &mut store::Registry,
        tx: &Transaction<'_>,
        wall: i64,
        control: Control,
    ) -> Result<()> {
        db.metering
            .close(tx, wall, control, &mut db.terminals, &mut db.transfers)
    }

    pub(super) fn handle(
        db: &mut store::Registry,
        tx: &Transaction<'_>,
        control: Control,
        input: Message,
        sent: Instant,
    ) -> Result<Reply> {
        let request_id = input.request_id.ok_or(Error::InvalidInput)?;
        let current = db
            .metering
            .links
            .get(&control.instance_id)
            .ok_or(Error::RelayUnavailable)?;
        if current.control != control
            || current.events.is_closed()
            || input.body.control() != Some(control)
        {
            return Err(Error::RelayUnavailable);
        }
        let (body, gate) = match Self::apply(db, tx, control, input.body, request_id, sent) {
            Ok(out) => out,
            Err(Failure::Denied(code)) => (Body::Denied(Denied { control, code }), None),
            Err(Failure::Storage) => return Err(Error::Unavailable),
        };
        Ok(Reply {
            message: Message {
                request_id: Some(request_id),
                body,
            },
            gate,
        })
    }

    fn apply(
        db: &mut store::Registry,
        tx: &Transaction<'_>,
        control: Control,
        input: Body,
        key: RequestId,
        sent: Instant,
    ) -> ledger::Result<(Body, Option<Permission>)> {
        let registry = &mut db.metering;
        let policy = registry
            .policies
            .get(&control.instance_id)
            .ok_or(Failure::Storage)?;
        let validity = policy.validity;
        let now = Instant::now();
        if !validity.live(now) {
            return Err(Denial::Expired.into());
        }
        let ms = wall_ms()?;
        let book = Ledger::at(tx, control, ms)?;
        let cap = NonZeroU32::new(v1::MAX_LEASE_MS).ok_or(Failure::Storage)?;
        let ttl = validity.ttl(now, cap).ok_or(Denial::Expired)?;
        let end = ms
            .checked_add(i64::from(ttl.get()))
            .ok_or(Failure::Storage)?;
        let business = Business {
            tx,
            terminals: &db.terminals,
            transfers: &db.transfers,
            policy,
        };
        let (grant, tasks, attached, pending) = match input {
            Body::Report(report) => {
                book.report(report)?;
                if report.final_report
                    && let Some(live) = registry.live.get_mut(&report.task.scope.allocation_id)
                {
                    live.tasks.remove(&report.task);
                }
                return Ok((Body::Recorded(report), None));
            }
            Body::Return(receipt) => {
                book.settle(receipt)?;
                registry.live.remove(&receipt.scope.allocation_id);
                return Ok((Body::Returned(receipt), None));
            }
            Body::Acquire(request) => {
                if !db.node.admitting() {
                    return Err(Denial::Unavailable.into());
                }
                let spec = business.spec(&request.budget_ref)?;
                let (task, limit) = business.task(&request, spec)?.ok_or(Denial::Forbidden)?;
                let (grant, pending) = book.reserve(&db.plans, spec, &request, end, limit)?;
                (grant, vec![task], Some(request), pending)
            }
            Body::Renew(scope) => {
                let live = registry
                    .live
                    .get(&scope.allocation_id)
                    .filter(|v| v.scope == scope)
                    .ok_or(Denial::Expired)?;
                let spec = business.spec(&live.budget)?;
                let tasks = business.outstanding(scope, spec)?;
                if tasks.is_empty() {
                    return Err(Denial::Expired.into());
                }
                let end = match db.node.current() {
                    crate::node::Window::Locked => return Err(Denial::Expired.into()),
                    crate::node::Window::Draining { cutoff, .. } => {
                        let bound = live.validity.intersect(cutoff).cap(live.until);
                        let ttl = bound.ttl(now, cap).ok_or(Denial::Expired)?;
                        end.min(live.expires_ms).min(ms + i64::from(ttl.get()))
                    }
                    _ => end,
                };
                let grant = book.renew(spec, scope, key, end)?;
                (grant, tasks, None, None)
            }
            _ => return Err(Denial::Forbidden.into()),
        };
        let mut gate = registry.watch(&grant, tasks, validity, sent, pending)?;
        gate.share = db.node.clip(gate.share);
        let body = match attached {
            Some(q) => Body::Granted(Granted {
                allocation: grant,
                kind: q.kind,
                task_id: q.task_id,
            }),
            None => Body::Renewed(grant),
        };
        Ok((body, Some(gate)))
    }

    fn watch(
        &mut self,
        grant: &Allocation,
        tasks: Vec<Gate>,
        validity: Validity,
        sent: Instant,
        pending: Option<ledger::Pending>,
    ) -> ledger::Result<Permission> {
        let absolute = |stamp: i64| UNIX_EPOCH + Duration::from_millis(stamp as u64);
        let from = grant.issued_at.unix_millis();
        let to = grant.expires_at.unix_millis();
        let until = sent + Duration::from_millis(u64::from(grant.ttl_ms.get()));
        let validity = validity.window(absolute(from), absolute(to));
        let live = self
            .live
            .entry(grant.scope.allocation_id)
            .or_insert_with(|| Live {
                scope: grant.scope,
                expires_ms: to,
                tasks: HashMap::new(),
                until,
                validity,
                stop: watch::channel(()).0,
                budget: grant.budget_ref.clone(),
            });
        if live.scope != grant.scope || grant.budget_ref != live.budget {
            return Err(Failure::Storage);
        }
        if let Some(entry) = &pending {
            let delivery = boundary::Delivery::new(entry);
            if live.tasks.insert(entry.task, delivery).is_some() {
                return Err(Failure::Storage);
            }
        }
        // A replay of an older renewal may be shorter than the latest one.
        if to > live.expires_ms && until > live.until {
            live.expires_ms = to;
            live.until = until;
            live.validity = validity;
        }
        let share = Gate {
            stopped: live.stop.subscribe(),
            until: until.min(live.until),
            validity,
        };
        Ok(Permission {
            share,
            tasks,
            pending,
        })
    }
}

struct Business<'a> {
    tx: &'a Transaction<'a>,
    terminals: &'a terminal::Registry,
    transfers: &'a transfer::Registry,
    policy: &'a Policy,
}
impl Business<'_> {
    fn spec(&self, name: &str) -> ledger::Result<&Budget> {
        self.policy
            .budgets
            .iter()
            .find(|b| b.budget_ref == name)
            .ok_or(Denial::Forbidden.into())
    }
    fn task(
        &self,
        request: &Acquire,
        spec: &Budget,
    ) -> error::Result<Option<(Gate, Option<dn7_protocol::types::ByteCount>)>> {
        let gate = match self.policy.service {
            Service::Terminal => self
                .terminals
                .meter_task(self.tx, request, spec.owner_id)?
                .map(|g| (g, None)),
            Service::Files => self
                .transfers
                .meter_task(self.tx, request, spec.owner_id)?
                .map(|(g, n)| (g, Some(n))),
        };
        let now = Instant::now();
        Ok(gate.filter(|(g, _)| {
            now < g.until && g.validity.live(now) && g.stopped.has_changed().is_ok_and(|v| !v)
        }))
    }
    fn outstanding(&self, scope: Scope, spec: &Budget) -> ledger::Result<Vec<Gate>> {
        let mut tasks = Vec::new();
        let mut statement = self.tx.prepare_cached(
            "SELECT kind,task_id FROM traffic_tasks
            WHERE allocation_id=? AND complete=0 AND withdrawn_ms IS NULL",
        )?;
        let mut rows = statement.query([scope.allocation_id.to_string()])?;
        while let Some(row) = rows.next()? {
            let kind = match row.get::<_, String>(0)?.as_str() {
                "terminal" => Kind::Terminal,
                "upload" => Kind::Upload,
                "download" => Kind::Download,
                _ => return Err(Failure::Storage),
            };
            let task_id = row
                .get::<_, String>(1)?
                .parse()
                .map_err(|_| Failure::Storage)?;
            let request = Acquire {
                control: scope.control(),
                kind,
                task_id,
                budget_ref: spec.budget_ref.clone(),
            };
            if let Some((gate, _)) = self.task(&request, spec)? {
                tasks.push(gate);
            }
        }
        Ok(tasks)
    }
}
