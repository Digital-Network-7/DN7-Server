//! All mutations run on the single authority thread. Connection generations
//! are never inferred from a supplied route or retained across reconnection.
use super::{grant::Grant, journal, placement, policy::Policy};
use crate::{
    agent,
    error::{Error, Result},
    transport::{Gate, Validity},
};
use dn7_policy::binding::Binding as Placement;
use dn7_protocol::{
    agent::v1::{AgentId, Binding, Control},
    placement::v1::{self as plan, State},
    route::v1::{Body, Message, RelayControlId, Route, Wait},
    types::{RelayId, RequestId},
};
use rusqlite::Transaction;
mod removed;
mod report;
mod selection;
use std::{collections::HashMap, num::NonZeroU32, str::FromStr, time::Instant};
use tokio::sync::{mpsc, watch};

fn fresh<T: FromStr>() -> Result<T> {
    uuid::Uuid::new_v4()
        .to_string()
        .parse()
        .map_err(|_| Error::Unavailable)
}

struct Sender {
    events: mpsc::Sender<Route>,
    stop: watch::Sender<()>,
    departed: watch::Receiver<()>,
    validity: Validity,
}

pub(crate) struct Channel {
    pub stopped: watch::Receiver<()>,
    _live: watch::Sender<()>,
    pub events: mpsc::Receiver<Route>,
    pub validity: Validity,
}

impl Sender {
    fn open(validity: Validity, capacity: usize) -> (Self, Channel) {
        let (events, receiver) = mpsc::channel(capacity);
        let (stop, stopped) = watch::channel(());
        let (live, departed) = watch::channel(());
        (
            Self {
                events,
                stop,
                departed,
                validity,
            },
            Channel {
                events: receiver,
                stopped,
                _live: live,
                validity,
            },
        )
    }
    fn live(&self) -> bool {
        !self.events.is_closed() && !self.stop.is_closed() && self.validity.live(Instant::now())
    }
}

struct Client {
    control: Control,
    slot: RequestId,
    offered: Option<Placement>,
    sender: Sender,
}
struct Relay {
    id: RelayControlId,
    sender: Sender,
}

#[derive(Default)]
pub(crate) struct Registry {
    policies: HashMap<RelayId, Policy>,
    removed: removed::Removed,
    preferred: Option<RelayId>,
    node: crate::node::Window,
    clients: HashMap<AgentId, Client>,
    relays: HashMap<RelayId, Relay>,
    active: HashMap<AgentId, Grant>,
    outbox: Vec<(Route, Audience)>,
    failed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Audience {
    Agent,
    Relay,
    Both,
}

pub(super) fn unavailable() -> Body {
    Body::Unavailable(Wait {
        retry_after_ms: NonZeroU32::new(5000).unwrap(),
    })
}

pub(crate) struct Reply {
    pub message: Message,
    pub gate: Option<StandbyGate>,
}

/// Stop the response immediately when the opposite authenticated socket
/// disappears, even if the maintenance transaction is still queued.
pub(crate) struct StandbyGate {
    pub permission: Gate,
    pub departed: watch::Receiver<()>,
}

impl Registry {
    pub(crate) fn relay_id(&self) -> Option<RelayId> {
        self.preferred
    }
    pub(super) fn new(preferred: RelayId, policies: HashMap<RelayId, Policy>) -> Self {
        Self {
            preferred: Some(preferred),
            policies,
            ..Self::default()
        }
    }
    pub(crate) fn fence(&mut self) {
        self.relays.clear();
        self.clients.clear();
        self.active.clear();
        self.outbox.clear();
        self.failed = true;
    }
    pub(crate) fn reset(&mut self, tx: &Transaction<'_>) -> Result<()> {
        self.fence();
        journal::recover(tx)?;
        for (&id, policy) in &self.policies {
            placement::remember(tx, id, policy.region)?;
        }
        for policy in self.policies.values_mut() {
            policy
                .retirement
                .recover(tx, crate::capacity::now_ms()? as u64 / 1000)?;
        }
        self.removed.refresh(tx, &self.policies)?;
        self.failed = false;
        Ok(())
    }
    pub(crate) fn needs_maintenance(&self) -> bool {
        self.failed
            || self.removed.due()
            || self
                .policies
                .values()
                .any(|p| p.retirement.node().expires_at.is_some())
            || !self.relays.is_empty()
            || !self.clients.is_empty()
            || !self.active.is_empty()
    }

    /// A late notification must never close a replacement connection.
    /// Overflow closes the affected socket, causing its allocations to expire.
    pub(crate) fn committed(&mut self) {
        self.removed.committed();
        for (route, audience) in self.outbox.drain(..) {
            let id = route.control.binding.agent_id;
            if audience != Audience::Relay
                && self.clients.get(&id).is_some_and(|c| {
                    c.control == route.control && c.sender.events.try_send(route).is_err()
                })
            {
                self.clients.remove(&id);
            }
            if audience != Audience::Agent
                && self.relays.get(&route.relay_id).is_some_and(|r| {
                    r.id == route.relay_control_id && r.sender.events.try_send(route).is_err()
                })
            {
                self.relays.remove(&route.relay_id);
            }
        }
    }

    fn attached(&self, control: Control) -> Option<&Client> {
        self.clients
            .get(&control.binding.agent_id)
            .filter(|c| c.control == control && c.sender.live())
    }
    fn connected(&self, route: Route) -> bool {
        self.attached(route.control).is_some()
            && self
                .relays
                .get(&route.relay_id)
                .is_some_and(|r| r.id == route.relay_control_id && r.sender.live())
    }
    fn stop(&mut self, tx: &Transaction<'_>, id: AgentId, audience: Audience) -> Result<()> {
        if let Some(grant) = self.active.remove(&id) {
            journal::advance(tx, grant.route(), grant.phase(), "stopped")?;
            self.outbox.push((grant.route(), audience));
            // Dropping the grant cancels blocked positive responses.
        }
        Ok(())
    }
    fn stop_node(&mut self, tx: &Transaction<'_>, relay: RelayId) -> Result<()> {
        let ids = self
            .active
            .iter()
            .filter(|(_, grant)| grant.route().relay_id == relay)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in ids {
            self.stop(tx, id, Audience::Agent)?;
        }
        Ok(())
    }
    pub(crate) fn maintain(
        &mut self,
        tx: &Transaction<'_>,
        agents: &mut agent::Registry,
        node: crate::node::Window,
    ) -> Result<()> {
        self.node = node;
        if self.failed {
            return self.reset(tx);
        }
        if self.removed.due() {
            self.removed.refresh(tx, &self.policies)?;
        }
        for (&id, policy) in &mut self.policies {
            policy.retirement.maintain(tx)?;
            // A UTC regression could make the sender's copied window look
            // live again between observing retirement and pruning sockets.
            if policy.retirement.retired() {
                self.relays.remove(&id);
            }
        }
        self.clients.retain(|_, client| client.sender.live());
        self.relays.retain(|_, relay| relay.sender.live());
        let mut expired = Vec::new();
        for (id, grant) in &mut self.active {
            let route = grant.route();
            // A standby has no in-flight payload to complete. Evacuate even
            // a proved route and require a fresh epoch on reassignment.
            let eligible = node.admitting();
            let valid = if let Some(client) = self.clients.get(id) {
                eligible
                    && grant.valid()
                    && self
                        .relays
                        .get(&route.relay_id)
                        .is_some_and(|r| r.id == route.relay_control_id)
                    && client.control == route.control
                    && agents.current(route.control)
            } else {
                false
            };
            if !valid {
                expired.push(*id)
            }
        }
        for id in expired {
            self.stop(tx, id, Audience::Both)?
        }
        Ok(())
    }

    pub(crate) fn ready(&mut self, binding: Binding, agents: &mut agent::Registry) -> bool {
        let Some(grant) = self.active.get_mut(&binding.agent_id) else {
            return false;
        };
        let route = grant.route();
        route.control.binding == binding
            && grant.ready()
            && agents.current(route.control)
            && self.connected(route)
    }

    /// A confirmed, live standby is required even to request a review.
    /// An operator's partition is not proof of the device's egress region.
    pub(crate) fn review_carrier(
        &mut self,
        tx: &Transaction<'_>,
        binding: Binding,
        agents: &mut agent::Registry,
        region: dn7_policy::networks::Region,
    ) -> Result<RelayId> {
        if !self.ready(binding, agents) {
            return Err(Error::RelayUnavailable);
        }
        let route = self
            .active
            .get(&binding.agent_id)
            .ok_or(Error::RelayUnavailable)?
            .route();
        let slot = self
            .clients
            .get(&binding.agent_id)
            .ok_or(Error::RelayUnavailable)?
            .slot;
        let policy = self
            .policies
            .get(&route.relay_id)
            .ok_or(Error::RelayUnavailable)?;
        if policy.region != Some(region) {
            return Err(Error::NetworkRegion);
        }
        let plan = placement::get(tx, binding.device_id)?.ok_or(Error::RelayUnavailable)?;
        if !self.eligible(slot, route.relay_id)
            || !policy
                .network_control
                .is_some_and(|v| v.live(Instant::now()))
            || selection::target(plan, crate::capacity::now_ms()? as u64 / 1000)?
                != Some(route.relay_id)
            || !agents.authorized(tx, slot, route.control)?
        {
            return Err(Error::RelayUnavailable);
        }
        Ok(route.relay_id)
    }

    pub(crate) fn attach(
        &mut self,
        tx: &Transaction<'_>,
        slot: RequestId,
        control: Control,
        validity: Validity,
    ) -> Result<Option<Channel>> {
        if self.policies.is_empty() {
            return Ok(None);
        }
        let id = control.binding.agent_id;
        self.stop(tx, id, Audience::Relay)?;
        let (sender, channel) = Sender::open(validity, 8);
        self.clients.insert(
            id,
            Client {
                control,
                slot,
                offered: None,
                sender,
            },
        );
        Ok(Some(channel))
    }

    pub(super) fn connect(
        &mut self,
        tx: &Transaction<'_>,
        identity: RelayId,
    ) -> Result<(RelayControlId, Channel)> {
        let policy = self
            .policies
            .get(&identity)
            .ok_or(Error::RelayUnavailable)?;
        let validity = policy
            .retirement
            .restrict(policy.validity)
            .ok_or(Error::RelayUnavailable)?;
        let (sender, channel) = Sender::open(validity, policy.peers.len() * 2);
        let id = fresh()?;
        self.stop_node(tx, identity)?;
        self.relays.insert(identity, Relay { id, sender });
        Ok((id, channel))
    }

    pub(super) fn disconnect(
        &mut self,
        tx: &Transaction<'_>,
        identity: RelayId,
        id: RelayControlId,
    ) -> Result<()> {
        if self.relays.get(&identity).is_some_and(|r| r.id == id) {
            self.relays.remove(&identity);
            self.stop_node(tx, identity)?;
        }
        Ok(())
    }

    pub(crate) fn placement(
        &mut self,
        tx: &Transaction<'_>,
        agents: &mut agent::Registry,
        expected: Control,
        request: plan::Message,
    ) -> Result<plan::Message> {
        if request.body != plan::Body::Read(expected) {
            return Err(Error::Forbidden);
        }
        let client = self.attached(expected).ok_or(Error::Forbidden)?;
        if !agents.authorized(tx, client.slot, expected)? {
            return Err(Error::Forbidden);
        }
        let observed_ms = crate::capacity::now_ms()? as u64;
        let now = observed_ms / 1000;
        let binding = self.schedule(tx, client, now)?;
        let offer = match binding {
            Some(plan) if selection::target(plan, now)?.is_some() => Some(plan),
            _ => None,
        };
        self.clients
            .get_mut(&expected.binding.agent_id)
            .ok_or(Error::Forbidden)?
            .offered = offer;
        Ok(plan::Message {
            request_id: request.request_id,
            body: plan::Body::State(State {
                control: expected,
                observed_ms,
                binding,
            }),
        })
    }

    fn issue(
        &mut self,
        tx: &Transaction<'_>,
        agents: &mut agent::Registry,
        control: Control,
    ) -> Result<Option<(Body, Gate)>> {
        if !self.node.admitting() {
            return Ok(None);
        }
        let id = control.binding.agent_id;
        let Some(client) = self.attached(control) else {
            return Ok(None);
        };
        if self.active.contains_key(&id)
            || (self.policies.len() > 1 && client.offered.is_none())
            || !agents.authorized(tx, client.slot, control)?
        {
            return Ok(None);
        }
        let now = crate::capacity::now_ms()? as u64 / 1000;
        let Some(plan) = self.schedule(tx, client, now)? else {
            return Ok(None);
        };
        if self.policies.len() > 1 && Some(plan) != client.offered {
            return Ok(None);
        }
        let Some(target) = selection::target(plan, now)? else {
            return Ok(None);
        };
        let (Some(policy), Some(relay)) = (self.policies.get(&target), self.relays.get(&target))
        else {
            return Ok(None);
        };
        let Some(&peer_id) = policy.peers.get(&client.slot) else {
            return Ok(None);
        };
        if !relay.sender.live() {
            return Ok(None);
        }
        let Some(route_epoch) = journal::next(tx, client.slot)? else {
            return Ok(None);
        };
        let route = Route {
            control,
            route_id: fresh()?,
            route_epoch,
            relay_id: policy.retirement.node().relay,
            instance_id: policy.instance_id,
            relay_control_id: relay.id,
            peer_id,
        };
        let validity = client.sender.validity.intersect(relay.sender.validity);
        let Some((grant, reply)) = Grant::issue(&policy.key, route, policy.url.clone(), validity)?
        else {
            return Ok(None);
        };
        journal::assign(tx, client.slot, route)?;
        let gate = grant.gate();
        self.active.insert(id, grant);
        Ok(Some((Body::Assigned(reply), gate)))
    }

    /// Each request is dispatched only by its authenticated transport. A
    /// forged route cannot select another socket or consume its credential.
    fn transition(
        &mut self,
        tx: &Transaction<'_>,
        agents: &mut agent::Registry,
        route: Route,
        body: Body,
    ) -> Result<Option<(Body, Gate)>> {
        if matches!(body, Body::Redeem(_) | Body::Confirm(_)) && !self.node.admitting() {
            return Ok(None);
        }
        let id = route.control.binding.agent_id;
        let Some(client) = self.attached(route.control) else {
            return Ok(None);
        };
        if !self.connected(route) || !agents.authorized(tx, client.slot, route.control)? {
            return Ok(None);
        }
        let Some(policy) = self.policies.get(&route.relay_id) else {
            return Ok(None);
        };
        // Re-check the exact offered assignment at both proof boundaries.
        // Existing leases can drain until their own hard lifetime.
        let proving = if matches!(body, Body::Redeem(_) | Body::Confirm(_)) {
            let now = crate::capacity::now_ms()? as u64 / 1000;
            let Some(plan) = placement::get(tx, route.control.binding.device_id)? else {
                return Ok(None);
            };
            if selection::target(plan, now)? != Some(route.relay_id)
                || (self.policies.len() > 1 && client.offered != Some(plan))
            {
                return Ok(None);
            }
            Some(plan)
        } else {
            None
        };
        let Some(grant) = self.active.get_mut(&id).filter(|g| g.route() == route) else {
            return Ok(None);
        };
        let prior = grant.gate();
        let response = match body {
            Body::Redeem(open) => {
                let Some(granted) = grant.redeem(&policy.key, open)? else {
                    return Ok(None);
                };
                journal::advance(tx, route, "assigned", "redeemed")?;
                Body::Granted(granted)
            }
            Body::Confirm(proof) => {
                if !grant.confirm(&policy.key, proof) {
                    return Ok(None);
                }
                journal::advance(tx, route, "redeemed", "ready")?;
                let plan = proving.ok_or(Error::Unavailable)?;
                if plan.current.relay != route.relay_id {
                    let next = plan
                        .successor
                        .filter(|p| *p == policy.retirement.node())
                        .ok_or(Error::Unavailable)?;
                    placement::publish(tx, plan.device, Some(plan), next, None)?;
                }
                crate::networks::rebind(
                    tx,
                    route.control.binding.agent_id,
                    policy
                        .network_control
                        .filter(|v| v.live(Instant::now()))
                        .map(|_| route.relay_id),
                )?;
                Body::Ready(route)
            }
            Body::Refresh(renew) | Body::Renew(renew) => {
                let Some(renewed) = grant.extend(renew, matches!(body, Body::Refresh(_)))? else {
                    return Ok(None);
                };
                if matches!(body, Body::Refresh(_)) {
                    Body::Refreshed(renewed)
                } else {
                    Body::Renewed(renewed)
                }
            }
            Body::Release(_) | Body::Lost(_) => {
                let audience = if matches!(body, Body::Release(_)) {
                    Audience::Relay
                } else {
                    Audience::Agent
                };
                self.stop(tx, id, audience)?;
                return Ok(None);
            }
            _ => return Ok(None),
        };
        // The operation cannot be delivered after either its old or its new
        // deadline, including a commit blocked until the original lease ends.
        let mut gate = grant.gate();
        gate.until = gate.until.min(prior.until);
        gate.validity = gate.validity.intersect(prior.validity);
        Ok(Some((response, gate)))
    }

    pub(crate) fn agent(
        &mut self,
        tx: &Transaction<'_>,
        agents: &mut agent::Registry,
        expected: Control,
        message: Message,
    ) -> Result<Option<Reply>> {
        let success = match message.body {
            Body::Allocate(control) if control == expected => self.issue(tx, agents, control)?,
            body @ (Body::Confirm(_) | Body::Refresh(_) | Body::Release(_)) => match body.route() {
                Some(route) if route.control == expected => {
                    self.transition(tx, agents, route, body)?
                }
                _ => None,
            },
            _ => None,
        };
        Ok(self.reply(agents, message.request_id, success, unavailable()))
    }

    pub(super) fn relay(
        &mut self,
        tx: &Transaction<'_>,
        agents: &mut agent::Registry,
        expected: RelayControlId,
        message: Message,
    ) -> Result<Option<Reply>> {
        let Some(route) = message.body.route() else {
            return Ok(None);
        };
        let success = if route.relay_control_id == expected
            && matches!(
                message.body,
                Body::Redeem(_) | Body::Renew(_) | Body::Lost(_)
            ) {
            self.transition(tx, agents, route, message.body)?
        } else {
            None
        };
        Ok(self.reply(agents, message.request_id, success, Body::Denied(route)))
    }

    fn reply(
        &self,
        agents: &mut agent::Registry,
        request_id: Option<RequestId>,
        success: Option<(Body, Gate)>,
        failure: Body,
    ) -> Option<Reply> {
        let request_id = request_id?;
        let guarded = success.and_then(|(body, mut permission)| {
            let route = body.route()?;
            let control = route.control;
            permission.until = permission.until.min(agents.presence_deadline(control)?);
            let partner = match &body {
                Body::Assigned(_) | Body::Ready(_) | Body::Refreshed(_) => {
                    &self.relays.get(&route.relay_id)?.sender
                }
                Body::Granted(_) | Body::Renewed(_) => {
                    &self.clients.get(&control.binding.agent_id)?.sender
                }
                _ => return None,
            };
            Some((
                body,
                Some(StandbyGate {
                    permission: self.node.clip(permission),
                    departed: partner.departed.clone(),
                }),
            ))
        });
        let (body, gate) = guarded.unwrap_or((failure, None));
        Some(Reply {
            message: Message {
                request_id: Some(request_id),
                body,
            },
            gate,
        })
    }
}

#[cfg(test)]
mod tests;
