//! All mutations run on the single authority thread. Connection generations
//! are never inferred from a supplied route or retained across reconnection.
use super::{grant::Grant, journal, placement, policy::Policy};
use crate::{
    agent,
    error::{Error, Result},
    transport::{Gate, Validity},
};
use dn7_protocol::{
    agent::v1::{AgentId, Binding, Control},
    placement::v1::{self as plan, State},
    route::v1::{Body, Message, RelayControlId, Route, Wait},
    types::RequestId,
};
use rusqlite::Transaction;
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
    sender: Sender,
}
struct Relay {
    id: RelayControlId,
    sender: Sender,
}

#[derive(Default)]
pub(crate) struct Registry {
    policy: Option<Policy>,
    node: crate::node::Window,
    clients: HashMap<AgentId, Client>,
    relay: Option<Relay>,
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
    pub(crate) fn relay_id(&self) -> Option<dn7_protocol::types::RelayId> {
        self.policy.as_ref().map(|p| p.retirement.node().relay)
    }
    pub(super) fn new(policy: Policy) -> Self {
        Self {
            policy: Some(policy),
            ..Self::default()
        }
    }

    pub(crate) fn fence(&mut self) {
        self.relay = None;
        self.clients.clear();
        self.active.clear();
        self.outbox.clear();
        self.failed = true;
    }
    pub(crate) fn reset(&mut self, tx: &Transaction<'_>) -> Result<()> {
        self.fence();
        journal::recover(tx)?;
        if let Some(policy) = &mut self.policy {
            policy
                .retirement
                .recover(tx, crate::capacity::now_ms()? as u64 / 1000)?;
        }
        self.failed = false;
        Ok(())
    }
    pub(crate) fn needs_maintenance(&self) -> bool {
        self.failed
            || self
                .policy
                .as_ref()
                .is_some_and(|p| p.retirement.node().expires_at.is_some())
            || self.relay.is_some()
            || !self.clients.is_empty()
            || !self.active.is_empty()
    }

    /// A late notification must never close a replacement connection.
    /// Overflow closes the affected socket, causing its allocations to expire.
    pub(crate) fn committed(&mut self) {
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
                && self.relay.as_ref().is_some_and(|r| {
                    r.id == route.relay_control_id && r.sender.events.try_send(route).is_err()
                })
            {
                self.relay = None;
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
                .relay
                .as_ref()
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
    fn stop_all(&mut self, tx: &Transaction<'_>) -> Result<()> {
        for id in self.active.keys().copied().collect::<Vec<_>>() {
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
        if let Some(policy) = &mut self.policy {
            policy.retirement.maintain(tx)?;
        }
        self.clients.retain(|_, client| client.sender.live());
        if self
            .relay
            .as_ref()
            .is_some_and(|relay| !relay.sender.live())
        {
            self.relay = None;
        }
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
                        .relay
                        .as_ref()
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

    pub(crate) fn attach(
        &mut self,
        tx: &Transaction<'_>,
        slot: RequestId,
        control: Control,
        validity: Validity,
    ) -> Result<Option<Channel>> {
        if self.policy.is_none() {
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
                sender,
            },
        );
        Ok(Some(channel))
    }

    pub(super) fn connect(&mut self, tx: &Transaction<'_>) -> Result<(RelayControlId, Channel)> {
        let policy = self
            .policy
            .as_ref()
            .filter(|p| p.retirement.restrict(p.validity).is_some())
            .ok_or(Error::RelayUnavailable)?;
        let (sender, channel) = Sender::open(
            policy
                .retirement
                .restrict(policy.validity)
                .ok_or(Error::RelayUnavailable)?,
            policy.peers.len() * 2,
        );
        let id = fresh()?;
        self.stop_all(tx)?;
        self.relay = Some(Relay { id, sender });
        Ok((id, channel))
    }

    pub(super) fn disconnect(&mut self, tx: &Transaction<'_>, id: RelayControlId) -> Result<()> {
        if self.relay.as_ref().is_some_and(|r| r.id == id) {
            self.relay = None;
            self.stop_all(tx)?;
        }
        Ok(())
    }

    /// Reads and legacy allocation share the same per-device decision. A
    /// missing or unavailable node never clears the last accepted revision.
    fn schedule(
        &self,
        tx: &Transaction<'_>,
        client: &Client,
    ) -> Result<Option<dn7_policy::binding::Binding>> {
        let (Some(policy), Some(relay)) = (&self.policy, &self.relay) else {
            return Ok(None);
        };
        if !self.node.admitting()
            || !relay.sender.live()
            || !policy.peers.contains_key(&client.slot)
            || policy.retirement.restrict(policy.validity).is_none()
        {
            return Ok(None);
        }
        let device = client.control.binding.device_id;
        let previous = placement::get(tx, device)?;
        let current = policy.retirement.node();
        if previous.is_some_and(|p| p.current.relay != current.relay) {
            return Ok(None);
        }
        placement::publish(tx, device, previous, current, None).map(Some)
    }

    pub(crate) fn placement(
        &self,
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
        let binding = self.schedule(tx, client)?;
        Ok(plan::Message {
            request_id: request.request_id,
            body: plan::Body::State(State {
                control: expected,
                observed_ms: crate::capacity::now_ms()? as u64,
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
        let (Some(client), Some(relay), Some(policy)) =
            (self.attached(control), &self.relay, &self.policy)
        else {
            return Ok(None);
        };
        let Some(&peer_id) = policy.peers.get(&client.slot) else {
            return Ok(None);
        };
        if self.active.contains_key(&id)
            || !relay.sender.live()
            || !agents.authorized(tx, client.slot, control)?
        {
            return Ok(None);
        }
        if self.schedule(tx, client)?.is_none() {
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
        let Some(policy) = &self.policy else {
            return Ok(None);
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
                    &self.relay.as_ref()?.sender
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
