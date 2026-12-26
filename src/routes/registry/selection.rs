//! Choose only among authenticated standby profiles for this installation.
//! A fresh plan alone cannot select a socket or complete a handover.
use super::{Client, Placement, Registry, placement};
use crate::error::{Error, Result};
use dn7_policy::{
    binding::{Action, Node},
    networks::Region,
};
use dn7_protocol::types::{RelayId, RequestId};
use rusqlite::Transaction;
use std::time::Instant;

pub(super) fn target(plan: Placement, now: u64) -> Result<Option<RelayId>> {
    Ok(
        match plan
            .action(plan.device, now)
            .map_err(|_| Error::Unavailable)?
        {
            Action::Stay(id) | Action::Alert(id) | Action::Confirm(id) => Some(id),
            Action::Block => None,
        },
    )
}

impl Registry {
    pub(super) fn eligible(&self, slot: RequestId, id: RelayId) -> bool {
        self.node.admitting()
            && self
                .relays
                .get(&id)
                .is_some_and(|relay| relay.sender.live())
            && self.policies.get(&id).is_some_and(|policy| {
                policy.peers.contains_key(&slot)
                    && policy.retirement.restrict(policy.validity).is_some()
            })
    }

    fn choose(
        &self,
        slot: RequestId,
        filter: impl Fn(Node, Option<Region>) -> bool,
    ) -> Option<Node> {
        let at = Instant::now();
        // Existing approved slots are capacity-limited by their own mTLS
        // listener. No endpoint may claim a measured RTT or an ingress region.
        let approved = self
            .policies
            .iter()
            .filter(|(id, p)| self.eligible(slot, **id) && filter(p.retirement.node(), p.region))
            .map(|(id, policy)| (*id, policy.latency(slot, at), 0));
        let preferred = self.preferred.filter(|id| {
            self.policies
                .get(id)
                .is_some_and(|p| p.region == Some(Region::Mainland))
        });
        let selected = crate::scheduler::choose(approved, preferred)?;
        Some(self.policies.get(&selected)?.retirement.node())
    }

    pub(super) fn schedule(
        &self,
        tx: &Transaction<'_>,
        client: &Client,
        now: u64,
    ) -> Result<Option<Placement>> {
        let device = client.control.binding.device_id;
        let previous = placement::get(tx, device)?;
        let slot = client.slot;
        // Keep a device sticky even when latency changes. A temporarily
        // unavailable current Relay before cutover yields no new permit.
        let current = match previous {
            Some(old) => match self.policies.get(&old.current.relay) {
                Some(policy) => policy.retirement.node(),
                None => placement::without_listener(tx, old.current)?,
            },
            None => {
                let fresh = self.choose(slot, |n, _| {
                    n.available(now.saturating_add(dn7_policy::binding::HANDOVER_LEAD))
                });
                let Some(initial) = fresh.or_else(|| self.choose(slot, |n, _| n.available(now)))
                else {
                    return Ok(None);
                };
                initial
            }
        };
        let successor = if let Some(end) = current.expires_at {
            let partition = placement::partition(tx, current.relay)?;
            let qualifies = |node: Node, region: Option<Region>| {
                partition.is_some()
                    && region == partition
                    && node.relay != current.relay
                    && node.available(end.max(now))
            };
            let retained = previous
                .and_then(|v| v.successor)
                .and_then(|node| self.policies.get(&node.relay))
                .filter(|p| {
                    self.eligible(slot, p.retirement.node().relay)
                        && qualifies(p.retirement.node(), p.region)
                })
                .map(|p| p.retirement.node());
            retained.or_else(|| self.choose(slot, qualifies))
        } else {
            None
        };
        let provisional = Placement {
            device,
            revision: 1,
            current,
            successor,
        };
        match target(provisional, now)? {
            Some(id) if !self.eligible(slot, id) => return Ok(None),
            // A previously assigned device must learn why its old route
            // stopped even if it missed the whole handover window. The
            // expired schedule has no target and is never a route offer.
            None => {
                let region = placement::partition(tx, current.relay)?;
                if previous.is_none()
                    || !self.policies.iter().any(|(id, profile)| {
                        profile.peers.contains_key(&slot)
                            && (*id == current.relay
                                || (region.is_some() && region == profile.region))
                    })
                {
                    return Ok(None);
                }
            }
            _ => {}
        }
        placement::publish(tx, device, previous, current, successor).map(Some)
    }
}
