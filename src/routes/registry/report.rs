//! Read-only health counts. Raw Device, Agent, installation and node IDs
//! never leave the authority, even for an administrator.
use super::{Registry, agent};
use crate::error::{Error, Result};
use dn7_policy::binding::HANDOVER_LEAD;
use dn7_protocol::types::{RelayId, RequestId};
use rusqlite::Transaction;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Default, Serialize)]
struct Inventory {
    unassigned: u64,
    stable: u64,
    scheduled: u64,
    awaiting_confirmation: u64,
    missing_replacement: u64,
    expired: u64,
}

impl Inventory {
    fn classify(&mut self, now: u64, end: Option<u64>, available: bool) -> Option<u64> {
        let Some(end) = end else {
            self.stable += 1;
            return None;
        };
        let at = end.saturating_sub(HANDOVER_LEAD);
        if end <= now {
            self.expired += 1;
        } else if !available {
            self.missing_replacement += 1;
        } else if at <= now {
            self.awaiting_confirmation += 1;
        } else {
            self.scheduled += 1;
            return Some(at);
        }
        None
    }
}

impl Registry {
    pub(crate) fn report(
        &mut self,
        tx: &Transaction<'_>,
        agents: &mut agent::Registry,
        now: i64,
    ) -> Result<Value> {
        let wall = u64::try_from(now).map_err(|_| Error::Unavailable)?;
        let mut inventory = Inventory::default();
        let mut next: Option<u64> = None;
        // One query for all active installations, including those offline.
        // A replacement does not double count an old revoked slot.
        let mut stmt = tx.prepare(
            "SELECT b.installation_id,p.current_id,p.current_end,p.successor_id,p.successor_end,r.expires_at
             FROM agent_bindings b JOIN accounts a ON a.id=b.owner_id
             LEFT JOIN device_placements p ON p.device_id=b.device_id
             LEFT JOIN route_retirements r ON r.relay_id=p.current_id
             WHERE b.revoked_at IS NULL AND a.suspended=0",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let Some(relay) = row.get::<_, Option<String>>(1)? else {
                inventory.unassigned += 1;
                continue;
            };
            let relay: RelayId = relay.parse().map_err(|_| Error::Unavailable)?;
            let slot: RequestId = row
                .get::<_, String>(0)?
                .parse()
                .map_err(|_| Error::Unavailable)?;
            // Apply a newly tightened retirement even if the device has not
            // reconnected to retrieve its next schedule.
            let effective = row
                .get::<_, Option<u64>>(2)?
                .into_iter()
                .chain(row.get::<_, Option<u64>>(5)?)
                .chain(
                    self.policies
                        .get(&relay)
                        .and_then(|p| p.retirement.node().expires_at),
                )
                .min();
            let replacement = if let Some(id) = row.get::<_, Option<String>>(3)? {
                let id: RelayId = id.parse().map_err(|_| Error::Unavailable)?;
                let planned_end: Option<u64> = row.get(4)?;
                self.eligible(slot, id)
                    && self.policies.get(&id).is_some_and(|p| {
                        let node = p.retirement.node();
                        node.expires_at == planned_end && node.available(effective.unwrap_or(wall))
                    })
            } else {
                false
            };
            if let Some(at) = inventory.classify(wall, effective, replacement) {
                next = Some(next.map_or(at, |other| at.min(other)));
            }
        }
        let mut ready = 0_u64;
        for grant in self.active.values_mut() {
            let route = grant.route();
            if grant.ready()
                && agents.current(route.control)
                && self
                    .relays
                    .get(&route.relay_id)
                    .is_some_and(|r| r.id == route.relay_control_id && r.sender.live())
                && self
                    .clients
                    .get(&route.control.binding.agent_id)
                    .is_some_and(|c| c.control == route.control && c.sender.live())
            {
                ready += 1;
            }
        }
        let connected = self.relays.values().filter(|r| r.sender.live()).count();
        Ok(json!({
            "updated_at":now,"next_handover_at":next,
            "nodes":{"configured":self.policies.len(),"connected":connected},
            "ready":ready,"devices":inventory,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cutover_and_retirement_are_exclusive_and_counts_do_not_overlap() {
        let mut v = Inventory::default();
        let end = 1_900_000_000;
        let at = end - HANDOVER_LEAD;
        assert_eq!(v.classify(at - 1, Some(end), true), Some(at));
        assert_eq!(v.classify(at, Some(end), true), None);
        assert_eq!(v.classify(at, Some(end), false), None);
        assert_eq!(v.classify(end, Some(end), true), None);
        assert_eq!(v.classify(end, None, false), None);
        assert_eq!(
            serde_json::to_value(v).unwrap(),
            json!({"unassigned":0,"stable":1,"scheduled":1,
            "missing_replacement":1,"awaiting_confirmation":1,"expired":1})
        );
    }
}
