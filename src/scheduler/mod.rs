//! Relay placement for new admissions. This is a recommendation, never a
//! grant. Existing sessions stay with their issuing Relay and lease.
//! A shared comparator is also used by the authenticated standby authority.
use dn7_protocol::types::RelayId;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

#[cfg(test)]
mod tests;

/// Determined by the trusted ingress. Unknown origins get no regional preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    MainlandChina,
    Other,
    Unknown,
}

/// A round trip from this client through the Relay to the requested destination.
/// All candidates for a request must use the same measurement method.
#[derive(Clone, Copy, Debug)]
pub struct PathRtt {
    pub duration: Duration,
    pub observed_at: Instant,
    pub expires_at: Instant,
}

/// One consistent, operator-verified snapshot for this specific request.
/// Its validity is the intersection of all mandatory evidence windows.
/// Omit a Relay when any mandatory evidence is missing.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub observed_at: Instant,
    pub expires_at: Instant,
    /// Account, role, target, host key and any required Agent binding match.
    pub authorized: bool,
    /// Current authenticated control generation, healthy and reachable.
    pub ready: bool,
    /// Provider admission is open, with sufficient remaining budget.
    pub budget_open: bool,
    /// Capacity remains after accounting for committed reservations.
    pub has_capacity: bool,
    /// Highest monitored resource utilization, in hundredths of one percent.
    pub peak_load_basis_points: u16,
    /// Latency evidence expires independently of mandatory safety evidence.
    pub path_rtt: Option<PathRtt>,
}

impl Candidate {
    fn eligible(self, now: Instant) -> bool {
        self.observed_at <= now
            && now < self.expires_at
            && self.authorized
            && self.ready
            && self.budget_open
            && self.has_capacity
            && self.peak_load_basis_points < 9_000
    }

    fn latency(self, now: Instant) -> Option<Duration> {
        self.path_rtt
            .filter(|sample| {
                sample.observed_at <= now && now < sample.expires_at && !sample.duration.is_zero()
            })
            .map(|sample| sample.duration)
    }
}

/// Select a Relay for one new request using an operator-configured Beijing
/// `r01` ID. For mainland clients, only a strictly faster, comparable path
/// beats an eligible r01. Otherwise measured paths precede unmeasured ones.
/// Recheck authority and reserve capacity atomically before issuing a grant.
pub fn select_new(
    origin: Origin,
    beijing_r01: RelayId,
    candidates: &HashMap<RelayId, Candidate>,
    now: Instant,
) -> Option<RelayId> {
    let samples = candidates
        .iter()
        .filter(|(_, c)| c.eligible(now))
        .map(|(id, c)| (*id, c.latency(now), c.peak_load_basis_points));
    choose(
        samples,
        (origin == Origin::MainlandChina).then_some(beijing_r01),
    )
}

/// Inputs have already passed the admission checks of the relevant role.
/// An unmeasured alternative cannot displace a preferred Beijing node.
pub(crate) fn choose(
    candidates: impl Iterator<Item = (RelayId, Option<Duration>, u16)>,
    preferred: Option<RelayId>,
) -> Option<RelayId> {
    let mut best = None;
    for (id, latency, load) in candidates {
        let favored = preferred == Some(id);
        if favored && latency.is_none() {
            return Some(id);
        }
        let key = (latency.is_none(), latency, !favored, load, *id.as_uuid());
        if best.is_none_or(|(previous, _)| key < previous) {
            best = Some((key, id));
        }
    }
    best.map(|(_, id)| id)
}
