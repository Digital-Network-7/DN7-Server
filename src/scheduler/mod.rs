//! Relay placement for new admissions. This is a recommendation, never a
//! grant. Existing sessions stay with their issuing Relay and lease.
//! The single-Relay controller has no fleet telemetry or dispatch path yet.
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
    let prefer_beijing = origin == Origin::MainlandChina;
    if prefer_beijing
        && candidates
            .get(&beijing_r01)
            .is_some_and(|node| node.eligible(now) && node.latency(now).is_none())
    {
        // Without a fresh baseline no alternative can prove it is faster.
        return Some(beijing_r01);
    }

    candidates
        .iter()
        .filter(|(_, node)| node.eligible(now))
        .min_by_key(|(id, node)| {
            let latency = node.latency(now);
            (
                latency.is_none(),
                latency,
                !(prefer_beijing && **id == beijing_r01),
                node.peak_load_basis_points,
                *id.as_uuid(),
            )
        })
        .map(|(id, _)| *id)
}
