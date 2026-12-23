//! Physical provider spending limits for one operator-approved Relay.
//! Never derive supplier usage from account traffic or assume a UTC month.
use crate::{
    error::{Error, Result},
    transport::Files,
};
use dn7_protocol::types::{ByteCount, RelayId};
use rusqlite::Transaction;
mod ledger;
mod state;
pub(crate) use ledger::Request;
use state::Head;
pub(crate) use state::{Change, Command, Snapshot};
#[cfg(test)]
mod tests;
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const MAX_VERSION: i64 = 9_007_199_254_740_991;
const MAX_TIME: i64 = 253_402_300_799_999;

pub(crate) fn now_ms() -> Result<i64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?;
    let wall = i64::try_from(elapsed.as_millis()).map_err(|_| Error::Unavailable)?;
    if !(1..=MAX_TIME).contains(&wall) {
        return Err(Error::Unavailable);
    }
    Ok(wall)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admission {
    Open,
    Drain { deadline_ms: i64 },
    Locked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Decision {
    pub relay_id: RelayId,
    pub admission: Admission,
    pub valid_until_ms: i64,
    pub revision: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Policy {
    relay_id: RelayId,
    limit_bytes: ByteCount,
    safety_bytes: ByteCount,
    min_admission_bytes: ByteCount,
    max_billed_bps: u64,
    sample_ttl_secs: u32,
    drain_seconds: u32,
}

impl Policy {
    fn check(&self, approved: RelayId) -> Result<()> {
        let min = u128::from(self.min_admission_bytes.get());
        let safety = u128::from(self.safety_bytes.get());
        let bps = u128::from(self.max_billed_bps);
        if self.relay_id != approved
            || !(1..=3600).contains(&self.sample_ttl_secs)
            || !(1..=300).contains(&self.drain_seconds)
            || !(1..=9_007_199_254_740_991).contains(&self.max_billed_bps)
            || min + safety > u128::from(self.limit_bytes.get())
            || min * 8 < bps * u128::from(self.sample_ttl_secs)
            || safety * 8 < bps * 65
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct OperatorBudget {
    policy: Option<Policy>,
    clock: Option<Clock>,
}

impl OperatorBudget {
    pub(crate) fn load(path: &Path, approved: RelayId) -> Result<Self> {
        let policy: Policy = crate::json::read(&Files::open(path)?.read("node-budget.json")?)?;
        policy.check(approved)?;
        Ok(Self {
            policy: Some(policy),
            ..Default::default()
        })
    }

    pub(crate) fn enabled(&self) -> bool {
        self.policy.is_some()
    }

    /// Never forget that this database has used a guarded node. Offline
    /// provisioning with no forwarding roles is still possible.
    pub(crate) fn recover(
        &mut self,
        tx: &Transaction<'_>,
        has_roles: bool,
        wall: i64,
        mono: Instant,
    ) -> Result<()> {
        let previous = ledger::latest(tx)?;
        let Some(policy) = self.policy else {
            return if has_roles && previous.is_some() {
                Err(Error::InvalidInput)
            } else {
                Ok(())
            };
        };
        if !has_roles || previous.is_some_and(|h| h.policy.relay_id != policy.relay_id) {
            return Err(Error::InvalidInput);
        }
        let high = ledger::high_water(tx, previous.as_ref(), wall)?;
        let mut head = Head::startup(policy, previous, wall, high);
        ledger::save(tx, &mut head, wall, "startup", None)?;
        self.clock = Some(Clock {
            high: head.high_ms,
            anchor: mono,
            origin: wall,
        });
        Ok(())
    }

    fn current(&mut self, tx: &Transaction<'_>, wall: i64, mono: Instant) -> Result<(Head, i64)> {
        let clock = self.clock.as_mut().ok_or(Error::Unavailable)?;
        let now = clock.advance(wall, mono)?;
        let mut head = ledger::latest(tx)?.ok_or(Error::Unavailable)?;
        if self.policy != Some(head.policy) {
            return Err(Error::Unavailable);
        }
        clock.high = ledger::high_water(tx, Some(&head), clock.high)?;
        if head.tick(wall, now, clock.high) {
            ledger::save(tx, &mut head, wall, "clock", None)?;
        }
        Ok((head, now))
    }

    pub(crate) fn observe(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        mono: Instant,
    ) -> Result<Option<Decision>> {
        if !self.enabled() {
            return Ok(None);
        }
        let (head, now) = self.current(tx, wall, mono)?;
        Ok(Some(head.decision(wall, now)))
    }

    pub(crate) fn status(&mut self, tx: &Transaction<'_>) -> Result<serde_json::Value> {
        if !self.enabled() {
            return Ok(serde_json::json!({"enabled":false}));
        }
        Ok(self.current(tx, now_ms()?, Instant::now())?.0.status())
    }

    pub(crate) fn update(&mut self, tx: &Transaction<'_>, request: Request) -> Result<Outcome> {
        self.apply(tx, request, now_ms()?, Instant::now())
    }

    fn apply(
        &mut self,
        tx: &Transaction<'_>,
        request: Request,
        wall: i64,
        mono: Instant,
    ) -> Result<Outcome> {
        if !self.enabled() {
            return Err(Error::OperationConflict);
        }
        let (mut head, now) = self.current(tx, wall, mono)?;
        let before = head.mode.name();
        let replay = request.replay(tx)?;
        if !replay {
            if request.expected != head.version {
                return Err(Error::VersionConflict);
            }
            head.apply(request.change, wall, now)?;
            ledger::save(tx, &mut head, wall, request.change.name(), Some(&request))?;
        }
        Ok(Outcome {
            replay,
            before,
            after: head.mode.name(),
            status: head.status(),
        })
    }
}

pub(crate) struct Outcome {
    pub replay: bool,
    pub before: &'static str,
    pub after: &'static str,
    pub status: serde_json::Value,
}

// Never move a deadline out when the wall clock stalls. Only high-water
// timing can survive a rollback in memory. No authorization is cached.
struct Clock {
    high: i64,
    anchor: Instant,
    origin: i64,
}

impl Clock {
    fn advance(&mut self, wall: i64, mono: Instant) -> Result<i64> {
        if !(1..=MAX_TIME).contains(&wall) {
            return Err(Error::Unavailable);
        }
        let elapsed = mono
            .checked_duration_since(self.anchor)
            .ok_or(Error::Unavailable)?;
        let ms = i64::try_from(elapsed.as_millis()).map_err(|_| Error::Unavailable)?;
        let effective = self.origin.checked_add(ms).ok_or(Error::Unavailable)?;
        self.high = self.high.max(wall);
        if wall > effective {
            self.origin = wall;
            self.anchor = mono;
        }
        Ok(wall.max(effective))
    }
}

/// The post-operation sweep can expire a sample in this same transaction.
/// Read the settled head without ticking again. Never turn an authorization
/// failure into a status reply or trigger a decision after enforcement.
pub(crate) fn publish(
    tx: &Transaction<'_>,
    registry: &crate::store::Registry,
    result: &mut Result<serde_json::Value>,
) -> Result<()> {
    if let (Some(policy), Ok(response)) = (registry.budget.policy, result) {
        let head = ledger::latest(tx)?.ok_or(Error::Unavailable)?;
        if head.policy != policy {
            return Err(Error::Unavailable);
        }
        if response.get("version").and_then(serde_json::Value::as_i64) != Some(head.version) {
            *response = head.status();
        }
    }
    Ok(())
}
