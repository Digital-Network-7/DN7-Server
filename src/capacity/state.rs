//! Mutually exclusive transitions. A sample can lower capacity immediately,
//! but can never reopen a stopped node or prolong an existing drain.
use super::{Admission, ByteCount, Decision, Error, MAX_TIME, Policy, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    period_start_ms: i64,
    period_end_ms: i64,
    covered_until_ms: i64,
    observed_at_ms: i64,
    confirmed_bytes: ByteCount,
    unreported_upper_bytes: ByteCount,
    outstanding_bytes: ByteCount,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "String", rename_all = "lowercase")]
pub(crate) enum Command {
    Resume,
    Drain,
    Stop,
}

// Serde's default unit-enum input also accepts {"stop":null}. A mode
// is a literal JSON string in this operator API.
impl TryFrom<String> for Command {
    type Error = &'static str;
    fn try_from(raw: String) -> std::result::Result<Self, Self::Error> {
        match raw.as_str() {
            "resume" => Ok(Self::Resume),
            "stop" => Ok(Self::Stop),
            "drain" => Ok(Self::Drain),
            _ => Err("invalid node mode"),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Change {
    Snapshot(Snapshot),
    Mode(Command),
}

impl Change {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Snapshot(_) => "snapshot",
            Self::Mode(Command::Stop) => "stop",
            Self::Mode(Command::Resume) => "resume",
            Self::Mode(Command::Drain) => "drain",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Cause {
    Startup,
    Manual,
    Healthy,
    Low,
    Exhausted,
    Expired,
    PeriodEnd,
    Deadline,
    Rollback,
    NewPeriod,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Mode {
    Open,
    Drain,
    Locked,
}
impl Mode {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Drain => "drain",
            Self::Locked => "locked",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Head {
    pub policy: Policy,
    pub mode: Mode,
    reason: Cause,
    snapshot: Option<Snapshot>,
    drain_until_ms: Option<i64>,
    // A manual stop, restart or loss of trustworthy time invalidates every
    // previous recovery sample. Only a newer observation can lift the latch.
    fence_ms: i64,
    pub high_ms: i64,
    pub version: i64,
}

struct Bounds {
    remaining: ByteCount,
    expires: i64,
    stop: i64,
    level: Cause,
}

impl Snapshot {
    fn ordered(self) -> bool {
        self.period_start_ms > 0
            && self.period_start_ms <= self.covered_until_ms
            && self.covered_until_ms <= self.observed_at_ms
            && self.observed_at_ms < self.period_end_ms
            && self.period_end_ms <= MAX_TIME
    }
    fn validate(self, old: Option<Self>, wall: i64) -> Result<bool> {
        if !self.ordered() || self.observed_at_ms > wall {
            return Err(Error::InvalidInput);
        }
        let Some(prev) = old else { return Ok(false) };
        if self.observed_at_ms <= prev.observed_at_ms {
            return Err(Error::OperationConflict);
        }
        if self.period_start_ms >= prev.period_end_ms {
            return Ok(true);
        }
        if (self.period_start_ms, self.period_end_ms) != (prev.period_start_ms, prev.period_end_ms)
            || self.confirmed_bytes < prev.confirmed_bytes
            || self.covered_until_ms < prev.covered_until_ms
        {
            return Err(Error::OperationConflict);
        }
        Ok(false)
    }

    fn bounds(self, p: Policy) -> Bounds {
        let upper =
            u128::from(self.confirmed_bytes.get()) + u128::from(self.unreported_upper_bytes.get());
        let limit = u128::from(p.limit_bytes.get());
        let usable = limit.saturating_sub(upper + u128::from(p.safety_bytes.get()));
        let reserved = u128::from(self.outstanding_bytes.get());
        // Both differences are capped by the u64 limit. Keep intermediates
        // wide even if every number in a hostile snapshot is u64::MAX.
        let left = usable.saturating_sub(reserved) as u64;
        let expires = self
            .period_end_ms
            .min(self.observed_at_ms + i64::from(p.sample_ttl_secs) * 1000);
        // Worst-case billable rate applies to **all** traffic. Even during
        // drain, never spend into the independent stop-and-control margin.
        let allowed_ms =
            (usable * 8000 / u128::from(p.max_billed_bps)).min(i64::MAX as u128) as i64;
        let stop = expires.min(self.observed_at_ms.saturating_add(allowed_ms));
        let level = if upper >= limit || usable == 0 || reserved > usable || allowed_ms == 0 {
            Cause::Exhausted
        } else if left < p.min_admission_bytes.get() {
            Cause::Low
        } else {
            Cause::Healthy
        };
        Bounds {
            remaining: ByteCount::new(left),
            expires,
            stop,
            level,
        }
    }
}

impl Head {
    pub fn startup(policy: Policy, previous: Option<Self>, wall: i64, high: i64) -> Self {
        Self {
            policy,
            mode: Mode::Locked,
            reason: if high > wall {
                Cause::Rollback
            } else {
                Cause::Startup
            },
            snapshot: previous.and_then(|x| x.snapshot),
            drain_until_ms: None,
            fence_ms: high,
            high_ms: high,
            version: previous.map_or(0, |x| x.version),
        }
    }

    pub fn check(&self) -> Result<()> {
        self.policy
            .check(self.policy.relay_id)
            .map_err(|_| Error::Unavailable)?;
        if !(1..=MAX_TIME).contains(&self.high_ms)
            || !(1..=self.high_ms).contains(&self.fence_ms)
            || self
                .snapshot
                .is_some_and(|s| !s.ordered() || s.observed_at_ms > self.high_ms)
            || (self.mode == Mode::Drain) != self.drain_until_ms.is_some()
            || (self.mode != Mode::Locked
                && self
                    .snapshot
                    .is_none_or(|s| s.observed_at_ms <= self.fence_ms))
            || (self.mode == Mode::Open
                && !self.bounds().is_some_and(|b| b.level == Cause::Healthy))
            || self.drain_until_ms.is_some_and(|t| {
                !self
                    .bounds()
                    .is_some_and(|b| t > self.high_ms && t <= b.stop)
            })
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    fn bounds(&self) -> Option<Bounds> {
        self.snapshot.map(|s| s.bounds(self.policy))
    }

    fn lock(&mut self, reason: Cause) {
        self.fence_ms = self.high_ms;
        self.drain_until_ms = None;
        self.mode = Mode::Locked;
        self.reason = reason;
    }

    fn drain(&mut self, reason: Cause, now: i64, stop: i64) {
        let deadline = (now + i64::from(self.policy.drain_seconds) * 1000)
            .min(stop)
            .min(self.drain_until_ms.unwrap_or(i64::MAX));
        if deadline <= now {
            self.lock(Cause::Exhausted);
            return;
        }
        self.mode = Mode::Drain;
        self.reason = reason;
        self.drain_until_ms = Some(deadline);
    }

    pub fn tick(&mut self, wall: i64, now: i64, high: i64) -> bool {
        let previous = *self;
        if wall < high.max(self.high_ms) {
            self.high_ms = self.high_ms.max(high);
            self.lock(Cause::Rollback);
        } else if self.mode != Mode::Locked || self.resume_possible() {
            let Some(s) = self.snapshot else { return false };
            let bounds = s.bounds(self.policy);
            let cause = if now >= s.period_end_ms {
                Some(Cause::PeriodEnd)
            } else if now >= bounds.expires {
                Some(Cause::Expired)
            } else if self.drain_until_ms.is_some_and(|t| now >= t) {
                Some(Cause::Deadline)
            } else {
                None
            };
            if let Some(reason) = cause {
                self.high_ms = self.high_ms.max(wall);
                self.lock(reason);
            }
        }
        *self != previous
    }

    fn resume_possible(&self) -> bool {
        self.mode == Mode::Locked
            && self.snapshot.is_some_and(|s| {
                s.observed_at_ms > self.fence_ms && s.bounds(self.policy).level == Cause::Healthy
            })
    }

    pub fn apply(&mut self, input: Change, wall: i64, now: i64) -> Result<()> {
        if wall < self.high_ms && !matches!(input, Change::Mode(Command::Stop)) {
            return Err(Error::OperationConflict);
        }
        self.high_ms = self.high_ms.max(wall);
        match input {
            Change::Mode(Command::Stop) => self.lock(Cause::Manual),
            Change::Mode(Command::Resume) => {
                if !self.resume_possible() || self.bounds().is_none_or(|b| now >= b.expires) {
                    return Err(Error::OperationConflict);
                }
                self.mode = Mode::Open;
                self.reason = Cause::Healthy;
            }
            Change::Mode(Command::Drain) => {
                if self.mode != Mode::Open {
                    return Err(Error::OperationConflict);
                }
                let b = self.bounds().ok_or(Error::Unavailable)?;
                self.drain(Cause::Manual, now, b.stop);
            }
            Change::Snapshot(s) => {
                let rollover = s.validate(self.snapshot, wall)?;
                let b = s.bounds(self.policy);
                if b.expires <= now || s.observed_at_ms <= self.fence_ms {
                    return Err(Error::OperationConflict);
                }
                self.snapshot = Some(s);
                if b.level == Cause::Exhausted || now >= b.stop {
                    self.lock(Cause::Exhausted);
                } else if rollover {
                    self.mode = Mode::Locked;
                    self.drain_until_ms = None;
                    self.reason = Cause::NewPeriod;
                } else if self.mode == Mode::Drain {
                    self.drain(self.reason, now, b.stop);
                } else if b.level == Cause::Low {
                    if self.mode == Mode::Open {
                        self.drain(Cause::Low, now, b.stop);
                    } else {
                        self.lock(Cause::Low);
                    }
                } else if self.mode == Mode::Open {
                    self.reason = Cause::Healthy;
                }
            }
        }
        Ok(())
    }

    pub fn decision(&self, wall: i64, now: i64) -> Decision {
        // Translate a monotonic expiry into the remaining wall interval.
        let cap = |time: i64| wall + time.saturating_sub(now).max(0);
        let admission = match (self.mode, self.drain_until_ms) {
            (Mode::Open, None) => Admission::Open,
            // Preserve the physical cutoff for comparing successive samples.
            // valid_until_ms below still enforces the earlier of both clocks.
            (Mode::Drain, Some(t)) => Admission::Drain { deadline_ms: t },
            _ => Admission::Locked,
        };
        let valid_until_ms = if admission == Admission::Locked {
            0
        } else {
            self.bounds().map_or(0, |b| {
                cap(self.drain_until_ms.unwrap_or(b.expires).min(b.expires))
            })
        };
        Decision {
            relay_id: self.policy.relay_id,
            admission,
            valid_until_ms,
            revision: self.version,
        }
    }

    pub fn status(self) -> serde_json::Value {
        let b = self.bounds();
        serde_json::json!({
            "enabled":true,"relay_id":self.policy.relay_id,"version":self.version,
            "mode":self.mode,"reason":self.reason,
            "limit_bytes":self.policy.limit_bytes,"safety_bytes":self.policy.safety_bytes,
            "min_admission_bytes":self.policy.min_admission_bytes,
            "max_billed_bps":self.policy.max_billed_bps,
            "sample_ttl_secs":self.policy.sample_ttl_secs,"drain_seconds":self.policy.drain_seconds,
            "remaining_bytes":b.as_ref().map(|b|b.remaining),
            "valid_until_ms":b.map(|b|b.expires),
            "drain_until_ms":self.drain_until_ms, "resume_allowed":self.resume_possible(),
            "snapshot":self.snapshot
        })
    }
}
