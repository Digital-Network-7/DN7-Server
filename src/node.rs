//! One transaction-local view of the operator's physical node. Account
//! entitlements cannot grant any permission beyond this view.
use crate::{
    capacity::{Admission, Decision},
    error::Result,
    transport::{Gate, Validity},
};
use std::time::Instant;

#[derive(Clone, Copy, Default)]
pub(crate) enum Window {
    #[default]
    Unmanaged,
    Open(Validity),
    Draining {
        cutoff: Validity,
        deadline_ms: i64,
        fence: bool,
    },
    Locked,
}
impl Window {
    pub fn next(self, decision: Option<Decision>, wall: i64, now: Instant) -> Result<Self> {
        let Some(decision) = decision else {
            return Ok(Self::Unmanaged);
        };
        if decision.valid_until_ms <= wall {
            return Ok(Self::Locked);
        }
        let until = |expires| Validity::milliseconds(wall, expires, now);
        Ok(match decision.admission {
            Admission::Open => Self::Open(until(decision.valid_until_ms)?),
            Admission::Drain { deadline_ms } if deadline_ms > wall => {
                let mut cutoff = until(deadline_ms.min(decision.valid_until_ms))?;
                let mut fence = true;
                if let Self::Draining {
                    cutoff: prior,
                    deadline_ms: previous,
                    ..
                } = self
                {
                    // A subsequent sample may tighten, but never extend, a drain.
                    cutoff = cutoff.intersect(prior);
                    // A new audit revision alone must not tear down a valid write.
                    fence = deadline_ms < previous;
                }
                Self::Draining {
                    cutoff,
                    deadline_ms,
                    fence,
                }
            }
            _ => Self::Locked,
        })
    }
    pub fn admitting(self) -> bool {
        matches!(self, Self::Unmanaged) || matches!(self, Self::Open(v) if v.live(Instant::now()))
    }
    pub fn current(self) -> Self {
        match self {
            Self::Open(v) | Self::Draining { cutoff: v, .. } if !v.live(Instant::now()) => {
                Self::Locked
            }
            mode => mode,
        }
    }
    /// Every positive socket reply has a task guard. Constrain this guard
    /// to the snapshot that allowed the reply, even while SQL or TLS stalls.
    pub fn clip(self, mut gate: Gate) -> Gate {
        match self {
            Self::Unmanaged => {}
            Self::Open(v) | Self::Draining { cutoff: v, .. } => {
                gate.validity = gate.validity.intersect(v);
                gate.until = gate.until.min(v.deadline());
            }
            Self::Locked => gate.until = Instant::now(),
        }
        gate
    }
}
