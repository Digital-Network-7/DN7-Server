//! Compare paired UTC seconds and monotonic readings. This never supplies
//! authorization time or credits a restart interval.
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(crate) struct Reading {
    pub(crate) wall: i64,
    pub(crate) mono: Instant,
}

impl Reading {
    /// UTC has whole-second precision. Never count a negative step, a long
    /// unobserved gap, or more than the monotonic interval.
    pub(crate) fn verified_since(self, prior: Self, limit: Duration) -> Option<Duration> {
        let span = self.mono.checked_duration_since(prior.mono)?;
        let seconds = u64::try_from(self.wall.checked_sub(prior.wall)?).ok()?;
        (span <= limit && seconds.abs_diff(span.as_secs()) <= 1).then_some(span)
    }
}

// Diagnostics have no database effects. A stalled stderr must never block
// a lease or grow an unbounded backlog on the single SQLite writer.
fn emit(message: &'static str) {
    use std::{
        io::Write,
        sync::{
            OnceLock,
            mpsc::{SyncSender, sync_channel},
        },
    };
    static REPORTER: OnceLock<Option<SyncSender<&'static str>>> = OnceLock::new();
    if let Some(sender) = REPORTER.get_or_init(|| {
        let (send, receive) = sync_channel(8);
        std::thread::Builder::new()
            .name("dn7-clock-log".into())
            .spawn(move || {
                for message in receive {
                    let _ = writeln!(std::io::stderr(), "{message}");
                }
            })
            .ok()
            .map(|_| send)
    }) {
        let _ = sender.try_send(message);
    }
}

#[derive(Default)]
pub(super) struct Diagnostics {
    agent_paused: bool,
    meter_paused: bool,
}

impl Diagnostics {
    pub(super) fn observe(&mut self, registry: &super::Registry) {
        self.update(
            registry.agents.monitor.paused(),
            registry.metering.dates_paused(),
            emit,
        );
    }

    fn update(&mut self, agent: bool, meter: bool, mut send: impl FnMut(&'static str)) {
        if self.agent_paused != agent {
            self.agent_paused = agent;
            send(if agent {
                "DN7 Agent history paused. Verify UTC before restarting."
            } else {
                "DN7 Agent history UTC checks passed."
            });
        }
        if self.meter_paused != meter {
            self.meter_paused = meter;
            send(if meter {
                "DN7 metering dates paused. Verify UTC before restarting."
            } else {
                "DN7 metering UTC checks passed."
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_diagnostics_emit_once_per_transition_without_repeating_on_every_job() {
        let mut diagnostics = Diagnostics::default();
        let mut messages = Vec::new();
        for (agent, meter) in [
            (false, false),
            (true, true),
            (true, true),
            (false, true),
            (false, false),
            (false, false),
        ] {
            diagnostics.update(agent, meter, |message| messages.push(message));
        }
        assert_eq!(
            messages,
            [
                "DN7 Agent history paused. Verify UTC before restarting.",
                "DN7 metering dates paused. Verify UTC before restarting.",
                "DN7 Agent history UTC checks passed.",
                "DN7 metering UTC checks passed.",
            ]
        );
    }

    #[test]
    fn only_credit_short_matching_monotonic_intervals() {
        let t = Instant::now();
        let before = Reading { wall: 500, mono: t };
        let limit = Duration::from_secs(60);
        let credit = |wall, mono| Reading { wall, mono }.verified_since(before, limit);
        let small = Duration::from_millis(250);
        assert_eq!(credit(500, t + small), Some(small));
        assert_eq!(credit(501, t + small), Some(small));
        assert_eq!(credit(560, t + limit), Some(limit));
        assert_eq!(credit(499, t + small), None);
        assert_eq!(credit(600, t + small), None);
        assert_eq!(credit(500, t - small), None);
        assert_eq!(credit(560, t + limit + small), None);
    }
}
