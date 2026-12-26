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

#[cfg(test)]
mod tests {
    use super::*;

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
