use crate::error::{Error, Result};
use dn7_policy::{
    identity,
    lifetime::{Window, unix_seconds},
};
use dn7_protocol::types::UtcTimestamp;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
// rustls authenticates the peer at the handshake. Bound an already-open
// channel to the certificate dates on both wall and monotonic clocks.
#[derive(Clone, Copy)]
pub(crate) struct Validity(Window);

impl Validity {
    pub(crate) fn read(bytes: &[u8]) -> Result<Self> {
        let cert = identity::parse(bytes).ok_or(Error::InvalidInput)?;
        Self::seconds(
            cert.validity().not_before.timestamp(),
            cert.validity().not_after.timestamp(),
        )
    }

    pub(crate) fn milliseconds(start: i64, end: i64, mono: Instant) -> Result<Self> {
        let absolute = |ms: i64| {
            UNIX_EPOCH
                .checked_add(Duration::from_millis(ms as u64))
                .ok_or(Error::Unavailable)
        };
        if start <= 0 || end <= start {
            return Err(Error::Unavailable);
        }
        let start = absolute(start)?;
        Window::at(start, absolute(end)?, mono, start)
            .map(Self)
            .map_err(|_| Error::Unavailable)
    }

    pub(crate) fn seconds(start: i64, end: i64) -> Result<Self> {
        let date =
            |timestamp: i64| unix_seconds(timestamp.max(0) as u64).map_err(|_| Error::InvalidInput);
        let window = Self(
            Window::at(date(start)?, date(end)?, Instant::now(), SystemTime::now())
                .map_err(|_| Error::InvalidInput)?,
        );
        if !window.live(Instant::now()) {
            return Err(Error::InvalidInput);
        }
        Ok(window)
    }

    pub(crate) fn deadline(self) -> Instant {
        self.0.deadline()
    }

    #[must_use]
    pub(crate) fn cap(self, deadline: Instant) -> Self {
        Self(self.0.cap(deadline))
    }

    /// Bound positive replies to the issued independent UTC interval too.
    pub(crate) fn window(self, from: SystemTime, until: SystemTime) -> Self {
        Self(self.0.restrict(from, until))
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        Self(self.0.intersect(other.0))
    }

    pub(crate) fn live(self, now: Instant) -> bool {
        self.within(now, SystemTime::now())
    }

    fn within(self, now: Instant, wall: SystemTime) -> bool {
        self.0.contains(now, wall)
    }

    pub(crate) fn ttl(
        self,
        now: Instant,
        cap: std::num::NonZeroU32,
    ) -> Option<std::num::NonZeroU32> {
        self.0.ttl(now, SystemTime::now(), cap)
    }

    pub(crate) fn expires_at(self) -> Result<UtcTimestamp> {
        let millis = self
            .0
            .end()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis();
        UtcTimestamp::from_unix_millis(i64::try_from(millis).map_err(|_| Error::Unavailable)?)
            .map_err(|_| Error::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changing_the_wall_clock_cannot_extend_a_credential() {
        let now = Instant::now();
        let wall = SystemTime::now();
        let deadline = now + Duration::from_secs(20);
        let until = wall + Duration::from_secs(20);
        let range = Validity(Window::at(wall, until, now, wall).unwrap());
        assert!(range.within(now, wall));
        assert!(!range.within(now, until));
        assert!(!range.within(deadline, wall));
        assert!(!range.within(now, wall - Duration::from_secs(1)));
    }
}
