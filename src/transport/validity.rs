use crate::error::{Error, Result};
use dn7_protocol::types::UtcTimestamp;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
// rustls authenticates the peer at the handshake. Bound an already-open
// channel to the certificate dates on both wall and monotonic clocks.
#[derive(Clone, Copy)]
pub(crate) struct Validity {
    from: SystemTime,
    until: SystemTime,
    pub(crate) deadline: Instant,
}

impl Validity {
    pub(crate) fn read(bytes: &[u8]) -> Result<Self> {
        let (rest, cert) =
            x509_parser::parse_x509_certificate(bytes).map_err(|_| Error::InvalidInput)?;
        if !rest.is_empty() {
            return Err(Error::InvalidInput);
        }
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
        let deadline = mono
            .checked_add(Duration::from_millis((end - start) as u64))
            .ok_or(Error::Unavailable)?;
        Ok(Self {
            from: absolute(start)?,
            until: absolute(end)?,
            deadline,
        })
    }

    pub(crate) fn seconds(start: i64, end: i64) -> Result<Self> {
        let date = |timestamp: i64| {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(timestamp.max(0) as u64))
                .ok_or(Error::InvalidInput)
        };
        let from = date(start)?;
        let until = date(end)?;
        let now = Instant::now();
        let remaining = until
            .duration_since(SystemTime::now())
            .map_err(|_| Error::InvalidInput)?;
        let deadline = now.checked_add(remaining).ok_or(Error::InvalidInput)?;
        let range = Self {
            from,
            until,
            deadline,
        };
        if !range.live(now) {
            return Err(Error::InvalidInput);
        }
        Ok(range)
    }

    /// Bound positive replies to the issued independent UTC interval too.
    pub(crate) fn window(self, from: SystemTime, until: SystemTime) -> Self {
        Self {
            from: self.from.max(from),
            until: self.until.min(until),
            deadline: self.deadline,
        }
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            from: self.from.max(other.from),
            until: self.until.min(other.until),
            deadline: self.deadline.min(other.deadline),
        }
    }

    pub(crate) fn live(self, now: Instant) -> bool {
        self.within(now, SystemTime::now())
    }

    fn within(self, now: Instant, wall: SystemTime) -> bool {
        self.from <= wall && wall < self.until && now < self.deadline
    }

    pub(crate) fn ttl(
        self,
        now: Instant,
        cap: std::num::NonZeroU32,
    ) -> Option<std::num::NonZeroU32> {
        let wall = SystemTime::now();
        if !self.within(now, wall) {
            return None;
        }
        let remaining = self
            .until
            .duration_since(wall)
            .ok()?
            .min(self.deadline.checked_duration_since(now)?);
        std::num::NonZeroU32::new(remaining.as_millis().min(u128::from(cap.get())) as u32)
    }

    pub(crate) fn expires_at(self) -> Result<UtcTimestamp> {
        let millis = self
            .until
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
        let range = Validity {
            from: wall,
            until,
            deadline,
        };
        assert!(range.within(now, wall));
        assert!(!range.within(now, until));
        assert!(!range.within(deadline, wall));
        assert!(!range.within(now, wall - Duration::from_secs(1)));
    }
}
