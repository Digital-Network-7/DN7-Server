//! Operator-provisioned slots. Each local installation has two distinct
//! client credentials. Only the public leaf certificates live on Server.
use super::CAPACITY;
use crate::{
    error::{Error, Result},
    transport::{self, Files, Fingerprint, Keys, fingerprint},
};
use dn7_protocol::types::{RequestId, UtcTimestamp};
use serde::Deserialize;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{collections::HashMap, net::SocketAddr, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    installations: Vec<RequestId>,
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Enrollment,
    Control,
}

#[derive(Clone, Copy)]
pub(crate) struct Peer {
    pub(super) slot: RequestId,
    pub(super) role: Role,
}

// rustls authenticates the peer at the handshake. Bound an already-open
// channel to the certificate dates on both wall and monotonic clocks.
#[derive(Clone, Copy)]
pub(super) struct Validity {
    from: SystemTime,
    until: SystemTime,
    pub(super) deadline: Instant,
}

impl Validity {
    pub(super) fn read(bytes: &[u8]) -> Result<Self> {
        let (rest, cert) =
            x509_parser::parse_x509_certificate(bytes).map_err(|_| Error::InvalidInput)?;
        if !rest.is_empty() {
            return Err(Error::InvalidInput);
        }
        let date = |timestamp: i64| {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(timestamp.max(0) as u64))
                .ok_or(Error::InvalidInput)
        };
        let from = date(cert.validity().not_before.timestamp())?;
        let until = date(cert.validity().not_after.timestamp())?;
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

    fn intersect(self, other: Self) -> Self {
        Self {
            from: self.from.max(other.from),
            until: self.until.min(other.until),
            deadline: self.deadline.min(other.deadline),
        }
    }

    pub(super) fn live(self, now: Instant) -> bool {
        self.within(now, SystemTime::now())
    }

    fn within(self, now: Instant, wall: SystemTime) -> bool {
        self.from <= wall && wall < self.until && now < self.deadline
    }

    pub(super) fn expires_at(self) -> Result<UtcTimestamp> {
        let millis = self
            .until
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis();
        UtcTimestamp::from_unix_millis(i64::try_from(millis).map_err(|_| Error::Unavailable)?)
            .map_err(|_| Error::Unavailable)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Pin {
    pub(super) validity: Validity,
    pub(super) leaf: Fingerprint,
    pub(super) key: Fingerprint,
}

#[derive(Clone, Copy)]
pub(crate) struct Installation {
    pub(super) enrollment: Pin,
    pub(super) control: Pin,
}
impl Installation {
    pub(super) fn pairing_validity(self) -> Validity {
        self.control.validity.intersect(self.enrollment.validity)
    }
}
pub(crate) type Policy = HashMap<RequestId, Installation>;
pub(crate) type Transport = transport::Transport<Peer>;

pub(crate) fn load(dir: &Path, keys: &mut Keys) -> Result<(Policy, Transport)> {
    let files = Files::open(dir)?;
    let cfg: Config =
        serde_json::from_slice(&files.read("agent.json")?).map_err(|_| Error::InvalidInput)?;
    if !(1..=CAPACITY).contains(&cfg.installations.len()) {
        return Err(Error::InvalidInput);
    }
    let ca = files.read("agent-ca.der")?;
    let server = files.read("server.der")?;
    let server_validity = Validity::read(&ca)?.intersect(Validity::read(&server)?);
    let mut transport = Transport::new(cfg.listen, keys, ca, server, files.read("server.key")?)?;
    let mut slots = HashMap::new();
    for slot in cfg.installations {
        let mut pin = |role, filename: &str, path| -> Result<Pin> {
            let cert = files.read(&format!("{slot}.{filename}.der"))?;
            Ok(Pin {
                validity: server_validity.intersect(Validity::read(&cert)?),
                leaf: fingerprint(&cert),
                key: transport.pin(keys, cert, path, Peer { slot, role })?,
            })
        };
        let enrollment = pin(Role::Enrollment, "enrollment", "/agent/v1/enrollment")?;
        let control = pin(Role::Control, "control", "/agent/v1/control")?;
        if slots
            .insert(
                slot,
                Installation {
                    enrollment,
                    control,
                },
            )
            .is_some()
        {
            return Err(Error::InvalidInput);
        }
    }
    Ok((slots, transport))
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
