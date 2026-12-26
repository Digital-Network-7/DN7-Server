//! A single in-memory standby. Credentials are generated independently and
//! only their verifiers survive issuance. Core owns monotonic state; absolute
//! time bounds and the two authenticated connection lifetimes are additional.
use crate::{
    error::{Error, Result},
    transport::{Gate, Validity},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dn7_protocol::route::v1::{
    Assigned, Authority, Challenge, Granted, LEASE_MS, Open, Proof, Renew, Renewed, Route,
    TICKET_MS, Ticket,
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    num::NonZeroU32,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

enum Stage {
    Assigned(hmac::Tag),
    Redeemed(hmac::Tag),
    Ready,
}

pub(super) struct Grant {
    start: Instant,
    authority: Authority,
    validity: Validity,
    agent: Validity,
    relay: Validity,
    stage: Stage,
    stop: watch::Sender<()>,
}

fn secret<T: TryFrom<String>>(prefix: &str) -> Result<T> {
    let mut value = [0; 32];
    SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| Error::Unavailable)?;
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(value))
        .try_into()
        .map_err(|_| Error::Unavailable)
}

fn deadline(start: SystemTime, ttl: NonZeroU32) -> Result<SystemTime> {
    let millis = start
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_millis();
    let end = u64::try_from(millis + u128::from(ttl.get())).map_err(|_| Error::Unavailable)?;
    UNIX_EPOCH
        .checked_add(Duration::from_millis(end))
        .ok_or(Error::Unavailable)
}

impl Grant {
    pub fn issue(
        key: &hmac::Key,
        route: Route,
        url: String,
        validity: Validity,
    ) -> Result<Option<(Self, Assigned)>> {
        let ticket: Ticket = secret("dn7r1_")?;
        let now = Instant::now();
        let issued = SystemTime::now();
        let Some(ttl_ms) = validity.ttl(now, LEASE_MS) else {
            return Ok(None);
        };
        let ticket_ttl_ms = TICKET_MS.min(ttl_ms);
        let agent = validity.window(issued, deadline(issued, ttl_ms)?);
        let relay = validity.window(issued, deadline(issued, ticket_ttl_ms)?);
        let stage = Stage::Assigned(hmac::sign(key, ticket.expose().as_bytes()));
        let response = Assigned {
            route,
            relay_url: url,
            ttl_ms,
            ticket_ttl_ms,
            expires_at: agent.expires_at()?,
            ticket_expires_at: relay.expires_at()?,
            ticket,
        };
        Ok(Some((
            Self {
                start: now,
                authority: Authority::new(route, Duration::ZERO).map_err(|_| Error::Unavailable)?,
                stage,
                agent,
                relay,
                validity,
                stop: watch::channel(()).0,
            },
            response,
        )))
    }
    pub fn route(&self) -> Route {
        self.authority.route()
    }
    pub fn phase(&self) -> &'static str {
        match self.stage {
            Stage::Assigned(_) => "assigned",
            Stage::Redeemed(_) => "redeemed",
            Stage::Ready => "ready",
        }
    }
    fn bound(&self) -> Validity {
        self.agent.intersect(self.relay)
    }
    pub fn valid(&mut self) -> bool {
        self.bound().live(Instant::now()) && self.authority.check(self.start.elapsed()).is_ok()
    }
    pub fn ready(&mut self) -> bool {
        self.bound().live(Instant::now()) && self.authority.ready(self.start.elapsed())
    }
    pub fn gate(&self) -> Gate {
        Gate {
            until: self.start + self.authority.expires(),
            validity: self.bound(),
            stopped: self.stop.subscribe(),
        }
    }

    pub fn redeem(&mut self, key: &hmac::Key, open: Open) -> Result<Option<Granted>> {
        let Stage::Assigned(tag) = &self.stage else {
            return Ok(None);
        };
        if hmac::verify(key, open.ticket.expose().as_bytes(), tag.as_ref()).is_err() {
            return Ok(None);
        }
        let challenge: Challenge = secret("dn7c1_")?;
        let issued = SystemTime::now();
        let Some(ttl_ms) = self.validity.ttl(Instant::now(), LEASE_MS) else {
            return Ok(None);
        };
        if !self.valid()
            || self
                .authority
                .redeem(open.route, self.start.elapsed())
                .is_err()
        {
            return Ok(None);
        }
        self.relay = self.validity.window(issued, deadline(issued, ttl_ms)?);
        self.stage = Stage::Redeemed(hmac::sign(key, challenge.expose().as_bytes()));
        Ok(Some(Granted {
            route: open.route,
            challenge,
            ttl_ms,
        }))
    }

    pub fn confirm(&mut self, key: &hmac::Key, proof: Proof) -> bool {
        let Stage::Redeemed(tag) = &self.stage else {
            return false;
        };
        if hmac::verify(key, proof.challenge.expose().as_bytes(), tag.as_ref()).is_err()
            || !self.valid()
            || self
                .authority
                .confirm(proof.route, self.start.elapsed())
                .is_err()
        {
            return false;
        }
        self.stage = Stage::Ready;
        true
    }

    pub fn extend(&mut self, request: Renew, agent: bool) -> Result<Option<Renewed>> {
        if !self.ready() {
            return Ok(None);
        }
        let issued = SystemTime::now();
        let Some(ttl_ms) = self.validity.ttl(Instant::now(), LEASE_MS) else {
            return Ok(None);
        };
        let elapsed = self.start.elapsed();
        let (updated, range) = if agent {
            (self.authority.refresh(request, elapsed), &mut self.agent)
        } else {
            (self.authority.renew(request, elapsed), &mut self.relay)
        };
        let Ok(mut reply) = updated else {
            return Ok(None);
        };
        *range = self.validity.window(issued, deadline(issued, ttl_ms)?);
        reply.ttl_ms = ttl_ms;
        Ok(Some(reply))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (hmac::Key, Grant, Open) {
        let validity = Validity::seconds(0, 4_102_444_800).unwrap();
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).unwrap();
        let route = super::super::fixture();
        let (grant, reply) = Grant::issue(
            &key,
            route,
            "wss://127.0.0.1:17446/agent/v1/standby".into(),
            validity,
        )
        .unwrap()
        .unwrap();
        (
            key,
            grant,
            Open {
                route,
                ticket: reply.ticket,
            },
        )
    }

    #[test]
    fn fractionally_issued_grants_end_before_the_control_deadline() {
        let end = UNIX_EPOCH + Duration::from_secs(10);
        let issued = end - Duration::from_micros(9_123_500);
        let whole = NonZeroU32::new(9_123).unwrap();
        assert_eq!(
            deadline(issued, whole).unwrap(),
            end - Duration::from_millis(1)
        );
    }

    #[test]
    fn ticket_checks_independent_absolute_and_monotonic_bounds() {
        for bound in 0..3 {
            let (key, mut grant, open) = fixture();
            match bound {
                0 => grant.start -= Duration::from_secs(10),
                1 => grant.relay = grant.relay.window(UNIX_EPOCH, SystemTime::now()),
                _ => {
                    grant.agent = grant.agent.window(
                        SystemTime::now() + Duration::from_secs(2),
                        SystemTime::now() + Duration::from_secs(10),
                    )
                }
            }
            assert!(grant.redeem(&key, open).unwrap().is_none());
        }
    }

    #[test]
    fn a_delayed_challenge_does_not_prove_readiness_or_extend_the_agent_lease() {
        let (key, mut grant, open) = fixture();
        let granted = grant.redeem(&key, open).unwrap().unwrap();
        grant.start -= Duration::from_secs(10);
        let proof = Proof {
            route: granted.route,
            challenge: granted.challenge,
        };
        assert!(!grant.confirm(&key, proof));
        assert!(!grant.ready());
    }

    #[test]
    fn both_confirmed_legs_must_be_live_even_when_the_other_is_renewing() {
        for agent in [true, false] {
            let (key, mut grant, open) = fixture();
            let granted = grant.redeem(&key, open).unwrap().unwrap();
            let route = granted.route;
            assert!(grant.confirm(
                &key,
                Proof {
                    route,
                    challenge: granted.challenge
                }
            ));
            let renew = Renew {
                route,
                sequence: dn7_protocol::types::SequenceNumber::new(1),
            };
            let opposite = if agent {
                &mut grant.relay
            } else {
                &mut grant.agent
            };
            *opposite = opposite.window(UNIX_EPOCH, SystemTime::now());
            assert!(grant.extend(renew, agent).unwrap().is_none());
            assert!(!grant.ready());
        }
    }
}
