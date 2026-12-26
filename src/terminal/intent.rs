//! A live authorization is never deserialized from storage. Core owns state
//! transitions and correlation. The Server owns clocks, bindings and custody.

use super::policy::Binding;
use crate::error::{Error, Result};
use crate::transport::{Admission, Gate, Validity};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dn7_protocol::{
    types::{RelayId, SequenceNumber, SessionId, SessionLeaseId, TerminalSize, UtcTimestamp},
    v1::{
        Purpose, Reason,
        control::{Accepted, HostKeyPolicy, Progress, Redeem, Renew, Renewed, Revoked, Target},
        exchange::Issuance,
        http::{self, CreateSession, Issued},
        session::{SessionState, SessionTimeout},
    },
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Transaction, params};
use std::{
    num::NonZeroU32,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use uuid::Uuid;

const TICKET: Duration = Duration::from_secs(30);
const SETUP: Duration = Duration::from_secs(20);
const CLEANUP: Duration = Duration::from_secs(5);
const LEASE: Duration = Duration::from_secs(60);

struct Pending {
    digest: hmac::Tag,
    until: Instant,
}

struct Lease {
    id: SessionLeaseId,
    until: Instant,
    phase_end: Instant,
    renew_seq: SequenceNumber,
    stop: Option<watch::Sender<()>>,
}

enum Access {
    Pending(Pending),
    Active(Lease),
}

pub(super) struct Live {
    core: Issuance,
    validity: Validity,
    id: SessionId,
    relay: RelayId,
    binding: Binding,
    terminal: TerminalSize,
    generation: SequenceNumber,
    last_progress: Option<SequenceNumber>,
    access: Access,
}

fn issue(
    key: &hmac::Key,
    id: SessionId,
    url: String,
    validity: Validity,
    now: Instant,
) -> Result<(Issued, Pending)> {
    let mut token = [0; 32];
    SystemRandom::new()
        .fill(&mut token)
        .map_err(|_| Error::Unavailable)?;
    let text = URL_SAFE_NO_PAD.encode(token);
    let digest = hmac::sign(key, text.as_bytes());
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .checked_add(TICKET)
        .ok_or(Error::Unavailable)?;
    let expires_at = UtcTimestamp::from_unix_millis(
        i64::try_from(expiry.as_millis())
            .map_err(|_| Error::Unavailable)?
            .min(validity.expires_at()?.unix_millis()),
    )
    .map_err(|_| Error::Unavailable)?;
    let issued = Issued {
        session_id: id,
        relay_url: url,
        expires_at,
        ticket: text.parse().map_err(|_| Error::Unavailable)?,
    };
    http::encode_issued(&issued).map_err(|_| Error::Unavailable)?;
    Ok((
        issued,
        Pending {
            digest,
            until: (now + TICKET).min(validity.deadline()),
        },
    ))
}

impl Live {
    pub fn new(
        key: &hmac::Key,
        relay: RelayId,
        request: CreateSession,
        target: Binding,
        validity: Validity,
        url: String,
        now: Instant,
    ) -> Result<(Self, Issued)> {
        let id = SessionId::try_from(Uuid::new_v4()).map_err(|_| Error::Unavailable)?;
        let (issued, ticket) = issue(key, id, url, validity, now)?;
        let terminal = request.terminal;
        Ok((
            Self {
                id,
                relay,
                terminal,
                binding: target,
                validity,
                core: Issuance::new(request, id, relay),
                generation: SequenceNumber::new(1),
                last_progress: None,
                access: Access::Pending(ticket),
            },
            issued,
        ))
    }

    pub fn replace(
        &mut self,
        key: &hmac::Key,
        request: &CreateSession,
        expected: SequenceNumber,
        admission: &Admission,
        url: String,
        now: Instant,
    ) -> Result<Issued> {
        if expected.get() != 1
            || !matches!(&self.access,Access::Pending(ticket) if ticket.until>now)
        {
            return Err(Error::OperationConflict);
        }
        if !admission.allows() {
            return Err(Error::RelayUnavailable);
        }
        let (issued, ticket) = issue(key, self.id, url, self.validity, now)?;
        self.generation = self
            .core
            .replace_ticket(request, expected)
            .map_err(|_| Error::OperationConflict)?;
        self.access = Access::Pending(ticket);
        Ok(issued)
    }

    pub fn redeem(&mut self, key: &hmac::Key, redeem: &Redeem, now: Instant) -> Option<Accepted> {
        let Access::Pending(pending) = &self.access else {
            return None;
        };
        if pending.until <= now
            || hmac::verify(
                key,
                redeem.ticket.expose_secret().as_bytes(),
                pending.digest.as_ref(),
            )
            .is_err()
        {
            return None;
        }
        let ttl = self
            .validity
            .ttl(now, NonZeroU32::new(LEASE.as_millis() as u32)?)?;
        let id = SessionLeaseId::try_from(Uuid::new_v4()).ok()?;
        self.core
            .redeem(redeem, self.generation, self.relay, id)
            .ok()?;
        self.access = Access::Active(Lease {
            id,
            until: now + Duration::from_millis(u64::from(ttl.get())),
            phase_end: now + SETUP,
            renew_seq: SequenceNumber::new(0),
            stop: Some(watch::channel(()).0),
        });
        let target = &self.binding;
        Some(Accepted {
            session_id: self.id,
            device_id: target.device_id,
            identity_id: target.identity_id,
            purpose: Purpose::Terminal,
            terminal: self.terminal,
            target: Target::PublicSsh {
                host: target.host.clone(),
                port: target.port,
            },
            config_version: SequenceNumber::new(target.device_version as u64),
            host_key_policy: HostKeyPolicy::Pinned {
                algorithm: target.algorithm.clone(),
                fingerprint: target.fingerprint.clone(),
            },
            session_lease_id: id,
            lease_ttl_ms: ttl,
            budget_ref: target.budget_ref.clone(),
        })
    }

    pub fn progress(&mut self, report: &Progress, now: Instant) -> bool {
        let before = self.core.session().state();
        if self.core.report(self.relay, report).is_err() {
            return false;
        }
        self.last_progress = Some(report.seq);
        if before != SessionState::Closing
            && report.state == SessionState::Closing
            && let Access::Active(lease) = &mut self.access
        {
            lease.phase_end = now + CLEANUP;
        }
        true
    }

    pub fn renew(&mut self, request: &Renew, now: Instant) -> Option<Renewed> {
        let Access::Active(lease) = &mut self.access else {
            return None;
        };
        let seq = request.renew_seq;
        if lease.stop.is_none()
            || lease.until <= now
            || !self.core.session().can_renew()
            || request.session_id != self.id
            || request.session_lease_id != lease.id
            || seq.get() == 0
            || seq < lease.renew_seq
        {
            return None;
        }
        let ttl = self
            .validity
            .ttl(now, NonZeroU32::new(LEASE.as_millis() as u32)?)?;
        if seq != lease.renew_seq {
            lease.until = now + Duration::from_millis(u64::from(ttl.get()));
            lease.renew_seq = seq;
        }
        // A duplicate receives only the remainder of the original lease.
        let remaining = lease.until.checked_duration_since(now)?.as_millis();
        if remaining > LEASE.as_millis() {
            return None;
        }
        Some(Renewed {
            session_id: self.id,
            session_lease_id: lease.id,
            renew_seq: seq,
            lease_ttl_ms: NonZeroU32::new(u32::try_from(remaining).ok()?)?.min(ttl),
        })
    }

    fn revoke(&mut self, reason: Reason) -> Option<Revoked> {
        let Access::Active(lease) = &mut self.access else {
            return None;
        };
        lease.stop.take()?;
        Some(Revoked {
            session_id: self.id,
            session_lease_id: lease.id,
            reason,
        })
    }

    pub fn gate(&self) -> Option<Gate> {
        let Access::Active(lease) = &self.access else {
            return None;
        };
        let until = match self.core.session().state() {
            SessionState::Attaching | SessionState::Connecting => lease.until.min(lease.phase_end),
            SessionState::Ready => lease.until,
            _ => return None,
        };
        Some(Gate {
            stopped: lease.stop.as_ref()?.subscribe(),
            until: until.min(self.validity.deadline()),
            validity: self.validity,
        })
    }

    /// Keep only a session that reached Ready before the drain. A renewal
    /// during the drain may consume only this original remaining lifetime.
    pub fn drain(&mut self, cutoff: Validity, fence: bool) -> bool {
        let Access::Active(lease) = &mut self.access else {
            return false;
        };
        // A normal close already forbids renewals. Preserve its cleanup ACKs.
        if !matches!(
            self.core.session().state(),
            SessionState::Ready | SessionState::Closing
        ) || lease.stop.is_none()
        {
            return false;
        }
        if fence {
            // Reject even an earlier positive reply waiting to be written.
            lease.stop = Some(watch::channel(()).0);
        }
        self.validity = self.validity.intersect(cutoff).cap(lease.until);
        lease.until = self.validity.deadline();
        self.validity.live(Instant::now())
    }

    pub fn revoked(&self) -> bool {
        matches!(&self.access,Access::Active(lease) if lease.stop.is_none())
    }

    pub fn cancel(&mut self, now: Instant) -> Option<Revoked> {
        let previous = self.core.session().state();
        self.core.cancel();
        if previous == SessionState::Ready
            && let Access::Active(lease) = &mut self.access
        {
            lease.phase_end = now + CLEANUP;
        }
        self.revoke(Reason::Revoked)
    }

    pub fn expired(&self, now: Instant) -> Option<SessionTimeout> {
        use SessionState::*;
        let (deadline, cause) = match &self.access {
            Access::Pending(ticket) => (ticket.until, SessionTimeout::Ticket),
            Access::Active(lease) => match self.core.session().state() {
                Attaching | Connecting if lease.phase_end < lease.until => {
                    (lease.phase_end, SessionTimeout::Establishment)
                }
                Closing if lease.phase_end < lease.until => {
                    (lease.phase_end, SessionTimeout::Cleanup)
                }
                _ => (lease.until, SessionTimeout::Lease),
            },
        };
        (deadline <= now).then_some(cause)
    }

    pub fn timeout(&mut self, reason: SessionTimeout) -> Option<Revoked> {
        self.core.timeout(reason);
        self.revoke(Reason::Timeout)
    }

    /// Journal the latest status. Only a matching final progress report
    /// receives an idempotent acknowledgement after live state is released.
    pub fn persist(&mut self, tx: &Transaction<'_>, wall: i64, receipt: bool) -> Result<bool> {
        let state = self.core.session().state();
        let value = serde_json::to_value(state).map_err(|_| Error::Unavailable)?;
        let phase = value.as_str().ok_or(Error::Unavailable)?;
        let lease = match &self.access {
            Access::Active(lease) => Some(lease.id.to_string()),
            Access::Pending(_) => None,
        };
        let completed = self.core.take_cleanup();
        let last = self
            .last_progress
            .filter(|_| !completed || receipt)
            .map(|n| n.get().to_string());
        if tx.execute(
            "UPDATE terminal_intents SET generation=?, phase=?, lease_id=?, last_seq=?, completed_at=?
                WHERE session_id=? AND completed_at IS NULL",
            params![self.generation.get() as i64,phase,lease,last,completed.then_some(wall),self.id.to_string()]
        )? != 1 {return Err(Error::Unavailable);}
        Ok(completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dn7_protocol::types::AccountId;
    use serde_json::json;

    fn start(now: Instant) -> (Live, Issued, hmac::Key) {
        let request = http::decode_request(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/",
            env!("DN7_VERIFIED_CORE"),
            "/contracts/v1/fixtures/valid/request/create.json"
        )))
        .unwrap();
        let account = AccountId::try_from(Uuid::new_v4()).unwrap();
        let binding: Binding = serde_json::from_value(json!({
            "owner_id":account,"device_id":request.device_id,"device_version":1,
            "identity_id":request.identity_id,"identity_version":1,
            "host":"example.invalid","port":22,"username":"dev","kind":"private_key",
            "algorithm":"ssh-ed25519","fingerprint":"SHA256:TEST_ONLY","budget_ref":"test"
        }))
        .unwrap();
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).unwrap();
        let (live, issued) = Live::new(
            &key,
            RelayId::try_from(Uuid::new_v4()).unwrap(),
            request,
            binding,
            Validity::seconds(0, 4_102_444_800).unwrap(),
            "wss://127.0.0.1:17443/ws/v1/terminal".into(),
            now,
        )
        .unwrap();
        (live, issued, key)
    }

    fn grant(now: Instant) -> (Live, Accepted) {
        let (mut live, issued, key) = start(now);
        let request = Redeem {
            session_id: issued.session_id,
            ticket: issued.ticket,
        };
        let accepted = live.redeem(&key, &request, now).unwrap();
        (live, accepted)
    }

    fn progress(accepted: &Accepted, state: SessionState, seq: u64) -> Progress {
        Progress {
            session_id: accepted.session_id,
            session_lease_id: accepted.session_lease_id,
            seq: SequenceNumber::new(seq),
            state,
        }
    }

    #[test]
    fn cancellation_invalidates_a_queued_terminal_acceptance() {
        let now = Instant::now();
        let (mut live, _) = grant(now);
        let gate = live.gate().unwrap();
        assert_eq!(gate.until, now + SETUP);
        assert!(!gate.stopped.has_changed().unwrap());
        assert!(live.cancel(now).is_some());
        assert!(gate.stopped.has_changed().is_err());
        assert!(live.gate().is_none());
    }

    #[test]
    fn absolute_expirations_win_over_late_replies() {
        let now = Instant::now();
        let (mut pending, issued, key) = start(now);
        assert_eq!(pending.expired(now + TICKET), Some(SessionTimeout::Ticket));
        let redeem = Redeem {
            session_id: issued.session_id,
            ticket: issued.ticket,
        };
        assert!(pending.redeem(&key, &redeem, now + TICKET).is_none());
        let (mut setup, approved) = grant(now);
        assert!(setup.progress(&progress(&approved, SessionState::Connecting, 1), now));
        assert_eq!(
            setup.expired(now + SETUP),
            Some(SessionTimeout::Establishment)
        );
        let revoke = setup.timeout(SessionTimeout::Establishment).unwrap();
        assert_eq!(revoke.session_lease_id, approved.session_lease_id);
        assert_eq!(revoke.reason, Reason::Timeout);
        assert!(setup.cancel(now + SETUP).is_none());
        assert!(!setup.progress(&progress(&approved, SessionState::Ready, 2), now + SETUP));
        assert_eq!(setup.core.session().state(), SessionState::Failed);
    }

    #[test]
    fn drain_sample_refresh_only_retires_an_existing_guard_when_the_cutoff_moves_earlier() {
        use crate::{
            capacity::{Admission, Decision, now_ms},
            node::Window,
        };
        let start = Instant::now();
        let wall = now_ms().unwrap() - 1000;
        let (mut live, grant) = grant(start);
        assert!(live.progress(&progress(&grant, SessionState::Connecting, 1), start));
        assert!(live.progress(&progress(&grant, SessionState::Ready, 2), start));
        let relay_id = RelayId::try_from(Uuid::new_v4()).unwrap();
        let mut previous = Window::Unmanaged;
        let mut observe = |live: &mut Live, revision, deadline_ms, remaining| {
            let decision = Decision {
                relay_id,
                revision,
                admission: Admission::Drain { deadline_ms },
                valid_until_ms: remaining,
            };
            previous = previous.next(Some(decision), wall, start).unwrap();
            let Window::Draining { cutoff, fence, .. } = previous else {
                panic!("drain not enforced")
            };
            assert!(live.drain(cutoff, fence));
        };
        observe(&mut live, 3, wall + 30000, wall + 30000);
        let queued = live.gate().unwrap();
        // Monotonic rounding on a newer healthy sample is not a policy change.
        observe(&mut live, 4, wall + 30000, wall + 29999);
        assert!(!queued.stopped.has_changed().unwrap());
        observe(&mut live, 5, wall + 9000, wall + 9000);
        assert!(queued.stopped.has_changed().is_err());
        assert!(live.gate().unwrap().until <= start + Duration::from_secs(9));
    }

    #[test]
    fn drain_rejects_a_delayed_reply_and_never_extends_the_original_lease() {
        let now = Instant::now();
        let (mut live, grant) = grant(now);
        let cutoff = Validity::seconds(0, 4_102_444_800).unwrap();
        assert!(!live.drain(cutoff, true));
        assert!(live.progress(&progress(&grant, SessionState::Connecting, 1), now));
        assert!(live.progress(&progress(&grant, SessionState::Ready, 2), now));
        let stale = live.gate().unwrap();
        assert!(live.drain(cutoff, true));
        assert!(stale.stopped.has_changed().is_err());
        let renew = Renew {
            session_id: grant.session_id,
            session_lease_id: grant.session_lease_id,
            renew_seq: SequenceNumber::new(1),
        };
        let reply = live.renew(&renew, now + Duration::from_secs(57)).unwrap();
        assert_eq!(reply.lease_ttl_ms.get(), 3000);
        assert_eq!(live.gate().unwrap().until, now + LEASE);
        assert!(live.renew(&renew, now + LEASE).is_none());
    }

    #[test]
    fn duplicate_renewal_and_close_cannot_buy_time() {
        let now = Instant::now();
        let (mut live, grant) = grant(now);
        for (i, state) in [SessionState::Connecting, SessionState::Ready]
            .into_iter()
            .enumerate()
        {
            assert!(live.progress(&progress(&grant, state, i as u64 + 1), now));
        }
        let renew = Renew {
            session_id: grant.session_id,
            session_lease_id: grant.session_lease_id,
            renew_seq: SequenceNumber::new(1),
        };
        assert_eq!(
            live.renew(&renew, now + Duration::from_secs(20))
                .unwrap()
                .lease_ttl_ms
                .get(),
            60000
        );
        assert_eq!(
            live.renew(&renew, now + Duration::from_secs(23))
                .unwrap()
                .lease_ttl_ms
                .get(),
            57000
        );
        assert_eq!(
            live.expired(now + Duration::from_secs(80)),
            Some(SessionTimeout::Lease)
        );
        assert!(live.renew(&renew, now + Duration::from_secs(80)).is_none());

        let closed_at = now + Duration::from_secs(40);
        let closing = progress(&grant, SessionState::Closing, 3);
        assert!(live.progress(&closing, closed_at));
        assert!(live.progress(&closing, closed_at + Duration::from_secs(4)));
        assert_eq!(
            live.expired(closed_at + CLEANUP),
            Some(SessionTimeout::Cleanup)
        );
        live.timeout(SessionTimeout::Cleanup);
        assert_eq!(live.core.session().state(), SessionState::Closed);
    }
}
