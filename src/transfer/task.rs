//! Process-scoped ticket and lease. A pending task can be redeemed once on
//! its issuing control channel. Every interruption invalidates queued grants,
//! positive commit acknowledgments and renewal results.
use super::policy::Approval;
use crate::error::{Error, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dn7_protocol::{
    transfer::v1::{
        self, AuthorityLease, Create, Grant, Interruption, Issued, Lease, Machine, Operation,
        Outcome, Redeem, Renew, Renewed, Report, Status,
    },
    types::{ByteCount, RequestId, SequenceNumber, UtcTimestamp},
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
use uuid::Uuid;

const TICKET: Duration = Duration::from_secs(30);
const LEASE: NonZeroU32 = NonZeroU32::new(60_000).unwrap();

struct Pending {
    verifier: hmac::Tag,
    deadline: Instant,
    issued: i64,
    expires: i64,
}
impl Pending {
    fn valid(&self, now: Instant) -> bool {
        now < self.deadline && utc().is_ok_and(|at| self.issued <= at && at < self.expires)
    }
}
enum Access {
    Pending(Pending),
    Redeemed(AuthorityLease),
}

use crate::transport::{Gate, Validity};

pub(super) struct Task {
    pub grant: Grant,
    validity: Validity,
    state: Machine,
    access: Access,
    stop: watch::Sender<()>,
}
fn utc() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .ok_or(Error::Unavailable)
}

impl Task {
    pub fn issue(
        key: &hmac::Key,
        permission: &Approval,
        request: &Create,
        origin: &str,
        validity: Validity,
        now: Instant,
    ) -> Result<(Self, Issued)> {
        let target = &permission.target;
        let max_bytes = match request.operation {
            Operation::Download => permission.max_bytes,
            Operation::List => ByteCount::new(0),
            Operation::Upload => request
                .upload_bytes
                .filter(|n| *n <= permission.max_bytes)
                .ok_or(Error::TransferDenied)?,
        };
        let transfer_id = Uuid::new_v4()
            .to_string()
            .parse()
            .map_err(|_| Error::Unavailable)?;
        let grant = Grant {
            transfer_id,
            lease_id: Uuid::new_v4()
                .to_string()
                .parse()
                .map_err(|_| Error::Unavailable)?,
            lease_ttl_ms: LEASE,
            device_id: target.device_id,
            device_version: SequenceNumber::new(target.device_version as u64),
            identity_id: target.identity_id,
            identity_version: SequenceNumber::new(target.identity_version as u64),
            root_ref: permission.root_ref.clone(),
            operation: request.operation,
            path: request.path.clone(),
            max_bytes,
            budget_ref: target.budget_ref.clone(),
        };
        let state = Machine::new(grant.clone()).map_err(|_| Error::Unavailable)?;
        let mut nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Unavailable)?;
        let text = format!("dn7f1_{}", URL_SAFE_NO_PAD.encode(nonce));
        let issued = utc()?;
        let expires = issued
            .checked_add(TICKET.as_millis() as i64)
            .ok_or(Error::Unavailable)?
            .min(validity.expires_at()?.unix_millis());
        if expires <= issued || !validity.live(now) {
            return Err(Error::RelayUnavailable);
        }
        let pending = Pending {
            verifier: hmac::sign(key, text.as_bytes()),
            deadline: (now + TICKET).min(validity.deadline),
            issued,
            expires,
        };
        let response = Issued {
            transfer_id,
            operation: request.operation,
            relay_url: format!("{origin}{}", request.operation.route(transfer_id)),
            ticket: text.parse().map_err(|_| Error::Unavailable)?,
            expires_at: UtcTimestamp::from_unix_millis(expires).map_err(|_| Error::Unavailable)?,
        };
        v1::encode(&response).map_err(|_| Error::Unavailable)?;
        Ok((
            Self {
                grant,
                validity,
                state,
                access: Access::Pending(pending),
                stop: watch::channel(()).0,
            },
            response,
        ))
    }

    pub fn status(&self) -> Status {
        self.state.status()
    }

    pub fn expired(&mut self, base: Instant, now: Instant) -> bool {
        if !self.validity.live(now) {
            return true;
        }
        match &mut self.access {
            Access::Pending(pending) => !pending.valid(now),
            Access::Redeemed(lease) => lease.check(now.duration_since(base)).is_err(),
        }
    }

    pub fn redeem(
        &mut self,
        key: &hmac::Key,
        request: Redeem,
        base: Instant,
        now: Instant,
    ) -> Option<Grant> {
        let Access::Pending(pending) = &self.access else {
            return None;
        };
        if request.transfer_id != self.grant.transfer_id
            || request.operation != self.grant.operation
            || hmac::verify(
                key,
                request.ticket.expose().as_bytes(),
                pending.verifier.as_ref(),
            )
            .is_err()
            || !pending.valid(now)
        {
            return None;
        }
        self.grant.lease_ttl_ms = self.validity.ttl(now, LEASE)?;
        let lease = AuthorityLease::new(&self.grant, now.duration_since(base)).ok()?;
        self.access = Access::Redeemed(lease);
        Some(self.grant.clone())
    }
    pub fn renew(
        &mut self,
        id: RequestId,
        request: Renew,
        base: Instant,
        now: Instant,
    ) -> Option<Renewed> {
        let Access::Redeemed(lease) = &mut self.access else {
            return None;
        };
        let limit = self.validity.ttl(now, LEASE)?;
        let mut reply = lease
            .renew(id, request, now.duration_since(base), limit)
            .ok()?;
        // Core may return a previously issued TTL on a duplicate. A later
        // operator drain is a stricter ceiling for that reply as well.
        reply.lease_ttl_ms = reply.lease_ttl_ms.min(limit);
        Some(reply)
    }
    pub fn record(&mut self, report: Report, base: Instant, now: Instant) -> Option<Outcome> {
        let Access::Redeemed(lease) = &mut self.access else {
            return None;
        };
        if !self.validity.live(now) {
            return None;
        }
        lease.check(now.duration_since(base)).ok()?;
        self.state.record(report).ok()
    }
    pub fn drain(&mut self, base: Instant, cutoff: Validity, fence: bool) -> bool {
        let Access::Redeemed(lease) = &self.access else {
            return false;
        };
        if fence {
            self.stop = watch::channel(()).0;
        }
        self.validity = self.validity.intersect(cutoff);
        self.validity.deadline = self.validity.deadline.min(base + lease.expires());
        self.validity.live(Instant::now())
    }
    pub fn interrupt(mut self, why: Interruption) -> (Status, Option<Lease>) {
        let event = match self.access {
            Access::Pending(_) => None,
            Access::Redeemed(mut lease) => {
                lease.stop();
                Some(Lease {
                    transfer_id: self.grant.transfer_id,
                    lease_id: self.grant.lease_id,
                })
            }
        };
        (self.state.interrupt(why), event)
    }
    pub fn gate(&self, base: Instant) -> Result<Gate> {
        let Access::Redeemed(lease) = &self.access else {
            return Err(Error::Unavailable);
        };
        Ok(Gate {
            stopped: self.stop.subscribe(),
            until: (base + lease.expires()).min(self.validity.deadline),
            validity: self.validity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assignment::Binding;
    use dn7_protocol::transfer::v1::{Phase, Ticket};
    use std::num::NonZeroU16;

    fn issued(base: Instant) -> (hmac::Key, Task, Redeem) {
        let target = Binding {
            owner_id: Uuid::new_v4().try_into().unwrap(),
            device_id: Uuid::new_v4().try_into().unwrap(),
            identity_id: Uuid::new_v4().try_into().unwrap(),
            device_version: 1,
            identity_version: 1,
            host: "test.invalid".into(),
            port: NonZeroU16::new(22).unwrap(),
            username: "owner".into(),
            kind: "private_key".into(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: "test".into(),
            require_owner_confirmation: false,
            budget_ref: "owner".into(),
        };
        let request = Create {
            device_id: target.device_id,
            identity_id: target.identity_id,
            operation: Operation::Download,
            path: "report".parse().unwrap(),
            upload_bytes: None,
        };
        let permission = Approval {
            target,
            root_ref: "root".into(),
            operations: vec![Operation::Download],
            max_bytes: ByteCount::new(512),
        };
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).unwrap();
        let (task, issued) = Task::issue(
            &key,
            &permission,
            &request,
            "https://127.0.0.1:17445",
            Validity::seconds(0, 4_102_444_800).unwrap(),
            base,
        )
        .unwrap();
        let request = Redeem {
            transfer_id: issued.transfer_id,
            operation: issued.operation,
            ticket: issued.ticket,
        };
        (key, task, request)
    }

    #[test]
    fn a_ticket_ends_on_either_clock_and_cannot_move_between_tasks() {
        let base = Instant::now();
        let (key, mut task, request) = issued(base);
        let fake: Ticket = format!("dn7f1_{}", URL_SAFE_NO_PAD.encode([7u8; 32]))
            .parse()
            .unwrap();
        assert!(
            task.redeem(
                &key,
                Redeem {
                    ticket: fake,
                    ..request
                },
                base,
                base
            )
            .is_none()
        );
        assert!(!task.expired(base, base + TICKET - Duration::from_nanos(1)));
        assert!(task.expired(base, base + TICKET));
        assert!(task.redeem(&key, request, base, base + TICKET).is_none());

        let (key, mut task, request) = issued(base);
        let Access::Pending(pending) = &mut task.access else {
            unreachable!()
        };
        pending.expires = utc().unwrap();
        assert!(task.expired(base, base));
        assert!(task.redeem(&key, request, base, base).is_none());
        let (key, mut task, request) = issued(base);
        let Access::Pending(pending) = &mut task.access else {
            unreachable!()
        };
        pending.issued = utc().unwrap() + 10000;
        assert!(task.redeem(&key, request, base, base).is_none());
    }

    #[test]
    fn a_later_drain_deadline_cannot_extend_a_file_lease_or_reuse_its_previous_gate() {
        let base = Instant::now();
        let (key, mut task, request) = issued(base);
        let grant = task.redeem(&key, request, base, base).unwrap();
        let stale = task.gate(base).unwrap();
        let cutoff = Validity::seconds(0, 4_102_444_800).unwrap();
        assert!(task.drain(base, cutoff, true));
        assert!(stale.stopped.has_changed().is_err());
        let renewal = Renew {
            transfer_id: grant.transfer_id,
            lease_id: grant.lease_id,
            renewal_sequence: SequenceNumber::new(1),
        };
        let reply = task
            .renew(
                Uuid::new_v4().try_into().unwrap(),
                renewal,
                base,
                base + Duration::from_secs(53),
            )
            .unwrap();
        assert_eq!(reply.lease_ttl_ms.get(), 7000);
        assert_eq!(task.gate(base).unwrap().until, stale.until);
        assert!(task.expired(base, stale.until));
    }

    #[test]
    fn delayed_reply_is_invalidated_by_interrupt_and_expiry_cannot_be_extended() {
        let base = Instant::now();
        let (key, mut task, request) = issued(base);
        let grant = task.redeem(&key, request, base, base).unwrap();
        let gate = task.gate(base).unwrap();
        assert!(!gate.stopped.has_changed().unwrap());
        assert_eq!(gate.until, base + Duration::from_secs(60));
        assert!(!task.expired(base, gate.until - Duration::from_nanos(1)));
        assert!(task.expired(base, gate.until));
        let renewal = Renew {
            transfer_id: grant.transfer_id,
            lease_id: grant.lease_id,
            renewal_sequence: SequenceNumber::new(1),
        };
        assert!(
            task.renew(
                Uuid::new_v4().try_into().unwrap(),
                renewal,
                base,
                gate.until
            )
            .is_none()
        );
        assert!(
            task.record(
                Report {
                    transfer_id: grant.transfer_id,
                    lease_id: grant.lease_id,
                    phase: Phase::Streaming,
                    sequence: SequenceNumber::new(1),
                    confirmed_bytes: ByteCount::new(0),
                    cleanup_pending: false,
                },
                base,
                gate.until
            )
            .is_none()
        );
        let (status, event) = task.interrupt(Interruption::Lost);
        assert!(gate.stopped.has_changed().is_err());
        assert_eq!(status.phase, Phase::Failed);
        assert_eq!(event.unwrap().lease_id, grant.lease_id);
    }
}
