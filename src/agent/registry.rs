//! Live enrollment and control handles run on the SQLite owner thread.
//! Peer events are published only after a successful durable commit.
mod pairing;

use super::{
    fresh,
    policy::{Peer, Policy, Role, Validity},
    storage,
};
use crate::error::{Error, Result};
use dn7_protocol::{
    agent::v1::{
        AgentId, Binding, Body, Control, Failure, FailureCode, Heartbeat, Metrics, Presence,
        Register, Registered,
    },
    types::RequestId,
};
use rusqlite::Transaction;
use serde::Serialize;
use std::{collections::HashMap, num::NonZeroU32, time::Instant};
use tokio::sync::oneshot;

const INTERVAL: NonZeroU32 = NonZeroU32::new(30_000).unwrap();

pub(super) struct Opened {
    pub(super) reply: Body,
    pub(super) event: Option<oneshot::Receiver<Body>>,
}

struct Live {
    validity: Validity,
    control: Control,
    presence: Presence,
    // Absolute upper bound for a queued standby response. Agent V1 expires
    // after exactly three missed heartbeats, independently of standby traffic.
    last_heartbeat: Instant,
    reports: bool,
    metrics: Option<Metrics>,
    event: oneshot::Sender<Body>,
}

impl Live {
    fn online(&mut self, origin: Instant, now: Instant) -> bool {
        !self.event.is_closed()
            && self.validity.live(now)
            && self
                .presence
                .is_online(now.saturating_duration_since(origin))
    }
}

#[derive(Serialize)]
pub(super) struct Device {
    #[serde(flatten)]
    binding: Binding,
    device_name: String,
    pub(super) online: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: Option<Metrics>,
}

pub(crate) struct Registry {
    pub(crate) monitor: super::monitor::Clock,
    policy: Policy,
    origin: Instant,
    enrollments: HashMap<RequestId, pairing::Enrollment>,
    live: HashMap<AgentId, Live>,
    events: Vec<(oneshot::Sender<Body>, Body)>,
}

fn failure(code: FailureCode) -> Failure {
    Failure {
        code,
        retry_after_ms: (code == FailureCode::Busy).then_some(NonZeroU32::new(60_000).unwrap()),
    }
}

impl Registry {
    pub(crate) fn new(policy: Policy) -> Self {
        Self {
            monitor: Default::default(),
            policy,
            origin: Instant::now(),
            enrollments: HashMap::new(),
            live: HashMap::new(),
            events: Vec::new(),
        }
    }
    pub(crate) fn control_validity(&self, slot: RequestId) -> Result<Validity> {
        self.policy
            .get(&slot)
            .map(|p| p.control.validity)
            .ok_or(Error::Unavailable)
    }
    pub(crate) fn authorized(
        &mut self,
        tx: &Transaction<'_>,
        slot: RequestId,
        control: Control,
    ) -> Result<bool> {
        let Some(installation) = self.policy.get(&slot).copied() else {
            return Ok(false);
        };
        Ok(self.current(control)
            && storage::authenticated(tx, slot, &installation, control.binding)?)
    }
    pub(crate) fn presence_deadline(&mut self, control: Control) -> Option<Instant> {
        if !self.current(control) {
            return None;
        }
        let live = self.live.get(&control.binding.agent_id)?;
        live.last_heartbeat
            .checked_add(std::time::Duration::from_millis(
                3 * u64::from(INTERVAL.get()),
            ))
    }
    pub(crate) fn current(&mut self, control: Control) -> bool {
        self.live
            .get_mut(&control.binding.agent_id)
            .is_some_and(|live| live.control == control && live.online(self.origin, Instant::now()))
    }
    pub(crate) fn online_count(&mut self) -> usize {
        let now = Instant::now();
        self.live
            .values_mut()
            .map(|live| usize::from(live.online(self.origin, now)))
            .sum()
    }

    pub(crate) fn retire_owner(
        &mut self,
        tx: &Transaction<'_>,
        owner: &str,
        now: i64,
    ) -> Result<()> {
        let account = owner.parse().map_err(|_| Error::Unavailable)?;
        // Every page belongs to the same transaction. The exclusive key
        // still works after its row has just been revoked.
        let mut start = String::new();
        loop {
            let page = storage::devices(tx, owner, &start, false)?;
            for (binding, _) in page.items {
                if !storage::revoke(tx, account, binding, now)? {
                    return Err(Error::Unavailable);
                }
                self.retire(binding);
            }
            let Some(next) = page.next else { break };
            start = next.to_string();
        }
        Ok(())
    }
    // Availability describes the control service. A shorter-lived
    // enrollment credential cannot disable an already bound control.
    pub(crate) fn enabled(&self) -> bool {
        let now = Instant::now();
        self.policy.values().any(|s| s.control.validity.live(now))
    }

    fn pairing_enabled(&self) -> bool {
        let now = Instant::now();
        self.policy.values().any(|s| s.pairing_validity().live(now))
    }

    /// A new start requires an unused installation with both credentials.
    /// Pending confirmations can still complete when no extra slot is free.
    pub(crate) fn pairing_available(&self, tx: &Transaction<'_>) -> Result<bool> {
        let now = Instant::now();
        for (slot, installation) in &self.policy {
            if !self.enrollments.contains_key(slot)
                && installation.pairing_validity().live(now)
                && storage::unused(tx, *slot, installation)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn fence(&mut self) {
        self.events.clear();
        self.live.clear();
        self.enrollments.clear();
    }

    pub(crate) fn committed(&mut self) {
        for (event, body) in self.events.drain(..) {
            let _ = event.send(body);
        }
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.enrollments.retain(|slot, enrollment| {
            self.policy
                .get(slot)
                .is_some_and(|s| s.pairing_validity().live(now))
                && enrollment.active(now)
        });
        self.live.retain(|_, live| live.online(self.origin, now));
    }

    /// Capability belongs to this authenticated incarnation only.
    pub(super) fn reporting(&mut self, binding: Binding) -> Option<bool> {
        let live = self.live.get(&binding.agent_id)?;
        let (control, reports) = (live.control, live.reports);
        (control.binding == binding && self.current(control)).then_some(reports)
    }

    // Reuse the same bounded owner/installation checks as ?online=1.
    // No caller outside Agent can obtain the global set of controls.
    pub(crate) fn owned_online(
        &mut self,
        tx: &Transaction<'_>,
        owner: &str,
    ) -> Result<Vec<Binding>> {
        Ok(storage::online(tx, owner, &self.online_bindings())?
            .items
            .into_iter()
            .map(|(binding, _)| binding)
            .collect())
    }

    pub(super) fn online_bindings(&mut self) -> Vec<Binding> {
        let now = Instant::now();
        self.live
            .values_mut()
            .filter_map(|live| {
                live.online(self.origin, now)
                    .then_some(live.control.binding)
            })
            .collect()
    }

    pub(super) fn device(&mut self, (binding, device_name): (Binding, String)) -> Device {
        let online = self.live.get_mut(&binding.agent_id).and_then(|live| {
            (live.control.binding == binding && live.online(self.origin, Instant::now()))
                .then_some(live)
        });
        Device {
            binding,
            device_name,
            online: online.is_some(),
            metrics: online.and_then(|l| l.metrics),
        }
    }

    fn retire(&mut self, binding: Binding) {
        if let Some(live) = self.live.remove(&binding.agent_id) {
            self.events.push((live.event, Body::Revoked(live.control)));
        }
        for enrollment in self.enrollments.values_mut() {
            enrollment.invalidate(binding);
        }
    }

    pub(super) fn open(&mut self, tx: &Transaction<'_>, peer: Peer, body: Body) -> Result<Opened> {
        let (event, receiver) = oneshot::channel();
        let reply = match (peer.role, body) {
            (Role::Enrollment, Body::PairingStart(start)) => {
                self.begin(tx, peer.slot, start, event)?
            }
            (Role::Control, Body::Register(request)) => {
                self.register(tx, peer.slot, request, event)?
            }
            (Role::Control, _) => Body::ControlError(failure(FailureCode::Denied)),
            (Role::Enrollment, _) => Body::EnrollmentError(failure(FailureCode::Invalid)),
        };
        let active = matches!(reply, Body::Registered(_) | Body::PairingPending(_));
        Ok(Opened {
            reply,
            event: active.then_some(receiver),
        })
    }

    fn register(
        &mut self,
        tx: &Transaction<'_>,
        slot: RequestId,
        request: Register,
        event: oneshot::Sender<Body>,
    ) -> Result<Body> {
        let installation = self.policy.get(&slot).ok_or(Error::Unavailable)?;
        if !storage::authenticated(tx, slot, installation, request.binding)?
            || !installation.control.validity.live(Instant::now())
        {
            return Ok(Body::ControlError(failure(FailureCode::Denied)));
        }
        let control = Control {
            binding: request.binding,
            boot_id: request.boot_id,
            control_id: fresh()?,
        };
        let reply = Registered {
            control,
            heartbeat_ms: INTERVAL,
        };
        let observed = Instant::now();
        let presence = Presence::start(
            request.binding,
            &request,
            reply,
            observed.duration_since(self.origin),
        )
        .map_err(|_| Error::Unavailable)?;
        // Drop the prior socket's sender without falsely reporting revocation.
        self.live.insert(
            request.binding.agent_id,
            Live {
                validity: installation.control.validity,
                last_heartbeat: observed,
                reports: request.supports_metrics,
                control,
                presence,
                metrics: None,
                event,
            },
        );
        Ok(Body::Registered(reply))
    }

    pub(super) fn heartbeat(&mut self, expected: Control, ping: Heartbeat) -> Body {
        let denied = || Body::ControlError(failure(FailureCode::Denied));
        let Some(live) = self.live.get_mut(&expected.binding.agent_id) else {
            return denied();
        };
        if live.control != expected
            || live.event.is_closed()
            || ping.control != expected
            || !live.validity.live(Instant::now())
        {
            return denied();
        }
        let observed = Instant::now();
        match live
            .presence
            .accept(&ping, observed.duration_since(self.origin))
        {
            Ok(received) => {
                live.metrics = ping.metrics;
                live.last_heartbeat = observed;
                Body::Received(received)
            }
            Err(_) => Body::ControlError(failure(FailureCode::Conflict)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn control_is_retired_exactly_at_three_missed_intervals() {
        check_lifetime(120, 90);
    }

    #[test]
    fn active_control_ends_at_the_client_certificate_deadline() {
        check_lifetime(15, 15);
    }

    #[test]
    fn expired_pairing_certificate_does_not_hide_a_valid_authenticated_control() {
        use crate::agent::policy::{Installation, Pin};
        use dn7_protocol::agent::v1::Start;
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::store::test_schema(&db);
        let tx = db.transaction().unwrap();
        let owner = fresh::<dn7_protocol::types::AccountId>().unwrap();
        tx.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,'a@example.invalid','test',1)",[owner.to_string()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let valid = Validity::read(cert.der()).unwrap();
        let expired = valid.cap(Instant::now());
        let slot = fresh().unwrap();
        let unused = fresh().unwrap();
        let pin = |n: u8, validity| Pin {
            validity,
            leaf: [n; 32],
            key: [n + 1; 32],
        };
        let installation = Installation {
            enrollment: pin(1, expired),
            control: pin(3, valid),
        };
        let available = Installation {
            enrollment: pin(5, expired),
            control: pin(7, valid),
        };
        let mut registry = Registry::new(Policy::from([(slot, installation), (unused, available)]));
        let binding = Binding {
            device_id: fresh().unwrap(),
            agent_id: fresh().unwrap(),
        };
        storage::bind(&tx, owner, slot, &installation, binding, "Fixture", 1).unwrap();
        let (enroll, _response) = oneshot::channel();
        let start = Start {
            device_name: "Fixture".into(),
        };
        assert!(matches!(
            registry.begin(&tx, unused, start, enroll).unwrap(),
            Body::EnrollmentError(Failure {
                code: FailureCode::Denied,
                ..
            })
        ));
        assert!(registry.enrollments.is_empty());
        assert!(!registry.pairing_enabled());
        assert!(!registry.pairing_available(&tx).unwrap());
        let (active, _receiver) = oneshot::channel();
        let request = Register {
            binding,
            boot_id: fresh().unwrap(),
            software_version: "0.1.0".into(),
            supports_metrics: false,
        };
        assert!(matches!(
            registry.register(&tx, slot, request, active).unwrap(),
            Body::Registered(_)
        ));
        assert!(registry.device((binding, "Fixture".into())).online);
        assert!(!registry.pairing_available(&tx).unwrap());
        // A fresh installation ID cannot make an already consumed key reusable.
        let recycled = Installation {
            enrollment: pin(1, valid),
            control: pin(9, valid),
        };
        registry.policy.insert(fresh().unwrap(), recycled);
        assert!(registry.pairing_enabled());
        assert!(!registry.pairing_available(&tx).unwrap());
        assert!(
            registry.enabled(),
            "an enabled=false response with online devices is invalid for V1 clients"
        );
    }

    #[test]
    fn a_valid_enrollment_alone_never_enables_agent_control_or_pairing() {
        use crate::agent::policy::{Installation, Pin};
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let valid = Validity::read(cert.der()).unwrap();
        let slot = Installation {
            enrollment: Pin {
                validity: valid,
                leaf: [1; 32],
                key: [2; 32],
            },
            control: Pin {
                validity: valid.cap(Instant::now()),
                leaf: [3; 32],
                key: [4; 32],
            },
        };
        let registry = Registry::new(Policy::from([(fresh().unwrap(), slot)]));
        assert!(!registry.enabled());
        assert!(!registry.pairing_enabled());
    }

    fn check_lifetime(credential_seconds: u64, expected_seconds: u64) {
        let mut registry = Registry::new(Policy::default());
        let binding = Binding {
            device_id: fresh().unwrap(),
            agent_id: fresh().unwrap(),
        };
        let control = Control {
            binding,
            boot_id: fresh().unwrap(),
            control_id: fresh().unwrap(),
        };
        let request = Register {
            binding,
            boot_id: control.boot_id,
            software_version: "0.1.0".into(),
            supports_metrics: true,
        };
        let reply = Registered {
            control,
            heartbeat_ms: INTERVAL,
        };
        let presence = Presence::start(binding, &request, reply, Duration::ZERO).unwrap();
        let (event, mut receiver) = oneshot::channel();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let validity = Validity::read(cert.der())
            .unwrap()
            .cap(registry.origin + Duration::from_secs(credential_seconds));
        registry.live.insert(
            binding.agent_id,
            Live {
                validity,
                last_heartbeat: registry.origin,
                reports: true,
                control,
                presence,
                event,
                metrics: None,
            },
        );
        let end = registry.origin + Duration::from_secs(expected_seconds);
        registry.expire(end - Duration::from_millis(1));
        assert_eq!(registry.live.len(), 1);
        registry.expire(end);
        assert!(registry.live.is_empty());
        assert_eq!(
            receiver.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }
}
