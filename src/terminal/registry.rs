//! The SQLite owner serializes transport generations, authorized requests,
//! durable browser outcomes and lease expiry. No callback may change owners.

use super::{CAPACITY, intent::Live, policy::Policy};
use crate::error::{Error, Result};
use crate::transport::Admission;
use dn7_protocol::{
    ErrorCode, ErrorPayload,
    types::{SequenceNumber, SessionId},
    v1::{
        Correlated, Failure,
        control::{Progress, RelayMessage as Up, Revoked, ServerMessage as Down},
        http::{self, CreateSession, Issued},
        session::SessionState,
    },
};
use ring::{digest, hmac, rand::SystemRandom};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;
use std::{collections::HashMap, time::Instant};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

pub(crate) struct Registry {
    policy: Option<Policy>,
    link: Option<Link>,
    validity: Option<crate::transport::Validity>,
    key: hmac::Key,
    active: HashMap<SessionId, Live>,
    failed: bool,
    outbox: Vec<Revoked>,
}

struct Link {
    epoch: Uuid,
    admission: Admission,
    events: mpsc::Sender<Revoked>,
    _fence: watch::Sender<()>,
}

pub(super) struct Bound {
    pub validity: crate::transport::Validity,
    pub epoch: Uuid,
    pub admission: Admission,
    pub revocations: mpsc::Receiver<Revoked>,
    pub stopped: watch::Receiver<()>,
}

pub(super) fn reject(request_id: dn7_protocol::types::RequestId) -> Down {
    Down::Error(Failure {
        request_id: Some(request_id),
        payload: ErrorPayload::new(ErrorCode::AuthInvalidGrant, false, false),
    })
}

pub(crate) struct Caller {
    pub owner: String,
    pub login: digest::Digest,
}

pub(super) struct Operation {
    pub key: digest::Digest,
    pub request: CreateSession,
}

#[derive(Serialize)]
pub(super) struct Status {
    session_id: SessionId,
    state: SessionState,
    generation: SequenceNumber,
}

#[derive(Serialize)]
pub(super) struct Capability {
    device_id: dn7_protocol::types::DeviceId,
    identity_id: dn7_protocol::types::IdentityId,
    device_version: i64,
    identity_version: i64,
    relay_url: String,
}

impl Registry {
    pub(super) fn new(config: Option<(Policy, crate::transport::Validity)>) -> Result<Self> {
        let (policy, validity) = config.unzip();
        Ok(Self {
            validity,
            policy,
            link: None,
            active: HashMap::new(),
            failed: false,
            outbox: Vec::new(),
            key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .map_err(|_| Error::Unavailable)?,
        })
    }

    pub(crate) fn compatible<'a>(
        &self,
        instance: &str,
        addresses: &[std::net::SocketAddr],
        mut approvals: impl Iterator<Item = &'a crate::assignment::Binding>,
    ) -> bool {
        let Some(policy) = &self.policy else {
            return true;
        };
        instance != policy.instance_id
            && !addresses.contains(&policy.terminal)
            && !addresses.contains(&policy.control)
            && approvals.all(|approval| policy.bindings.iter().all(|b| b.compatible(approval)))
    }

    pub(crate) fn connection_status(&self) -> (bool, Option<&Admission>) {
        let live = self
            .link
            .as_ref()
            .filter(|l| !self.failed && !l.events.is_closed());
        (self.policy.is_some(), live.map(|l| &l.admission))
    }
    pub(crate) fn dormant() -> Result<Self> {
        Self::new(None)
    }

    // Shutdown, replacement and transport loss all use the same conservative
    // fence. A new socket never inherits an existing lease or pending ticket.
    pub(crate) fn reset(&mut self, db: &Connection) -> Result<()> {
        self.fence();
        db.execute(
            "UPDATE terminal_intents SET
            phase=CASE WHEN phase='closing' THEN 'closed' ELSE 'failed' END,
            completed_at=unixepoch(), last_seq=NULL WHERE completed_at IS NULL",
            [],
        )?;
        self.failed = false;
        Ok(())
    }

    pub(crate) fn fence(&mut self) {
        self.link = None;
        self.active.clear();
        self.outbox.clear();
        self.failed = true;
    }

    pub(super) fn connect(&mut self, tx: &Transaction<'_>, admission: Admission) -> Result<Bound> {
        if !self.validity.is_some_and(|v| v.live(Instant::now())) {
            return Err(Error::RelayUnavailable);
        }
        self.reset(tx)?;
        let epoch = Uuid::new_v4();
        let (events, revocations) = mpsc::channel(CAPACITY);
        let (fence, stopped) = watch::channel(());
        self.link = Some(Link {
            epoch,
            admission: admission.clone(),
            events,
            _fence: fence,
        });
        Ok(Bound {
            validity: self.validity.ok_or(Error::Unavailable)?,
            epoch,
            admission,
            revocations,
            stopped,
        })
    }

    pub(super) fn disconnect(&mut self, tx: &Transaction<'_>, epoch: Uuid) -> Result<()> {
        if self.link.as_ref().is_some_and(|l| l.epoch == epoch) {
            self.reset(tx)?;
        }
        Ok(())
    }

    pub(crate) fn needs_maintenance(&self) -> bool {
        self.failed
            || !self.active.is_empty()
            || self.link.as_ref().is_some_and(|l| {
                l.events.is_closed() || !self.validity.is_some_and(|v| v.live(Instant::now()))
            })
    }

    fn save(
        &mut self,
        tx: &Transaction<'_>,
        id: SessionId,
        wall: i64,
        receipt: bool,
    ) -> Result<()> {
        let live = self.active.get_mut(&id).ok_or(Error::Unavailable)?;
        if live.persist(tx, wall, receipt)? {
            self.active.remove(&id);
        }
        Ok(())
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
    pub(crate) fn committed(&mut self) {
        for event in std::mem::take(&mut self.outbox) {
            if self
                .link
                .as_ref()
                .is_none_or(|link| link.events.try_send(event).is_err())
            {
                self.fence();
                break;
            }
        }
    }

    /// Called on every control tick and in the same transaction as any edit,
    /// logout or cookie rotation. Losing a push queue fences the entire epoch.
    pub(crate) fn maintain(&mut self, tx: &Transaction<'_>, wall: i64, now: Instant) -> Result<()> {
        if self.failed
            || self.link.as_ref().is_some_and(|l| {
                l.events.is_closed() || !self.validity.is_some_and(|v| v.live(now))
            })
        {
            return self.reset(tx);
        }
        if self.active.is_empty() {
            return Ok(());
        }
        let expired: Vec<_> = self
            .active
            .iter()
            .filter_map(|(id, state)| state.expired(now).map(|reason| (*id, reason)))
            .collect();
        for (id, reason) in expired {
            let Some(live) = self.active.get_mut(&id) else {
                break;
            };
            let event = live.timeout(reason);
            self.save(tx, id, wall, false)?;
            self.outbox.extend(event);
        }
        if self.active.is_empty() {
            return Ok(());
        }
        let mut query = tx.prepare_cached(
            "SELECT t.session_id FROM terminal_intents t
             LEFT JOIN browser_sessions b ON b.token_hash=t.login_hash AND b.owner_id=t.owner_id
             LEFT JOIN devices d ON d.id=t.device_id AND d.owner_id=t.owner_id
             LEFT JOIN identities i ON i.id=t.identity_id AND i.owner_id=t.owner_id
             LEFT JOIN host_key_reviews h ON h.device_id=t.device_id AND h.owner_id=t.owner_id
             WHERE t.completed_at IS NULL AND
               (b.token_hash IS NULL OR b.expires_at<=?1 OR b.issued_at>?1
                OR d.id IS NULL OR i.id IS NULL OR d.identity_id IS NOT i.id
                OR (h.device_id IS NOT NULL AND h.state!='trusted')
                OR d.version!=t.device_version OR i.version!=t.identity_version)",
        )?;
        let invalid = query
            .query_map([wall], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(query);
        for value in invalid {
            let id = value.parse::<SessionId>().map_err(|_| Error::Unavailable)?;
            self.revoke(tx, id, wall, now)?;
        }
        Ok(())
    }

    pub(crate) fn enforce(
        &mut self,
        tx: &Transaction<'_>,
        wall: i64,
        node: crate::node::Window,
    ) -> Result<()> {
        use crate::node::Window;
        let mode = node.current();
        if matches!(mode, Window::Unmanaged | Window::Open(_)) {
            return Ok(());
        }
        let mut stopped = Vec::new();
        for (id, live) in &mut self.active {
            if let Window::Draining { cutoff, fence, .. } = mode
                && live.drain(cutoff, fence)
            {
                continue;
            }
            stopped.push(*id);
        }
        for id in stopped {
            self.revoke(tx, id, wall, Instant::now())?;
        }
        Ok(())
    }

    fn revoke(
        &mut self,
        tx: &Transaction<'_>,
        id: SessionId,
        wall: i64,
        now: Instant,
    ) -> Result<()> {
        if let Some(live) = self.active.get_mut(&id)
            && !live.revoked()
        {
            let event = live.cancel(now);
            self.save(tx, id, wall, false)?;
            self.outbox.extend(event);
        }
        Ok(())
    }

    pub(super) fn cancel(
        &mut self,
        tx: &Transaction<'_>,
        caller: &Caller,
        id: SessionId,
        wall: i64,
    ) -> Result<()> {
        let found = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM terminal_intents
             WHERE owner_id=? AND login_hash=? AND session_id=?)",
            params![caller.owner, caller.login.as_ref(), id.to_string()],
            |row| row.get::<_, bool>(0),
        )?;
        if !found {
            return Err(Error::NotFound);
        }
        self.revoke(tx, id, wall, Instant::now())
    }

    pub(super) fn capabilities(
        &self,
        tx: &Transaction<'_>,
        caller: &Caller,
    ) -> Result<Vec<Capability>> {
        let mut items = Vec::new();
        if let (Some(policy), Some(link)) = (&self.policy, &self.link)
            && !link.events.is_closed()
            && link.admission.allows()
            && self.active.len() < CAPACITY
        {
            for b in &policy.bindings {
                if b.owner_id.to_string() == caller.owner && b.current(tx)? {
                    items.push(Capability {
                        device_id: b.device_id,
                        identity_id: b.identity_id,
                        device_version: b.device_version,
                        identity_version: b.identity_version,
                        relay_url: policy.url(),
                    });
                }
            }
        }
        Ok(items)
    }

    pub(super) fn status(
        &self,
        tx: &Transaction<'_>,
        caller: &Caller,
        op: &Operation,
    ) -> Result<Status> {
        let (id, request, state, generation): (String, Vec<u8>, String, u64) = tx
            .query_row(
                "SELECT session_id,request,phase,generation FROM terminal_intents
             WHERE owner_id=? AND login_hash=? AND operation_hash=?",
                params![caller.owner, caller.login.as_ref(), op.key.as_ref()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        if request != http::encode_request(&op.request).map_err(|_| Error::InvalidInput)? {
            return Err(Error::OperationConflict);
        }
        Ok(Status {
            session_id: id.parse().map_err(|_| Error::Unavailable)?,
            state: serde_json::from_value(serde_json::Value::String(state))
                .map_err(|_| Error::Unavailable)?,
            generation: SequenceNumber::new(generation),
        })
    }

    pub(super) fn create(
        &mut self,
        tx: &Transaction<'_>,
        caller: &Caller,
        op: Operation,
        wall: i64,
    ) -> Result<Issued> {
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM terminal_intents WHERE owner_id=? AND operation_hash=?)",
            params![caller.owner, op.key.as_ref()],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::OperationConflict);
        }
        let (Some(policy), Some(link)) = (&self.policy, &self.link) else {
            return Err(Error::RelayUnavailable);
        };
        if link.events.is_closed() || !link.admission.allows() || self.active.len() >= CAPACITY {
            return Err(Error::RelayUnavailable);
        }
        let binding = policy
            .bindings
            .iter()
            .find(|b| {
                b.owner_id.to_string() == caller.owner
                    && b.device_id == op.request.device_id
                    && b.identity_id == op.request.identity_id
            })
            .ok_or(Error::SessionDenied)?;
        if !binding.current(tx)? {
            return Err(Error::SessionDenied);
        }
        // A closed operation outlives any client login that could ask for it.
        tx.execute(
            "DELETE FROM terminal_intents WHERE completed_at <= ?",
            [wall - 86_400],
        )?;
        let request = http::encode_request(&op.request).map_err(|_| Error::InvalidInput)?;
        let (live, issued) = Live::new(
            &self.key,
            policy.relay_id,
            op.request,
            binding.clone(),
            crate::assignment::window(
                tx,
                &caller.owner,
                caller.login,
                self.validity.ok_or(Error::RelayUnavailable)?,
            )?,
            policy.url(),
            Instant::now(),
        )?;
        tx.execute(
            "INSERT INTO terminal_intents(session_id,owner_id,login_hash,operation_hash,request,device_id,
                 device_version,identity_id,identity_version,relay_id,instance_id,channel_id,generation,phase,created_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,'issued',?)",
            params![issued.session_id.to_string(),caller.owner,caller.login.as_ref(),op.key.as_ref(),request,
                binding.device_id.to_string(),binding.device_version,binding.identity_id.to_string(),binding.identity_version,
                policy.relay_id.to_string(),policy.instance_id,link.epoch.to_string(),wall]
        )?;
        self.active.insert(issued.session_id, live);
        Ok(issued)
    }

    pub(super) fn replace(
        &mut self,
        tx: &Transaction<'_>,
        caller: &Caller,
        op: Operation,
        expected: SequenceNumber,
        wall: i64,
    ) -> Result<Issued> {
        let status = self.status(tx, caller, &op)?;
        if status.state != SessionState::Issued || status.generation != expected {
            return Err(Error::OperationConflict);
        }
        let (Some(policy), Some(link)) = (&self.policy, &self.link) else {
            return Err(Error::RelayUnavailable);
        };
        if link.events.is_closed() {
            return Err(Error::RelayUnavailable);
        }
        let live = self
            .active
            .get_mut(&status.session_id)
            .ok_or(Error::OperationConflict)?;
        let issued = live.replace(
            &self.key,
            &op.request,
            expected,
            &link.admission,
            policy.url(),
            Instant::now(),
        )?;
        self.save(tx, status.session_id, wall, false)?;
        Ok(issued)
    }

    /// Exact duplicates of the final report may be acknowledged in this
    /// control generation. A server-side timeout has no report receipt.
    fn received(tx: &Transaction<'_>, epoch: Uuid, p: &Progress) -> Result<bool> {
        if !matches!(p.state, SessionState::Failed | SessionState::Closed) {
            return Ok(false);
        }
        let phase = if p.state == SessionState::Failed {
            "failed"
        } else {
            "closed"
        };
        Ok(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM terminal_intents WHERE session_id=? AND channel_id=?
             AND lease_id=? AND last_seq=? AND phase=? AND completed_at IS NOT NULL)",
            params![
                p.session_id.to_string(),
                epoch.to_string(),
                p.session_lease_id.to_string(),
                p.seq.get().to_string(),
                phase
            ],
            |r| r.get(0),
        )?)
    }

    pub(super) fn handle(
        &mut self,
        tx: &Transaction<'_>,
        epoch: Uuid,
        request: Up,
        wall: i64,
        metering: &crate::metering::Registry,
        node: crate::node::Window,
    ) -> Result<(Down, crate::transport::Guards)> {
        if let Up::Redeem(m) = &request
            && !node.admitting()
        {
            return Ok((reject(m.request_id), Default::default()));
        }
        use crate::metering::{Access, Proof};
        use dn7_protocol::metering::v1::Kind;
        let check = match &request {
            Up::Progress(m) if m.payload.state == SessionState::Ready => {
                Some((m.payload.session_id, m.request_id))
            }
            Up::Renew(m) => Some((m.payload.session_id, m.request_id)),
            _ => None,
        };
        let traffic = if let Some((id, key)) = check {
            match metering.business(tx, Kind::Terminal, id, Proof::Live)? {
                Access::Allowed(traffic) => traffic,
                Access::Denied => return Ok((reject(key), Default::default())),
            }
        } else {
            None
        };
        let reply = self.apply(tx, epoch, request, wall)?;
        let session = match &reply {
            Down::Accepted(m) => Some(m.payload.session_id),
            Down::Renewed(m) => Some(m.payload.session_id),
            Down::Progressed(m)
                if matches!(
                    m.payload.state,
                    SessionState::Attaching | SessionState::Connecting | SessionState::Ready
                ) =>
            {
                Some(m.payload.session_id)
            }
            _ => None,
        };
        let gate = match session {
            Some(id) => Some(
                self.active
                    .get(&id)
                    .and_then(Live::gate)
                    .ok_or(Error::RelayUnavailable)?,
            ),
            None => None,
        };
        Ok((
            reply,
            crate::transport::Guards::new(gate.map(|g| node.clip(g)), traffic),
        ))
    }

    fn apply(&mut self, tx: &Transaction<'_>, epoch: Uuid, request: Up, wall: i64) -> Result<Down> {
        let link = self
            .link
            .as_ref()
            .filter(|link| link.epoch == epoch && !link.events.is_closed())
            .ok_or(Error::RelayUnavailable)?;
        let (request_id, id) = match &request {
            Up::Redeem(m) => (m.request_id, m.payload.session_id),
            Up::Progress(m) => (m.request_id, m.payload.session_id),
            Up::Renew(m) => (m.request_id, m.payload.session_id),
        };
        let deny = |code| {
            Down::Error(Failure {
                request_id: Some(request_id),
                payload: ErrorPayload::new(code, false, false),
            })
        };
        let Some(live) = self.active.get_mut(&id) else {
            if let Up::Progress(message) = request
                && Self::received(tx, epoch, &message.payload)?
            {
                return Ok(Down::Progressed(message));
            }
            return Ok(deny(ErrorCode::AuthInvalidGrant));
        };
        let now = Instant::now();
        if live.expired(now).is_some() {
            return Ok(deny(ErrorCode::AuthInvalidGrant));
        }
        match request {
            Up::Redeem(message) => {
                if !link.admission.allows() {
                    return Ok(deny(ErrorCode::AuthInvalidGrant));
                }
                let Some(payload) = live.redeem(&self.key, &message.payload, now) else {
                    return Ok(deny(ErrorCode::AuthInvalidGrant));
                };
                self.save(tx, id, wall, false)?;
                Ok(Down::Accepted(Box::new(Correlated {
                    request_id,
                    payload,
                })))
            }
            Up::Progress(message) => {
                if !live.progress(&message.payload, now) {
                    return Ok(deny(ErrorCode::ProtocolInvalidState));
                }
                self.save(tx, id, wall, true)?;
                Ok(Down::Progressed(message))
            }
            Up::Renew(message) => {
                let Some(payload) = live.renew(&message.payload, now) else {
                    return Ok(deny(ErrorCode::AuthInvalidGrant));
                };
                Ok(Down::Renewed(Correlated {
                    request_id,
                    payload,
                }))
            }
        }
    }
}

impl Registry {
    pub(crate) fn bindings(&self) -> impl Iterator<Item = &crate::assignment::Binding> {
        self.policy.iter().flat_map(|p| p.bindings.iter())
    }

    pub(crate) fn meter_profile(&self) -> Option<crate::metering::Profile<'_>> {
        let policy = self.policy.as_ref()?;
        Some((
            policy.relay_id,
            policy.instance_id.as_str(),
            policy.bindings.iter().collect(),
        ))
    }

    pub(crate) fn meter_task(
        &self,
        tx: &Transaction<'_>,
        q: &dn7_protocol::metering::v1::Acquire,
        owner: dn7_protocol::types::AccountId,
    ) -> Result<Option<crate::transport::Gate>> {
        use dn7_protocol::metering::v1::Kind;
        let (Some(policy), Some(link)) = (&self.policy, &self.link) else {
            return Ok(None);
        };
        let task = q.task_id.to_string();
        let Some(live) = self
            .active
            .get(&task.parse::<SessionId>().map_err(|_| Error::Unavailable)?)
        else {
            return Ok(None);
        };
        if link.events.is_closed()
            || q.kind != Kind::Terminal
            || q.control.relay_id != policy.relay_id
            || q.control.instance_id.to_string() != policy.instance_id
            || !policy
                .bindings
                .iter()
                .any(|b| b.owner_id == owner && b.budget_ref == q.budget_ref)
        {
            return Ok(None);
        }
        let approved: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM terminal_intents WHERE
            session_id=? AND owner_id=? AND relay_id=? AND instance_id=? AND channel_id=?
            AND phase IN ('connecting','ready') AND completed_at IS NULL)",
            params![
                task,
                owner.to_string(),
                policy.relay_id.to_string(),
                policy.instance_id,
                link.epoch.to_string()
            ],
            |row| row.get(0),
        )?;
        Ok(approved.then(|| live.gate()).flatten())
    }
}
