//! One short-lived enrollment per authenticated slot. The short code can
//! locate a preview, but cannot approve, authenticate or replace a device.
use super::{Registry, failure};
use crate::{
    agent::{fresh, storage},
    error::{Error, Result},
};
use dn7_protocol::{
    agent::v1::{
        Approval, Binding, Body, Bound, BrowserContext, Confirm, FailureCode, PairingCode, Pending,
        Preview, PreviewId, Previewed, Start,
    },
    types::{RequestId, UtcTimestamp},
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::Transaction;
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;

const PAIRING: Duration = Duration::from_secs(300);
const CHALLENGE: Duration = Duration::from_secs(90);
const MAX_PREVIEWS: usize = 32;

struct Candidate {
    approval: Approval,
    replace: Option<Binding>,
    until: Instant,
}

pub(super) struct Enrollment {
    start: Start,
    pending: Pending,
    until: Instant,
    event: oneshot::Sender<Body>,
    candidates: HashMap<PreviewId, Candidate>,
}

impl Enrollment {
    pub(super) fn active(&mut self, now: Instant) -> bool {
        self.candidates.retain(|_, candidate| candidate.until > now);
        self.until > now && !self.event.is_closed()
    }

    pub(super) fn invalidate(&mut self, binding: Binding) {
        self.candidates
            .retain(|_, candidate| candidate.replace != Some(binding));
    }
}

fn timestamp(after: Duration) -> Result<UtcTimestamp> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?;
    let millis = elapsed
        .checked_add(after)
        .ok_or(Error::Unavailable)?
        .as_millis();
    UtcTimestamp::from_unix_millis(i64::try_from(millis).map_err(|_| Error::Unavailable)?)
        .map_err(|_| Error::Unavailable)
}

fn denied() -> Body {
    Body::OwnerError(failure(FailureCode::Denied))
}
fn busy() -> Body {
    Body::OwnerError(failure(FailureCode::Busy))
}

impl Registry {
    fn code(&self) -> Result<PairingCode> {
        // Rejection sampling keeps all eight-digit strings equiprobable.
        const COUNT: u32 = 100_000_000;
        let random = SystemRandom::new();
        for _ in 0..32 {
            let mut bytes = [0; 4];
            random.fill(&mut bytes).map_err(|_| Error::Unavailable)?;
            let n = u32::from_ne_bytes(bytes);
            if n >= u32::MAX / COUNT * COUNT {
                continue;
            }
            let code = format!("{:08}", n % COUNT)
                .parse()
                .map_err(|_| Error::Unavailable)?;
            if !self.enrollments.values().any(|e| e.pending.code == code) {
                return Ok(code);
            }
        }
        Err(Error::Unavailable)
    }

    pub(super) fn begin(
        &mut self,
        tx: &Transaction<'_>,
        slot: RequestId,
        start: Start,
        event: oneshot::Sender<Body>,
    ) -> Result<Body> {
        let installation = self.policy.get(&slot).ok_or(Error::Unavailable)?;
        let validity = installation.pairing_validity();
        if !storage::unused(tx, slot, installation)? || !validity.live(Instant::now()) {
            return Ok(Body::EnrollmentError(failure(FailureCode::Denied)));
        }
        if self.enrollments.contains_key(&slot) {
            return Ok(Body::EnrollmentError(failure(FailureCode::Conflict)));
        }
        let pending = Pending {
            pairing_id: fresh()?,
            code: self.code()?,
            expires_at: timestamp(PAIRING)?.min(validity.expires_at()?),
        };
        self.enrollments.insert(
            slot,
            Enrollment {
                start,
                pending: pending.clone(),
                until: (Instant::now() + PAIRING).min(validity.deadline()),
                event,
                candidates: HashMap::new(),
            },
        );
        Ok(Body::PairingPending(pending))
    }

    pub(crate) fn owner(
        &mut self,
        tx: &Transaction<'_>,
        owner: &str,
        token_hash: &[u8],
        now: i64,
        body: Body,
    ) -> Result<Body> {
        // Revocation remains possible while the device listener is disabled.
        if let Body::Revoke(binding) = body {
            let account = owner.parse().map_err(|_| Error::Unavailable)?;
            if !storage::revoke(tx, account, binding, now)? {
                return Ok(denied());
            }
            self.retire(binding);
            return Ok(Body::RevokeConfirmed(binding));
        }
        if !self.enabled() {
            return Ok(denied());
        }
        let login = storage::context(tx, owner, token_hash)?;
        match body {
            Body::PairingPreview(request) => self.preview(tx, login, request, now),
            Body::PairingConfirm(request) => self.confirm(tx, login, request, now),
            _ => Err(Error::InvalidInput),
        }
    }

    fn preview(
        &mut self,
        tx: &Transaction<'_>,
        login: BrowserContext,
        request: Preview,
        now: i64,
    ) -> Result<Body> {
        if !storage::allow_lookup(tx, login.account, now)? {
            return Ok(busy());
        }
        if let Some(old) = request.replace
            && !storage::owns(tx, login.account, old)?
        {
            return Ok(denied());
        }
        let found = self
            .enrollments
            .values_mut()
            .find(|e| e.pending.code == request.code);
        let Some(enrollment) = found else {
            return Ok(denied());
        };
        let time = Instant::now();
        if !enrollment.active(time) {
            return Ok(denied());
        }
        if enrollment.candidates.len() >= MAX_PREVIEWS {
            return Ok(busy());
        }
        let expires_at = timestamp(CHALLENGE)?.min(enrollment.pending.expires_at);
        let preview = Previewed {
            pairing_id: enrollment.pending.pairing_id,
            preview_id: fresh()?,
            device_name: enrollment.start.device_name.clone(),
            expires_at,
            replace: request.replace,
        };
        let Ok(approval) = Approval::issue(
            login,
            &enrollment.start,
            &enrollment.pending,
            &request,
            preview.clone(),
            timestamp(Duration::ZERO)?,
        ) else {
            return Ok(denied());
        };
        enrollment.candidates.insert(
            preview.preview_id,
            Candidate {
                approval,
                replace: request.replace,
                until: (time + CHALLENGE).min(enrollment.until),
            },
        );
        Ok(Body::PairingPreviewed(preview))
    }

    fn confirm(
        &mut self,
        tx: &Transaction<'_>,
        login: BrowserContext,
        request: Confirm,
        now: i64,
    ) -> Result<Body> {
        let current = self
            .enrollments
            .iter_mut()
            .find(|(_, e)| e.pending.pairing_id == request.pairing_id);
        let Some((&slot, enrollment)) = current else {
            return Ok(denied());
        };
        let installation = *self.policy.get(&slot).ok_or(Error::Unavailable)?;
        if !storage::unused(tx, slot, &installation)? || !enrollment.active(Instant::now()) {
            return Ok(denied());
        }
        let Some(candidate) = enrollment.candidates.get_mut(&request.preview_id) else {
            return Ok(denied());
        };
        let replacement = candidate.replace;
        if let Some(old) = replacement {
            if !storage::owns(tx, login.account, old)? {
                return Ok(denied());
            }
        } else if !storage::available(tx, login.account)? {
            return Ok(Body::OwnerError(failure(FailureCode::Conflict)));
        }
        // The ownership queries above may block. Recheck both clocks and
        // the exact enrollment transport immediately before consuming.
        let instant = Instant::now();
        if instant >= candidate.until
            || instant >= enrollment.until
            || enrollment.event.is_closed()
            || !installation.pairing_validity().live(instant)
        {
            return Ok(denied());
        }
        if candidate
            .approval
            .consume(login, &request, replacement, timestamp(Duration::ZERO)?)
            .is_err()
        {
            return Ok(denied());
        }
        let enrollment = self.enrollments.remove(&slot).ok_or(Error::Unavailable)?;
        let device_id = if let Some(old) = replacement {
            if !storage::revoke(tx, login.account, old, now)? {
                return Err(Error::Unavailable);
            }
            self.retire(old);
            old.device_id
        } else {
            fresh()?
        };
        let binding = Binding {
            device_id,
            agent_id: fresh()?,
        };
        storage::bind(
            tx,
            login.account,
            slot,
            &installation,
            binding,
            &enrollment.start.device_name,
            now,
        )?;
        let result = Bound {
            pairing_id: request.pairing_id,
            binding,
        };
        self.events
            .push((enrollment.event, Body::PairingBound(result)));
        Ok(Body::PairingConfirmed(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_monotonic_bounds_apply_to_each_preview_and_its_parent() {
        let now = Instant::now();
        let login = BrowserContext {
            account: fresh().unwrap(),
            login: fresh().unwrap(),
        };
        let start = Start {
            device_name: "fixture".into(),
        };
        let pending = Pending {
            pairing_id: fresh().unwrap(),
            code: "00012345".parse().unwrap(),
            expires_at: timestamp(PAIRING).unwrap(),
        };
        let lookup = Preview {
            code: pending.code.clone(),
            replace: None,
        };
        let preview = Previewed {
            pairing_id: pending.pairing_id,
            preview_id: fresh().unwrap(),
            device_name: start.device_name.clone(),
            expires_at: timestamp(CHALLENGE).unwrap(),
            replace: None,
        };
        let approval = Approval::issue(
            login,
            &start,
            &pending,
            &lookup,
            preview.clone(),
            timestamp(Duration::ZERO).unwrap(),
        )
        .unwrap();
        let candidate = Candidate {
            approval,
            replace: None,
            until: now + CHALLENGE,
        };
        let (event, _socket) = oneshot::channel();
        let mut enrollment = Enrollment {
            start,
            pending,
            until: now + PAIRING,
            event,
            candidates: HashMap::from([(preview.preview_id, candidate)]),
        };
        assert!(enrollment.active(now + CHALLENGE - Duration::from_millis(1)));
        assert_eq!(enrollment.candidates.len(), 1);
        assert!(enrollment.active(now + CHALLENGE));
        assert!(enrollment.candidates.is_empty());
        assert!(!enrollment.active(now + PAIRING));
    }
}
