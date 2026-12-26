//! Reserve against both high-speed bytes and the account's shared rate
//! ceiling. Opening another task on the same instance reuses the same grant.
use super::{Failure, Ledger, Month, Pending, Phase, Result, Totals, decode, encode, kind, usage};
use crate::{
    membership::{self, Catalog, Membership},
    metering::policy::Budget,
};
use dn7_protocol::{
    metering::v1::{Acquire, Allocation, Denial, MAX_LEASE_MS, Scope},
    types::{ByteCount, RequestId, SequenceNumber, UtcTimestamp},
};
use rusqlite::{OptionalExtension, params};
use std::num::NonZeroU32;

#[derive(Default)]
struct Pressure {
    bps: u64,
    burst: u64,
}
impl Pressure {
    fn push(&mut self, bps: u32, burst: ByteCount, limit: u32) -> Result<()> {
        self.bps = self
            .bps
            .checked_add(u64::from(bps))
            .ok_or(Failure::Storage)?;
        self.burst = self
            .burst
            .checked_add(burst.get())
            .ok_or(Failure::Storage)?;
        if self.bps > u64::from(limit) || self.burst > u64::from(limit / 32) {
            return Err(Denial::Exhausted.into());
        }
        Ok(())
    }
}

fn stamp(ms: i64) -> Result<UtcTimestamp> {
    UtcTimestamp::from_unix_millis(ms).map_err(|_| Failure::Storage)
}
fn seconds(value: i64) -> Result<i64> {
    value.checked_mul(1000).ok_or(Failure::Storage)
}
fn ttl(now: i64, until: i64) -> Result<NonZeroU32> {
    until
        .checked_sub(now)
        .and_then(|n| u32::try_from(n).ok())
        .and_then(NonZeroU32::new)
        .filter(|t| t.get() <= MAX_LEASE_MS)
        .ok_or(Denial::Expired.into())
}

impl Ledger<'_> {
    fn deadline(
        &self,
        spec: &Budget,
        member: Membership,
        period_end: i64,
        until: i64,
    ) -> Result<i64> {
        let end = self
            .now
            .checked_add(i64::from(MAX_LEASE_MS))
            .ok_or(Failure::Storage)?
            .min(spec.expires_at.unix_millis())
            .min(seconds(period_end)?)
            .min(until);
        Ok(match member.ends_at {
            Some(at) => end.min(seconds(at)?),
            None => end,
        })
    }

    fn member(&self, spec: &Budget) -> Result<Membership> {
        self.require_open()?;
        if !self.trusted_time {
            return Err(Denial::Unavailable.into());
        }
        let owner = spec.owner_id.to_string();
        let member = Membership::current(self.tx, &owner)?;
        let suspended: bool =
            self.tx
                .query_row("SELECT suspended FROM accounts WHERE id=?", [&owner], |r| {
                    r.get(0)
                })?;
        if suspended {
            return Err(Denial::Forbidden.into());
        }
        Ok(member)
    }

    fn capacity(
        &self,
        catalog: &Catalog,
        spec: &Budget,
        member: Membership,
        month: &Month,
    ) -> Result<(u8, ByteCount)> {
        let policy = catalog.policy(member.plan).ok_or(Denial::Unavailable)?;
        let used = month
            .known
            .high
            .checked_add(month.reserved)
            .ok_or(Failure::Storage)?;
        let available = policy.monthly.saturating_sub(used);
        let high = available.min(spec.high_bytes.get());
        if high == 0 && spec.overage.is_none() {
            return Err(Denial::Exhausted.into());
        }
        if spec.overage.is_some() && policy.reduced_bps.is_none() {
            return Err(Denial::Unavailable.into());
        }
        let mut rate = Pressure::default();
        let mut reduced = Pressure::default();
        let mut statement = self.tx.prepare_cached(
            "SELECT permission FROM traffic_allocations
            WHERE owner_id=? AND rate_until_ms>?",
        )?;
        let mut rows = statement.query(params![spec.owner_id.to_string(), self.now])?;
        while let Some(row) = rows.next()? {
            let share: Allocation = decode(&row.get::<_, String>(0)?)?;
            share.validate().map_err(|_| Failure::Storage)?;
            rate.push(share.bps, share.burst_bytes, policy.bps)?;
            if let Some(extra) = share.overage {
                reduced.push(
                    extra.bps,
                    extra.burst_bytes,
                    policy.reduced_bps.unwrap_or(0),
                )?;
            }
        }
        rate.push(spec.bps, spec.burst_bytes, policy.bps)?;
        if let Some(extra) = spec.overage {
            reduced.push(
                extra.bps,
                extra.burst_bytes,
                policy.reduced_bps.unwrap_or(0),
            )?;
        }
        Ok((policy.priority, ByteCount::new(high)))
    }

    fn create(
        &self,
        catalog: &Catalog,
        spec: &Budget,
        member: Membership,
        until: i64,
    ) -> Result<Allocation> {
        let period = membership::period(self.tx, self.now / 1000)?;
        let end = self.deadline(spec, member, period.ends_at, until)?;
        let owner = spec.owner_id.to_string();
        let mut month = usage(self.tx, &owner, period.starts_at)?.unwrap_or_default();
        let (priority, high_bytes) = self.capacity(catalog, spec, member, &month)?;
        let scope = Scope {
            allocation_id: uuid::Uuid::new_v4()
                .to_string()
                .parse()
                .map_err(|_| Failure::Storage)?,
            relay_id: self.control.relay_id,
            instance_id: self.control.instance_id,
            control_id: self.control.control_id,
            period: SequenceNumber::new(
                u64::try_from(period.starts_at).map_err(|_| Failure::Storage)?,
            ),
        };
        let grant = Allocation {
            scope,
            budget_ref: spec.budget_ref.clone(),
            plan_revision: SequenceNumber::new(member.revision as u64),
            priority,
            bps: spec.bps,
            burst_bytes: spec.burst_bytes,
            high_bytes,
            overage: spec.overage,
            ttl_ms: ttl(self.now, end)?,
            issued_at: stamp(self.now)?,
            expires_at: stamp(end)?,
        };
        grant.validate().map_err(|_| Failure::Storage)?;
        month.reserved = month
            .reserved
            .checked_add(high_bytes.get())
            .ok_or(Failure::Storage)?;
        month.save(self.tx, spec.owner_id, period.starts_at)?;
        self.tx.execute(
            "INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,
            phase,permission,totals,expires_ms,rate_until_ms) VALUES(?,?,?,?,'active',?,?,?,?)",
            params![
                scope.allocation_id.to_string(),
                owner,
                period.starts_at,
                scope.control_id.to_string(),
                encode(&grant)?,
                encode(&Totals::default())?,
                end,
                end + 250
            ],
        )?;
        Ok(grant)
    }

    fn remaining(
        &self,
        mut grant: Allocation,
        member: Membership,
        spec: &Budget,
        cap: i64,
    ) -> Result<Allocation> {
        if grant.scope.control() != self.control
            || grant.budget_ref != spec.budget_ref
            || grant.plan_revision.get() != member.revision as u64
        {
            return Err(Denial::Forbidden.into());
        }
        let until = grant.expires_at.unix_millis().min(cap);
        grant.ttl_ms = ttl(self.now, until)?;
        grant.issued_at = stamp(self.now)?;
        grant.expires_at = stamp(until)?;
        grant.validate().map_err(|_| Failure::Storage)?;
        Ok(grant)
    }

    /// Caller has resolved the existing, live business grant and compared its
    /// exact owner, budget, operation and instance inside this transaction.
    #[cfg(test)]
    pub fn acquire(
        &self,
        catalog: &Catalog,
        spec: &Budget,
        input: &Acquire,
        until: i64,
    ) -> Result<Allocation> {
        self.reserve(catalog, spec, input, until, None)
            .map(|(allocation, _)| allocation)
    }

    pub fn reserve(
        &self,
        catalog: &Catalog,
        spec: &Budget,
        input: &Acquire,
        until: i64,
        max_bytes: Option<ByteCount>,
    ) -> Result<(Allocation, Option<Pending>)> {
        if matches!(input.kind, dn7_protocol::metering::v1::Kind::Terminal) != max_bytes.is_none() {
            return Err(Denial::Forbidden.into());
        }
        if self.control != input.control || spec.budget_ref != input.budget_ref {
            return Err(Denial::Forbidden.into());
        }
        let member = self.member(spec)?;
        let prior = self
            .tx
            .query_row(
                "SELECT allocation_id,complete OR withdrawn_ms IS NOT NULL FROM traffic_tasks
            WHERE kind=? AND task_id=?",
                params![kind(input.kind), input.task_id.to_string()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()?;
        let active: Option<String> = self
            .tx
            .query_row(
                "SELECT permission FROM traffic_allocations
            WHERE owner_id=? AND control_id=? AND phase='active'",
                params![
                    spec.owner_id.to_string(),
                    self.control.control_id.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        let grant = match active {
            Some(document) => {
                let share: Allocation = decode(&document)?;
                if prior.is_none() && share.overage.is_none() {
                    let confirmed = self.load(share.scope)?.totals;
                    let all = confirmed
                        .known
                        .add(confirmed.unknown)
                        .ok_or(Failure::Storage)?;
                    if all.high >= share.high_bytes.get() {
                        return Err(Denial::Exhausted.into());
                    }
                }
                self.remaining(share, member, spec, until)?
            }
            None if prior.is_some() => return Err(Denial::Expired.into()),
            None => {
                // A delayed join can cross a stop notification on this same
                // generation. Never replace the old account under a live
                // controller before its release or original lease cooldown.
                let retiring:bool=self.tx.query_row("SELECT EXISTS(SELECT 1 FROM traffic_allocations
                    WHERE owner_id=? AND control_id=? AND rate_until_ms>? AND phase IN ('draining','conflict'))",
                    params![spec.owner_id.to_string(),self.control.control_id.to_string(),self.now],|r|r.get(0))?;
                if retiring {
                    return Err(Denial::Unavailable.into());
                }
                self.create(catalog, spec, member, until)?
            }
        };
        let id = grant.scope.allocation_id.to_string();
        let pending = match prior {
            Some((bound, false)) if bound == id => None,
            Some(_) => return Err(Denial::Conflict.into()),
            None => {
                self.tx.execute(
                    "INSERT INTO traffic_tasks(allocation_id,kind,task_id,max_bytes) VALUES(?,?,?,?)",
                    params![id, kind(input.kind), input.task_id.to_string(),max_bytes.map(|n|n.get().to_be_bytes())],
                )?;
                // Even if SQLite exhausts positive row IDs and proposes a
                // random lower key, new tasks must stay out of legacy scans.
                let row = self.tx.last_insert_rowid();
                let legacy: i64 = self
                    .tx
                    .prepare_cached(
                        "SELECT legacy_task FROM meter_archive_source WHERE singleton=1",
                    )?
                    .query_row([], |r| r.get(0))?;
                if row <= legacy {
                    return Err(Failure::Storage);
                }
                Some(Pending::new(
                    row,
                    dn7_protocol::metering::v1::Task {
                        scope: grant.scope,
                        kind: input.kind,
                        task_id: input.task_id,
                    },
                ))
            }
        };
        Ok((grant, pending))
    }

    /// Renew only time. The sequence, counters, burst, priority and total
    /// byte reservations remain bound to the same allocation.
    pub fn renew(
        &self,
        spec: &Budget,
        scope: Scope,
        key: RequestId,
        until: i64,
    ) -> Result<Allocation> {
        let member = self.member(spec)?;
        let share = self.load(scope)?;
        if share.owner != spec.owner_id || share.allocation.budget_ref != spec.budget_ref {
            return Err(Denial::Forbidden.into());
        }
        if share.phase != Phase::Active
            || share.allocation.plan_revision.get() != member.revision as u64
        {
            return Err(Denial::Expired.into());
        }
        let id = share.id();
        let previous = self
            .tx
            .query_row(
                "SELECT allocation_id,expires_ms FROM traffic_renewals
            WHERE control_id=? AND request_id=?",
                params![self.control.control_id.to_string(), key.to_string()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?;
        if let Some((old, end)) = previous {
            if old != id {
                return Err(Denial::Conflict.into());
            }
            return self.remaining(share.allocation, member, spec, end.min(until));
        }
        let pending: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM traffic_tasks WHERE allocation_id=? AND complete=0 AND withdrawn_ms IS NULL)",
            [&id],
            |r| r.get(0),
        )?;
        if !pending {
            return Err(Denial::Expired.into());
        }
        let period = membership::period(self.tx, self.now / 1000)?;
        if period.starts_at != share.period {
            return Err(Denial::Expired.into());
        }
        let end = self.deadline(spec, member, period.ends_at, until)?;
        let previous_end = share.allocation.expires_at.unix_millis();
        let mut grant = share.allocation;
        grant.ttl_ms = ttl(self.now, end)?;
        grant.issued_at = stamp(self.now)?;
        grant.expires_at = stamp(end)?;
        grant.validate().map_err(|_| Failure::Storage)?;
        self.tx.execute(
            "INSERT INTO traffic_renewals(control_id,request_id,allocation_id,expires_ms)
            VALUES(?,?,?,?)",
            params![
                self.control.control_id.to_string(),
                key.to_string(),
                id,
                end
            ],
        )?;
        self.archive_renewal(&id, key)?;
        // A constrained renewal (operator drain or shorter certificate)
        // cannot release the reservation backing an earlier, longer grant.
        if end <= previous_end {
            return Ok(grant);
        }
        if self.tx.execute(
            "UPDATE traffic_allocations SET permission=?, expires_ms=?, rate_until_ms=?
            WHERE allocation_id=? AND phase='active'",
            params![encode(&grant)?, end, end + 250, id],
        )? != 1
        {
            return Err(Failure::Storage);
        }
        Ok(grant)
    }
}
