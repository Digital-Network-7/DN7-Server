//! The authoritative account-month and task journal. All methods must run in
//! the existing exclusive SQLite owner's transaction. Business rejections may
//! persist a freeze. Storage errors always abort the entire transaction.
mod admission;
mod archive;
mod clock;
mod delivery;
mod evidence;
mod generation;
mod snapshot;
pub(super) use clock::Clock;
use clock::observation;
pub(super) use delivery::Pending;
pub(super) use generation::register;
pub(crate) use snapshot::snapshot;
#[cfg(test)]
mod tests;

use crate::{error, membership};
use dn7_protocol::{
    metering::v1::{Allocation, Control, Denial, Kind, Scope},
    types::AccountId,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Failure {
    Denied(Denial),
    Storage,
}
pub(super) type Result<T> = std::result::Result<T, Failure>;
impl From<Denial> for Failure {
    fn from(value: Denial) -> Self {
        Self::Denied(value)
    }
}
impl From<rusqlite::Error> for Failure {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
impl From<error::Error> for Failure {
    fn from(value: error::Error) -> Self {
        if value == error::Error::NotFound {
            Self::Denied(Denial::Forbidden)
        } else {
            Self::Storage
        }
    }
}
impl From<Failure> for error::Error {
    fn from(_: Failure) -> Self {
        Self::Unavailable
    }
}

fn encode<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|_| Failure::Storage)
}
fn decode<T: DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|_| Failure::Storage)
}

pub(super) fn kind(value: Kind) -> &'static str {
    match value {
        Kind::Terminal => "terminal",
        Kind::Upload => "upload",
        Kind::Download => "download",
    }
}

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub(crate) struct Counts {
    pub up: u64,
    pub down: u64,
    pub high: u64,
}
impl Counts {
    fn valid(&self) -> bool {
        self.up
            .checked_add(self.down)
            .is_some_and(|t| self.high <= t)
    }
    fn add(self, b: Self) -> Option<Self> {
        let totals = Self {
            up: self.up.checked_add(b.up)?,
            down: self.down.checked_add(b.down)?,
            high: self.high.checked_add(b.high)?,
        };
        totals.valid().then_some(totals)
    }
    fn remove(self, b: Self) -> Option<Self> {
        let totals = Self {
            up: self.up.checked_sub(b.up)?,
            down: self.down.checked_sub(b.down)?,
            high: self.high.checked_sub(b.high)?,
        };
        totals.valid().then_some(totals)
    }
}

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Month {
    pub known: Counts,
    pub reserved: u64,
}
impl Month {
    fn save(&self, tx: &Transaction<'_>, owner: AccountId, period: i64) -> Result<()> {
        tx.execute(
            "INSERT INTO traffic_periods(owner_id,period,totals) VALUES(?,?,?)
            ON CONFLICT(owner_id,period) DO UPDATE SET totals=excluded.totals",
            params![owner.to_string(), period, encode(self)?],
        )?;
        Ok(())
    }
}

fn usage(tx: &Transaction<'_>, owner: &str, period: i64) -> error::Result<Option<Month>> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT totals FROM traffic_periods
        WHERE owner_id=? AND period=?",
            params![owner, period],
            |r| r.get(0),
        )
        .optional()?;
    let Some(raw) = raw else { return Ok(None) };
    let month: Month = decode(&raw)?;
    if !month.known.valid() || month.known.high.checked_add(month.reserved).is_none() {
        return Err(error::Error::Unavailable);
    }
    Ok(Some(month))
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Totals {
    known: Counts,
    unknown: Counts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Active,
    Draining,
    Orphaned,
    Conflict,
    Settled,
}
impl Phase {
    fn read(text: &str) -> Result<Self> {
        Ok(match text {
            "active" => Self::Active,
            "draining" => Self::Draining,
            "orphaned" => Self::Orphaned,
            "conflict" => Self::Conflict,
            "settled" => Self::Settled,
            _ => return Err(Failure::Storage),
        })
    }
}

impl Totals {
    fn verify(&self, allocation: &Allocation, period: i64, expires: i64) -> Result<()> {
        if u64::try_from(period).ok() != Some(allocation.scope.period.get())
            || expires != allocation.expires_at.unix_millis()
            || !self.known.valid()
            || !self.unknown.valid()
            || self.known.add(self.unknown).is_none_or(|all| {
                all.high > allocation.high_bytes.get()
                    || allocation.overage.is_none() && all.high != all.up + all.down
            })
        {
            return Err(Failure::Storage);
        }
        Ok(())
    }
}

struct Share {
    owner: AccountId,
    phase: Phase,
    allocation: Allocation,
    totals: Totals,
    period: i64,
}
impl Share {
    fn month(&self, tx: &Transaction<'_>) -> Result<Month> {
        usage(tx, &self.owner.to_string(), self.period)?.ok_or(Failure::Storage)
    }
    fn id(&self) -> String {
        self.allocation.scope.allocation_id.to_string()
    }
}

/// New approvals require a nondecreasing wall clock. Prior confirmations
/// always belong to the original period regardless of current month or tier.
pub(super) fn advance(tx: &Transaction<'_>, ms: i64) -> error::Result<bool> {
    let prior = tx.query_row(
        "SELECT observed_ms FROM traffic_clock WHERE singleton=1",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    let observed = membership::observe(tx, ms / 1000)?;
    if ms < prior || ms / 1000 < observed {
        tx.execute(
            "UPDATE traffic_allocations SET phase='draining' WHERE phase='active'",
            [],
        )?;
        return Ok(false);
    }
    if ms > prior {
        tx.execute(
            "UPDATE traffic_clock SET observed_ms=? WHERE singleton=1",
            [ms],
        )?;
    }
    tx.execute(
        "UPDATE traffic_allocations SET phase='draining' WHERE phase='active'
        AND expires_ms<=?",
        [ms],
    )?;
    Ok(true)
}

pub(crate) fn recover(tx: &Transaction<'_>) -> error::Result<()> {
    clock::seal(tx)?;
    // The earlier authority might have stopped at any instant. Do not
    // backdate closure from its last persisted clock or lease deadline.
    tx.execute("UPDATE meter_generations SET closed=1 WHERE closed=0", [])?;
    // Require the partial index here and on disconnect. Statistics from
    // an almost empty ledger can otherwise favor scanning all history.
    tx.execute(
        "UPDATE traffic_allocations INDEXED BY meter_recoverable SET phase='orphaned'
        WHERE phase IN ('active','draining')",
        [],
    )?;
    Ok(())
}

pub(super) fn disconnect(tx: &Transaction<'_>, control: Control, wall: i64) -> error::Result<()> {
    generation::close(tx, control, wall)?;
    tx.execute(
        "UPDATE traffic_allocations INDEXED BY meter_recoverable SET phase='orphaned'
        WHERE control_id=? AND phase IN ('active','draining')",
        [control.control_id.to_string()],
    )?;
    Ok(())
}

pub(super) fn drain(tx: &Transaction<'_>, scope: Scope) -> error::Result<()> {
    tx.execute(
        "UPDATE traffic_allocations SET phase='draining' WHERE allocation_id=? AND
        control_id=? AND phase='active'",
        params![
            scope.allocation_id.to_string(),
            scope.control_id.to_string()
        ],
    )?;
    Ok(())
}

const ACTIVE_FOR_CONTROL: &str =
    "SELECT allocation_id FROM traffic_allocations INDEXED BY one_meter_share
     WHERE control_id=? AND phase='active'";

/// Use one indexed lookup per live control generation. The partial index
/// excludes history and only the bounded in-memory grants need scratch space.
pub(super) fn inactive(
    tx: &Transaction<'_>,
    scopes: impl IntoIterator<Item = Scope>,
) -> error::Result<impl Iterator<Item = Scope>> {
    use std::collections::HashMap;
    let mut by_control = HashMap::new();
    for scope in scopes {
        by_control
            .entry(scope.control_id)
            .or_insert_with(HashMap::new)
            .insert(scope.allocation_id.to_string(), scope);
    }
    let mut stmt = tx.prepare_cached(ACTIVE_FOR_CONTROL)?;
    for (control, missing) in &mut by_control {
        let mut rows = stmt.query([control.to_string()])?;
        while let Some(row) = rows.next()? {
            let id = row
                .get_ref(0)?
                .as_str()
                .map_err(|_| error::Error::Unavailable)?;
            missing.remove(id);
            if missing.is_empty() {
                break;
            }
        }
    }
    Ok(by_control.into_values().flat_map(HashMap::into_values))
}

#[cfg(test)]
fn active(tx: &Transaction<'_>, scope: Scope) -> error::Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM traffic_allocations WHERE
        allocation_id=? AND control_id=? AND phase='active')",
        params![
            scope.allocation_id.to_string(),
            scope.control_id.to_string()
        ],
        |r| r.get(0),
    )?)
}

pub(super) struct Ledger<'tx> {
    tx: &'tx Transaction<'tx>,
    control: Control,
    now: i64,
    trusted_time: bool,
}

impl<'tx> Ledger<'tx> {
    pub fn at(tx: &'tx Transaction<'tx>, control: Control, now: i64) -> Result<Self> {
        let trusted_time = generation::observe(tx, control)? && advance(tx, now)?;
        Ok(Self {
            tx,
            control,
            now,
            trusted_time,
        })
    }

    fn load(&self, scope: Scope) -> Result<Share> {
        if scope.control() != self.control {
            return Err(Denial::Forbidden.into());
        }
        let id = scope.allocation_id.to_string();
        let row = self
            .tx
            .query_row(
                "SELECT owner_id,phase,permission,totals,period,expires_ms
            FROM traffic_allocations WHERE allocation_id=? AND control_id=?",
                params![id, self.control.control_id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Denial::Forbidden)?;
        let (owner, phase, permission, totals, period, expires) = row;
        let allocation: Allocation = decode(&permission)?;
        allocation.validate().map_err(|_| Failure::Storage)?;
        if allocation.scope != scope {
            return Err(Denial::Forbidden.into());
        }
        let totals: Totals = decode(&totals)?;
        totals.verify(&allocation, period, expires)?;
        Ok(Share {
            owner: owner.parse().map_err(|_| Failure::Storage)?,
            phase: Phase::read(&phase)?,
            allocation,
            totals,
            period,
        })
    }
}
