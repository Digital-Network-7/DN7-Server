//! Personal entitlements. Prices are informational. This service accepts
//! no payment, grants no operator role and never infers usage from sessions.
mod catalog;
pub(crate) mod usage;

use crate::{
    State,
    account::Session,
    error::{Error, Result},
};
use axum::{Json, extract::State as App};
pub(crate) use catalog::Catalog;
use rusqlite::{OptionalExtension, Transaction};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Plan {
    Free,
    Pro,
    Ultra,
}

impl Plan {
    pub(crate) const fn entitlement(self) -> dn7_policy::networks::Tier {
        use dn7_policy::networks::Tier;
        match self {
            Self::Free => Tier::Free,
            Self::Pro => Tier::Pro,
            Self::Ultra => Tier::Ultra,
        }
    }

    pub(crate) fn read(raw: &str) -> Result<Self> {
        match raw {
            "free" => Ok(Self::Free),
            "pro" => Ok(Self::Pro),
            "ultra" => Ok(Self::Ultra),
            _ => Err(Error::InvalidInput),
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Pro => "pro",
            Self::Ultra => "ultra",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Membership {
    pub plan: Plan,
    pub revision: i64,
    pub starts_at: i64,
    pub ends_at: Option<i64>,
}
impl Membership {
    pub(crate) fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let raw: String = row.get(0)?;
        Ok(Self {
            plan: Plan::read(&raw).map_err(|_| rusqlite::Error::InvalidQuery)?,
            revision: row.get(1)?,
            starts_at: row.get(2)?,
            ends_at: row.get(3)?,
        })
    }
    pub(crate) fn current(tx: &Transaction<'_>, owner: &str) -> Result<Self> {
        tx.query_row(
            "SELECT plan,membership_revision,membership_started_at,membership_ends_at
            FROM accounts WHERE id=?",
            [owner],
            Self::from_row,
        )
        .optional()?
        .ok_or(Error::NotFound)
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Period {
    pub starts_at: i64,
    pub ends_at: i64,
}
pub(crate) fn period(tx: &Transaction<'_>, now: i64) -> Result<Period> {
    Ok(tx.query_row(
        "SELECT unixepoch(?1,'unixepoch','start of month'),
        unixepoch(?1,'unixepoch','start of month','+1 month')",
        [now],
        |r| {
            Ok(Period {
                starts_at: r.get(0)?,
                ends_at: r.get(1)?,
            })
        },
    )?)
}

/// Advance expiry decisions under the same exclusive owner as account and
/// operator reads. A failed audit write rolls back the clock and all changes.
/// The wall clock may move back, but a previously observed period cannot.
pub(crate) fn observe(tx: &Transaction<'_>, now: i64) -> Result<i64> {
    let before = high_water(tx)?;
    // A restore or correction can introduce a deadline at or behind a
    // previously observed instant. Never extend it until the next clock tick.
    let now = now.max(before);
    if now > before {
        tx.execute(
            "UPDATE membership_clock SET observed_at=? WHERE singleton=1",
            [now],
        )?;
    } else if !tx
        .prepare_cached("SELECT 1 FROM accounts WHERE membership_ends_at<=? LIMIT 1")?
        .exists([now])?
    {
        return Ok(before);
    }
    tx.execute(
        "INSERT INTO admin_events(occurred_at,action,outcome,subject_id,previous,current)
        SELECT membership_ends_at,'membership.expire','ok',id,plan,'free' FROM accounts
        WHERE membership_ends_at<=? ORDER BY membership_ends_at,id",
        [now],
    )?;
    tx.execute(
        "UPDATE accounts SET plan='free',membership_revision=membership_revision+1,
        membership_started_at=membership_ends_at,membership_ends_at=NULL
        WHERE membership_ends_at<=?",
        [now],
    )?;
    Ok(now)
}

pub(crate) fn high_water(tx: &Transaction<'_>) -> Result<i64> {
    Ok(tx.query_row(
        "SELECT observed_at FROM membership_clock WHERE singleton=1",
        [],
        |r| r.get(0),
    )?)
}

#[derive(Serialize)]
struct UsageSnapshot {
    #[serde(flatten)]
    counters: usage::Counters,
    as_of: i64,
}

#[derive(Serialize)]
pub(crate) struct Overview {
    #[serde(flatten)]
    membership: Membership,
    period: Option<Period>,
    // Only a reconciled Relay ledger can supply a usage snapshot.
    usage: Option<UsageSnapshot>,
    plans: [catalog::Offer; 3],
}

pub(crate) async fn overview(App(state): App<State>, session: Session) -> Result<Json<Overview>> {
    session
        .coordinated(&state, |tx, user, _, now, registry| {
            let current = Membership::current(tx, &user.id)?;
            let (period, observed_at) = if usage::trusted(tx, now)? {
                (Some(period(tx, now)?), now)
            } else {
                // Keep the last observed price even when a rollback suspends usage.
                (None, high_water(tx)?)
            };
            let usage = match &period {
                Some(p) => usage::read(tx, &user.id, p.starts_at)?.map(|details| UsageSnapshot {
                    counters: details.counters,
                    as_of: now,
                }),
                _ => None,
            };
            Ok(Json(Overview {
                membership: current,
                period,
                usage,
                plans: registry.plans.offers_at(observed_at),
            }))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    #[test]
    fn usage_month_is_utc_and_independent_of_membership_activation() {
        let mut db = Connection::open_in_memory().unwrap();
        let tx = db.transaction().unwrap();
        for (instant, start, end) in [
            ("2024-02-29T23:59:59Z", "2024-02-01", "2024-03-01"),
            ("2024-03-01T00:00:00Z", "2024-03-01", "2024-04-01"),
            ("2026-12-31T23:59:59Z", "2026-12-01", "2027-01-01"),
            ("2027-01-01T00:00:00Z", "2027-01-01", "2027-02-01"),
        ] {
            let seconds = |date: &str| {
                tx.query_row("SELECT unixepoch(?)", [date], |r| r.get::<_, i64>(0))
                    .unwrap()
            };
            assert_eq!(
                period(&tx, seconds(instant)).unwrap(),
                Period {
                    starts_at: seconds(start),
                    ends_at: seconds(end)
                }
            );
        }
    }
}
