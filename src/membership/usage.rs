//! A single authenticated read returns complete, descending UTC month
//! intervals. A missing evidence row and a proven zero remain distinct.
use super::{Period, high_water, period};
use crate::{
    State,
    account::Session,
    error::{Error, Result},
    metering,
};
use axum::{
    Json,
    extract::{RawQuery, State as App},
};
use dn7_protocol::types::ByteCount;
use rusqlite::Transaction;
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Counters {
    uploaded_bytes: ByteCount,
    downloaded_bytes: ByteCount,
    high_speed_bytes: ByteCount,
    reserved_bytes: ByteCount,
}

#[derive(Serialize)]
pub(super) struct Details {
    #[serde(flatten)]
    pub(super) counters: Counters,
    frozen_bytes: ByteCount,
}

#[derive(Serialize)]
struct Entry {
    #[serde(flatten)]
    interval: Period,
    usage: Option<Details>,
}

#[derive(Serialize)]
pub(crate) struct History {
    metering_enabled: bool,
    as_of: Option<i64>,
    periods: Vec<Entry>,
}

fn months(query: Option<&str>) -> Result<usize> {
    let Some(raw) = query else { return Ok(6) };
    let raw = raw.strip_prefix("limit=").ok_or(Error::InvalidInput)?;
    raw.parse::<usize>()
        .ok()
        .filter(|n| (1..=12).contains(n) && n.to_string() == raw)
        .ok_or(Error::InvalidInput)
}

pub(super) fn read(tx: &Transaction<'_>, owner: &str, start: i64) -> Result<Option<Details>> {
    Ok(metering::snapshot(tx, owner, start)?.map(|snapshot| {
        let month = snapshot.month;
        Details {
            counters: Counters {
                uploaded_bytes: ByteCount::new(month.known.up),
                downloaded_bytes: ByteCount::new(month.known.down),
                high_speed_bytes: ByteCount::new(month.known.high),
                reserved_bytes: ByteCount::new(month.reserved),
            },
            frozen_bytes: ByteCount::new(snapshot.frozen),
        }
    }))
}

pub(super) fn trusted(tx: &Transaction<'_>, now: i64) -> Result<bool> {
    if now < high_water(tx)? {
        return Ok(false);
    }
    metering::clock_trusted(tx, now)
}

fn build(
    tx: &Transaction<'_>,
    owner: &str,
    now: i64,
    limit: usize,
    metering_enabled: bool,
) -> Result<History> {
    if !trusted(tx, now)? {
        return Ok(History {
            metering_enabled,
            as_of: None,
            periods: Vec::new(),
        });
    }
    let mut periods = Vec::with_capacity(limit);
    let mut at = now;
    for _ in 0..limit {
        let interval = period(tx, at)?;
        at = interval
            .starts_at
            .checked_sub(1)
            .ok_or(Error::Unavailable)?;
        let usage = read(tx, owner, interval.starts_at)?;
        periods.push(Entry { interval, usage });
    }
    Ok(History {
        metering_enabled,
        as_of: Some(now),
        periods,
    })
}

pub(crate) async fn history(
    App(state): App<State>,
    session: Session,
    RawQuery(query): RawQuery,
) -> Result<Json<History>> {
    let limit = months(query.as_deref())?;
    session
        .coordinated(&state, move |tx, user, _, now, registry| {
            build(tx, &user.id, now, limit, registry.metering.enabled()).map(Json)
        })
        .await
}
