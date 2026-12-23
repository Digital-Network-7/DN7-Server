//! Stable public catalog, with optional private traffic policy. Unset
//! ceilings mean that no policy has been approved for that field.
use super::Plan;
use crate::{
    error::{Error, Result},
    transport::Files,
};
use dn7_protocol::types::ByteCount;
use serde::{Deserialize, Serialize};
use std::{io::ErrorKind, path::Path};

#[derive(Default, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    monthly_high_speed_bytes: Option<ByteCount>,
    overage_kbps: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Catalog {
    #[serde(deserialize_with = "crate::json::object")]
    free: Limits,
    #[serde(deserialize_with = "crate::json::object")]
    pro: Limits,
    #[serde(deserialize_with = "crate::json::object")]
    ultra: Limits,
}

#[derive(Serialize)]
pub(super) struct Offer {
    plan: Plan,
    monthly_fen: u32,
    yearly_fen: u32,
    speed_mbps: u32,
    priority: u8,
    #[serde(flatten)]
    limits: Limits,
}
pub(crate) struct Policy {
    pub bps: u32,
    pub priority: u8,
    pub monthly: u64,
    pub reduced_bps: Option<u32>,
}

impl Catalog {
    pub(crate) fn policy(&self, plan: Plan) -> Option<Policy> {
        let offer = self.offers().into_iter().find(|p| p.plan == plan)?;
        Some(Policy {
            bps: offer.speed_mbps * 1_000_000,
            priority: offer.priority,
            monthly: offer.limits.monthly_high_speed_bytes?.get(),
            reduced_bps: offer.limits.overage_kbps.map(|value| value * 1_000),
        })
    }
    pub(crate) fn load(data: &Path) -> Result<Self> {
        match data.join("membership.json").symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(Error::InvalidInput),
            Ok(_) => {}
        }
        let raw = Files::open(data)?.read("membership.json")?;
        let catalog: Self = crate::json::read(&raw)?;
        for item in catalog.offers() {
            if item
                .limits
                .overage_kbps
                .is_some_and(|rate| rate == 0 || rate >= item.speed_mbps * 1000)
            {
                return Err(Error::InvalidInput);
            }
        }
        Ok(catalog)
    }
    pub(super) fn offers(&self) -> [Offer; 3] {
        let offer = |plan, price, speed, priority, limits| Offer {
            plan,
            monthly_fen: price,
            yearly_fen: price * 10,
            speed_mbps: speed,
            priority,
            limits,
        };
        [
            offer(Plan::Free, 0, 10, 3, self.free),
            offer(Plan::Pro, 99, 30, 2, self.pro),
            offer(Plan::Ultra, 990, 30, 1, self.ultra),
        ]
    }
}
