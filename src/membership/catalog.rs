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

// First second at the regular price, 2027-07-01 00:00:00 Beijing time (UTC+8).
const PRO_DISCOUNT_END: i64 = 1_814_371_200;

#[derive(Serialize)]
pub(super) struct Offer {
    #[serde(flatten)]
    tier: Tier,
    monthly_fen: u32,
    yearly_fen: u32,
}

#[derive(Serialize)]
struct Tier {
    plan: Plan,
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
        let tier = self.tiers().into_iter().find(|p| p.plan == plan)?;
        Some(Policy {
            bps: tier.speed_mbps * 1_000_000,
            priority: tier.priority,
            monthly: tier.limits.monthly_high_speed_bytes?.get(),
            reduced_bps: tier.limits.overage_kbps.map(|value| value * 1_000),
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
        for item in catalog.tiers() {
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
    fn tiers(&self) -> [Tier; 3] {
        const PLANS: [Plan; 3] = [Plan::Free, Plan::Pro, Plan::Ultra];
        // Both public Mbps and the V1 u32 bits/s field must be exact.
        const {
            let mut i = 0;
            while i < PLANS.len() {
                let rate = PLANS[i].entitlement().peak_bps();
                assert!(rate > 0 && rate <= u32::MAX as u64 && rate.is_multiple_of(1_000_000));
                i += 1;
            }
        }
        PLANS.map(|plan| {
            let policy = plan.entitlement();
            Tier {
                plan,
                speed_mbps: policy.peak_bps() as u32 / 1_000_000,
                priority: policy.priority(),
                limits: match plan {
                    Plan::Free => self.free,
                    Plan::Pro => self.pro,
                    Plan::Ultra => self.ultra,
                },
            }
        })
    }

    pub(super) fn offers_at(&self, observed_at: i64) -> [Offer; 3] {
        self.tiers().map(|tier| {
            let monthly_fen = match tier.plan {
                Plan::Free => 0,
                Plan::Pro if observed_at < PRO_DISCOUNT_END => 99,
                Plan::Pro => 299,
                Plan::Ultra => 990,
            };
            Offer {
                tier,
                monthly_fen,
                yearly_fen: monthly_fen * 10,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn catalog_and_traffic_grants_match_the_core_policy() {
        use dn7_policy::networks::Tier as Entitlement;
        let limits = Limits {
            monthly_high_speed_bytes: Some(ByteCount::new(123)),
            overage_kbps: Some(1000),
        };
        let catalog = Catalog {
            free: limits,
            pro: limits,
            ultra: limits,
        };
        let expected = [Entitlement::Free, Entitlement::Pro, Entitlement::Ultra];
        for (offer, policy) in catalog.offers_at(0).into_iter().zip(expected) {
            let tier = offer.tier;
            let traffic = catalog.policy(tier.plan).unwrap();
            assert_eq!(u64::from(tier.speed_mbps) * 1_000_000, policy.peak_bps());
            assert_eq!(tier.priority, policy.priority());
            assert_eq!(u64::from(traffic.bps), policy.peak_bps());
            assert_eq!(traffic.priority, policy.priority());
            assert_eq!(traffic.monthly, 123);
            assert_eq!(traffic.reduced_bps, Some(1_000_000));
        }
    }

    #[test]
    fn pro_discount_ends_at_midnight_in_beijing() {
        let db = Connection::open_in_memory().unwrap();
        let catalog = Catalog::default();
        for (instant, monthly, yearly) in [
            ("2027-06-30T23:59:59+08:00", 99, 990),
            ("2027-07-01T00:00:00+08:00", 299, 2990),
            ("2027-07-01T00:00:01+08:00", 299, 2990),
        ] {
            let at = db
                .query_row("SELECT unixepoch(?)", [instant], |r| r.get(0))
                .unwrap();
            let [free, pro, ultra] = catalog.offers_at(at);
            assert_eq!((free.monthly_fen, free.yearly_fen), (0, 0));
            assert_eq!((pro.monthly_fen, pro.yearly_fen), (monthly, yearly));
            assert_eq!((ultra.monthly_fen, ultra.yearly_fen), (990, 9900));
        }
    }
}
