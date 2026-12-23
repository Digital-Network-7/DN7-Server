//! Static operator approvals must cover the exact owners and budget names
//! on each configured data plane. No client supplies an account identifier.
use super::{Registry, Service};
use crate::{
    error::{Error, Result},
    terminal, transfer,
    transport::{self, Files, Keys, Validity},
};
use dn7_protocol::{
    metering::v1::{self, InstanceId, Open, Overage},
    types::{AccountId, ByteCount, RelayId, UtcTimestamp},
};
use serde::{Deserialize, Deserializer};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    control: SocketAddr,
    #[serde(deserialize_with = "crate::json::objects")]
    instances: Vec<Instance>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Instance {
    relay_id: RelayId,
    instance_id: InstanceId,
    #[serde(deserialize_with = "crate::json::objects")]
    budgets: Vec<Budget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Budget {
    pub owner_id: AccountId,
    pub budget_ref: String,
    pub bps: u32,
    pub burst_bytes: ByteCount,
    pub high_bytes: ByteCount,
    #[serde(default, deserialize_with = "overage")]
    pub overage: Option<Overage>,
    pub expires_at: UtcTimestamp,
}

fn overage<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<Option<Overage>, D::Error> {
    crate::json::object(de).map(Some)
}

impl Budget {
    fn valid(&self) -> bool {
        let burst =
            |bps: u32, size: ByteCount| size.get() != 0 && size.get() <= u64::from(bps / 32);
        burst(self.bps, self.burst_bytes)
            && (self.high_bytes.get() != 0 || self.overage.is_some())
            && self
                .overage
                .is_none_or(|o| o.bps <= self.bps && burst(o.bps, o.burst_bytes))
    }
}

pub(super) struct Policy {
    pub open: Open,
    pub service: Service,
    pub validity: Validity,
    pub budgets: Vec<Budget>,
}
pub(crate) type Transport = transport::Transport<Open>;

fn check_name(leaf: &[u8], id: InstanceId) -> Result<()> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf).map_err(|_| Error::InvalidInput)?;
    let mut names = cert.subject().iter_common_name();
    let name = names
        .next()
        .and_then(|n| n.as_str().ok())
        .ok_or(Error::InvalidInput)?;
    if names.next().is_some() || name != format!("{id}.meter") {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub(crate) fn load(
    dir: &Path,
    keys: &mut Keys,
    terminals: &terminal::Registry,
    transfers: &transfer::Registry,
) -> Result<(Registry, Transport)> {
    let files = Files::open(dir)?;
    let cfg: Config = crate::json::read(&files.read("metering.json")?)?;
    let mut expected = Vec::new();
    if let Some(role) = terminals.meter_profile() {
        expected.push((Service::Terminal, role))
    }
    if let Some(role) = transfers.meter_profile() {
        expected.push((Service::Files, role))
    }
    if cfg.control.ip() != Ipv4Addr::LOCALHOST
        || cfg.control.port() < 1024
        || expected.is_empty()
        || cfg.instances.len() != expected.len()
        || !terminals.compatible("", &[cfg.control], std::iter::empty())
        || !transfers.compatible("", &[cfg.control])
    {
        return Err(Error::InvalidInput);
    }
    let ca = files.read("control-ca.der")?;
    let leaf = files.read("control.der")?;
    let window = Validity::read(&ca)?.intersect(Validity::read(&leaf)?);
    let mut endpoint = Transport::tls13(cfg.control, keys, ca, leaf, files.read("control.key")?)?;
    let mut policies = HashMap::new();
    for instance in cfg.instances {
        let id = instance.instance_id;
        let open = Open {
            relay_id: instance.relay_id,
            instance_id: id,
        };
        let index = expected
            .iter()
            .position(|(_, (relay, instance, _))| {
                *relay == open.relay_id && *instance == id.to_string()
            })
            .ok_or(Error::InvalidInput)?;
        let (service, (_, _, bindings)) = expected.swap_remove(index);
        let mut required = bindings
            .into_iter()
            .map(|b| (b.owner_id, b.budget_ref.as_str()))
            .collect::<HashSet<_>>();
        if required.is_empty()
            || required.len() != instance.budgets.len()
            || instance.budgets.iter().any(|spec| {
                !spec.valid() || !required.remove(&(spec.owner_id, spec.budget_ref.as_str()))
            })
        {
            return Err(Error::InvalidInput);
        }
        let peer = files.read(&format!("{id}.der"))?;
        check_name(&peer, id)?;
        let validity = window.intersect(Validity::read(&peer)?);
        endpoint.pin(keys, peer, v1::CONTROL_PATH, open)?;
        let policy = Policy {
            open,
            service,
            validity,
            budgets: instance.budgets,
        };
        if policies.insert(id, policy).is_some() {
            return Err(Error::InvalidInput);
        }
    }
    Ok((Registry::new(policies), endpoint))
}
