//! Each local Relay has a separate listener and approved installation map.
//! Nothing in an Agent frame supplies a host, CA, node partition or key.
use super::{Registry, placement::Retirement};
use crate::{
    agent,
    error::{Error, Result},
    terminal, transfer,
    transport::{self, Files, Keys, Validity},
};
use dn7_policy::networks::Region;
use dn7_protocol::{
    route::v1::{self, InstanceId, PeerId},
    types::{RelayId, RequestId},
};
use ring::{hmac, rand::SystemRandom};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    relay_id: RelayId,
    instance_id: InstanceId,
    standby: String,
    #[serde(default, deserialize_with = "explicit")]
    expires_at: Option<u64>,
    #[serde(default, deserialize_with = "explicit")]
    region: Option<Region>,
    #[serde(default)]
    alternates: Vec<RelayId>,
    control: SocketAddr,
    #[serde(default, deserialize_with = "explicit")]
    network_control: Option<SocketAddr>,
    #[serde(deserialize_with = "crate::json::objects")]
    peers: Vec<Peer>,
}

fn explicit<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    installation_id: RequestId,
    peer_id: PeerId,
    #[serde(default, deserialize_with = "path_measurement")]
    path: Option<Measurement>,
}

/// A comparable operator measurement for this installation and this node.
/// Never treat the Server-to-Relay handshake as the device's end-to-end RTT.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurement {
    rtt_us: u32,
    observed_ms: i64,
    valid_until_ms: i64,
}

fn path_measurement<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Measurement>, D::Error> {
    crate::json::object(d).map(Some)
}

impl Measurement {
    fn sample(&self) -> Result<Option<(Duration, Validity)>> {
        if !(1..=60_000_000).contains(&self.rtt_us)
            || self.observed_ms <= 0
            || self.valid_until_ms > 253_402_300_799_999
            || !(1..=300_000).contains(&self.valid_until_ms.saturating_sub(self.observed_ms))
        {
            return Err(Error::InvalidInput);
        }
        let now = Instant::now();
        let ms = crate::capacity::now_ms()?;
        if ms < self.observed_ms || ms >= self.valid_until_ms {
            return Ok(None);
        }
        Ok(Some((
            Duration::from_micros(self.rtt_us.into()),
            Validity::milliseconds(ms, self.valid_until_ms, now)?,
        )))
    }
}

pub(super) struct Policy {
    pub retirement: Retirement,
    pub instance_id: InstanceId,
    pub url: String,
    pub validity: Validity,
    pub region: Option<Region>,
    pub network_control: Option<Validity>,
    pub peers: HashMap<RequestId, PeerId>,
    samples: HashMap<RequestId, (Duration, Validity)>,
    pub key: hmac::Key,
}

impl Policy {
    pub fn latency(&self, slot: RequestId, now: Instant) -> Option<Duration> {
        self.samples
            .get(&slot)
            .filter(|(_, v)| v.live(now))
            .map(|(rtt, _)| *rtt)
    }
}

pub(crate) type Transport = transport::Transport<RelayId>;

pub(crate) struct Listeners {
    pub registry: Registry,
    pub routes: Vec<Transport>,
    pub networks: Vec<crate::networks::link::Endpoint>,
}

pub(crate) fn load(
    dir: &Path,
    keys: &mut Keys,
    agents: &agent::Policy,
    agent_address: SocketAddr,
    terminals: &terminal::Registry,
    transfers: &transfer::Registry,
) -> Result<Listeners> {
    let primary = Files::open(dir)?;
    let mut root: Config = crate::json::read(&primary.read("routes.json")?)?;
    let first = root.relay_id;
    let alternates = std::mem::take(&mut root.alternates);
    if alternates.len() > 98 {
        return Err(Error::InvalidInput);
    }
    let multi = !alternates.is_empty();
    let mut primary = Some(root);
    let mut policies = HashMap::new();
    let mut transports = Vec::new();
    let mut networks = Vec::new();
    let mut addresses = HashSet::from([agent_address]);
    let mut instances = HashSet::new();
    let mut ids = HashSet::new();
    let mut partitions = HashMap::new();
    for id in std::iter::once(first).chain(alternates) {
        if policies.contains_key(&id) {
            return Err(Error::InvalidInput);
        }
        // No input other than a canonical typed UUID can select a child.
        let path = if id == first {
            dir.to_owned()
        } else {
            dir.join(id.to_string())
        };
        let files = Files::open(&path)?;
        let cfg: Config = match primary.take() {
            Some(profile) => profile,
            None => crate::json::read(&files.read("routes.json")?)?,
        };
        if cfg.relay_id != id
            || (id != first && !cfg.alternates.is_empty())
            || (multi && cfg.region.is_none())
            || !instances.insert(cfg.instance_id)
        {
            return Err(Error::InvalidInput);
        }
        let instance = cfg.instance_id.to_string();
        let url = format!("wss://{}{}", cfg.standby, v1::STANDBY_PATH);
        let standby = v1::standby_endpoint(&url).map_err(|_| Error::InvalidInput)?;
        let pair = [cfg.control, standby];
        if cfg.peers.is_empty()
            || cfg.peers.len() > agents.len()
            || !addresses.insert(cfg.control)
            || !addresses.insert(standby)
            || !terminals.compatible(&instance, &pair, std::iter::empty())
            || !transfers.compatible(&instance, &pair)
        {
            return Err(Error::InvalidInput);
        }
        let network_control = if let Some(address) = cfg.network_control {
            if !addresses.insert(address)
                || !terminals.compatible(&instance, &[address], std::iter::empty())
                || !transfers.compatible(&instance, &[address])
            {
                return Err(Error::InvalidInput);
            }
            let carrier = dn7_protocol::network::v1::Carrier {
                relay_id: id,
                instance_id: cfg.instance_id,
                region: cfg.region.ok_or(Error::InvalidInput)?,
            };
            let (endpoint, lifetime) =
                crate::networks::link::load(&path.join("network"), address, carrier, keys)?;
            networks.push(endpoint);
            Some(lifetime)
        } else {
            None
        };
        let mut peers = HashMap::new();
        let mut samples = HashMap::new();
        for peer in cfg.peers {
            let slot = peer.installation_id;
            if !agents.contains_key(&slot)
                || !ids.insert(peer.peer_id)
                || peers.insert(slot, peer.peer_id).is_some()
                || partitions
                    .insert(slot, cfg.region)
                    .is_some_and(|prior| prior != cfg.region)
            {
                return Err(Error::InvalidInput);
            }
            if let Some(sample) = peer.path
                && let Some(path) = sample.sample()?
            {
                samples.insert(slot, path);
            }
        }
        let (endpoint, validity) =
            transport::relay_as(&files, cfg.control, keys, v1::CONTROL_PATH, id)?;
        policies.insert(
            id,
            Policy {
                retirement: Retirement::new(id, cfg.expires_at)?,
                instance_id: cfg.instance_id,
                url,
                peers,
                region: cfg.region,
                network_control,
                samples,
                validity,
                key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                    .map_err(|_| Error::Unavailable)?,
            },
        );
        transports.push(endpoint);
    }
    Ok(Listeners {
        registry: Registry::new(first, policies),
        routes: transports,
        networks,
    })
}

#[cfg(test)]
pub(super) fn test_policy(
    route: dn7_protocol::route::v1::Route,
    slot: RequestId,
    end: u64,
) -> Policy {
    Policy {
        retirement: Retirement::new(route.relay_id, Some(end)).unwrap(),
        instance_id: route.instance_id,
        url: String::new(),
        validity: Validity::seconds(0, end as i64 + 1000).unwrap(),
        region: None,
        network_control: None,
        peers: HashMap::from([(slot, route.peer_id)]),
        samples: HashMap::new(),
        key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).unwrap(),
    }
}
