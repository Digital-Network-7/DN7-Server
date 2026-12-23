//! Static approval joins one immutable enrollment slot to one separately
//! authenticated standby peer on the trusted Relay.
use super::Registry;
use crate::{
    agent,
    error::{Error, Result},
    json::Object,
    terminal, transfer,
    transport::{self, Files, Keys, Validity},
};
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
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    relay_id: RelayId,
    instance_id: InstanceId,
    standby: String,
    control: SocketAddr,
    peers: Vec<Object<Peer>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    installation_id: RequestId,
    peer_id: PeerId,
}

pub(super) struct Policy {
    pub relay_id: RelayId,
    pub instance_id: InstanceId,
    pub url: String,
    pub validity: Validity,
    pub peers: HashMap<RequestId, PeerId>,
    pub key: hmac::Key,
}

pub(crate) type Transport = transport::Transport<()>;

pub(crate) fn load(
    dir: &Path,
    keys: &mut Keys,
    agents: &agent::Policy,
    agent_address: SocketAddr,
    terminals: &terminal::Registry,
    transfers: &transfer::Registry,
) -> Result<(Registry, Transport)> {
    let files = Files::open(dir)?;
    let Object(cfg): Object<Config> =
        serde_json::from_slice(&files.read("routes.json")?).map_err(|_| Error::InvalidInput)?;
    let instance = cfg.instance_id.to_string();
    let url = format!("wss://{}{}", cfg.standby, v1::STANDBY_PATH);
    let standby = v1::standby_endpoint(&url).map_err(|_| Error::InvalidInput)?;
    let addresses = [cfg.control, standby];
    if cfg.peers.is_empty()
        || cfg.peers.len() > agents.len()
        || cfg.control == standby
        || addresses.contains(&agent_address)
        || !terminals.compatible(&instance, &addresses, std::iter::empty())
        || !transfers.compatible(&instance, &addresses)
    {
        return Err(Error::InvalidInput);
    }
    let mut peers = HashMap::new();
    let mut ids = HashSet::new();
    for Object(peer) in cfg.peers {
        let slot = peer.installation_id;
        if !agents.contains_key(&slot) {
            return Err(Error::InvalidInput);
        }
        if !ids.insert(peer.peer_id) || peers.insert(slot, peer.peer_id).is_some() {
            return Err(Error::InvalidInput);
        }
    }
    let (transport, validity) = transport::relay(&files, cfg.control, keys, v1::CONTROL_PATH)?;
    let policy = Policy {
        relay_id: cfg.relay_id,
        instance_id: cfg.instance_id,
        url,
        peers,
        validity,
        key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map_err(|_| Error::Unavailable)?,
    };
    Ok((Registry::new(policy), transport))
}
