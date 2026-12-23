//! Operator-provisioned slots. Each local installation has two distinct
//! client credentials. Only the public leaf certificates live on Server.
use super::CAPACITY;
pub(super) use crate::transport::Validity;
use crate::{
    error::{Error, Result},
    transport::{self, Files, Fingerprint, Keys, fingerprint},
};
use dn7_protocol::types::RequestId;
use serde::Deserialize;
use std::{collections::HashMap, net::SocketAddr, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    installations: Vec<RequestId>,
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Enrollment,
    Control,
}

#[derive(Clone, Copy)]
pub(crate) struct Peer {
    pub(super) slot: RequestId,
    pub(super) role: Role,
}

#[derive(Clone, Copy)]
pub(super) struct Pin {
    pub(super) validity: Validity,
    pub(super) leaf: Fingerprint,
    pub(super) key: Fingerprint,
}

#[derive(Clone, Copy)]
pub(crate) struct Installation {
    pub(super) enrollment: Pin,
    pub(super) control: Pin,
}
impl Installation {
    pub(super) fn pairing_validity(self) -> Validity {
        self.control.validity.intersect(self.enrollment.validity)
    }
}
pub(crate) type Policy = HashMap<RequestId, Installation>;
pub(crate) type Transport = transport::Transport<Peer>;

pub(crate) fn load(dir: &Path, keys: &mut Keys) -> Result<(Policy, Transport)> {
    let files = Files::open(dir)?;
    let cfg: Config =
        serde_json::from_slice(&files.read("agent.json")?).map_err(|_| Error::InvalidInput)?;
    if !(1..=CAPACITY).contains(&cfg.installations.len()) {
        return Err(Error::InvalidInput);
    }
    let ca = files.read("agent-ca.der")?;
    let server = files.read("server.der")?;
    let server_validity = Validity::read(&ca)?.intersect(Validity::read(&server)?);
    let mut transport = Transport::new(cfg.listen, keys, ca, server, files.read("server.key")?)?;
    let mut slots = HashMap::new();
    for slot in cfg.installations {
        let mut pin = |role, filename: &str, path| -> Result<Pin> {
            let cert = files.read(&format!("{slot}.{filename}.der"))?;
            Ok(Pin {
                validity: server_validity.intersect(Validity::read(&cert)?),
                leaf: fingerprint(&cert),
                key: transport.pin(keys, cert, path, Peer { slot, role })?,
            })
        };
        let enrollment = pin(Role::Enrollment, "enrollment", "/agent/v1/enrollment")?;
        let control = pin(Role::Control, "control", "/agent/v1/control")?;
        if slots
            .insert(
                slot,
                Installation {
                    enrollment,
                    control,
                },
            )
            .is_some()
        {
            return Err(Error::InvalidInput);
        }
    }
    Ok((slots, transport))
}
