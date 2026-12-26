//! An immutable per-boot assignment. The Server loads only the Relay's public
//! leaf certificate. SSH identity material stays outside this directory.

pub(super) use crate::assignment::Binding;
use crate::transport::{self, Files, Keys};
use crate::{
    error::{Error, Result},
    web::canonical_id,
};
use dn7_protocol::types::RelayId;
use serde::Deserialize;
use std::{collections::HashSet, net::SocketAddr, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub control: SocketAddr,
    pub terminal: SocketAddr,
    pub relay_id: RelayId,
    pub instance_id: String,
    #[serde(deserialize_with = "crate::json::objects")]
    pub bindings: Vec<Binding>,
}

impl Policy {
    pub fn url(&self) -> String {
        format!(
            "wss://{}{}",
            self.terminal,
            dn7_protocol::handshake::TERMINAL_PATH
        )
    }

    fn check(&self, origin: &str) -> Result<()> {
        canonical_id(&self.instance_id)?;
        let browser = url::Url::parse(origin).map_err(|_| Error::InvalidInput)?;
        let mut seen = HashSet::new();
        if [self.control, self.terminal]
            .iter()
            .any(|a| !a.ip().is_loopback() || a.port() == 0)
            || self.control == self.terminal
            || browser
                .host_str()
                .is_none_or(|host| host.trim_matches(['[', ']']) == self.terminal.ip().to_string())
            || self.bindings.len() > super::CAPACITY
            || !self.bindings.iter().all(|b| {
                b.valid()
                    && seen.insert(b.device_id)
                    && self.bindings.iter().all(|x| b.compatible(x))
            })
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

pub(crate) type Transport = transport::Transport<()>;

pub(super) fn load(
    dir: &Path,
    origin: &str,
    keys: &mut Keys,
) -> Result<(Policy, Transport, transport::Validity)> {
    let files = Files::open(dir)?;
    let policy: Policy = crate::json::read(&files.read("relay.json")?)?;
    policy.check(origin)?;
    let (transport, validity) = transport::relay(
        &files,
        policy.control,
        keys,
        dn7_protocol::handshake::CONTROL_PATH,
    )?;
    Ok((policy, transport, validity))
}
