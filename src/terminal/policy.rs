//! An immutable per-boot assignment. The Server loads only the Relay's public
//! leaf certificate. SSH identity material stays outside this directory.

use crate::transport::{self, Files, Keys};
use crate::{
    error::{Error, Result},
    validation,
    web::canonical_id,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use dn7_protocol::types::{AccountId, DeviceId, IdentityId, RelayId};
use rusqlite::{Transaction, params};
use serde::Deserialize;
use std::{collections::HashSet, net::SocketAddr, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub control: SocketAddr,
    pub terminal: SocketAddr,
    pub relay_id: RelayId,
    pub instance_id: String,
    pub bindings: Vec<Binding>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub owner_id: AccountId,
    pub device_id: DeviceId,
    pub device_version: i64,
    pub identity_id: IdentityId,
    pub identity_version: i64,
    pub host: String,
    pub port: std::num::NonZeroU16,
    pub username: String,
    pub kind: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub budget_ref: String,
}

impl Binding {
    /// Called inside a serialized transaction. The static mapping cannot turn
    /// an unlinked identity, a moved host or a stale approval into a grant.
    pub fn current(&self, tx: &Transaction<'_>) -> Result<bool> {
        Ok(tx.query_row(
            "SELECT EXISTS(
               SELECT 1 FROM devices d JOIN identities i
                 ON i.id=d.identity_id AND d.owner_id=i.owner_id
               WHERE d.owner_id=? AND d.id=? AND d.version=? AND d.host=? AND d.port=?
                 AND i.id=? AND i.version=? AND i.username=? AND i.kind=?)",
            params![
                self.owner_id.to_string(),
                self.device_id.to_string(),
                self.device_version,
                self.host,
                self.port.get(),
                self.identity_id.to_string(),
                self.identity_version,
                self.username,
                self.kind
            ],
            |row| row.get(0),
        )?)
    }

    fn valid(&self) -> bool {
        let fingerprint = self
            .fingerprint
            .strip_prefix("SHA256:")
            .and_then(|raw| STANDARD_NO_PAD.decode(raw).ok());
        let version = 1..=9_007_199_254_740_991;
        let printable =
            |s: &str| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic());
        version.contains(&self.device_version)
            && version.contains(&self.identity_version)
            && validation::host(&self.host).is_ok_and(|s| s == self.host)
            && validation::label(&self.username, 1, 64).is_ok_and(|s| s == self.username)
            && !self.username.chars().any(char::is_whitespace)
            && matches!(self.kind.as_str(), "private_key" | "password")
            && printable(&self.algorithm)
            && printable(&self.budget_ref)
            && fingerprint.is_some_and(|bytes| bytes.len() == 32)
    }
}

impl Policy {
    pub fn url(&self) -> String {
        format!("wss://{}/ws/v1/terminal", self.terminal)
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
            || !self
                .bindings
                .iter()
                .all(|b| b.valid() && seen.insert(b.device_id))
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

pub(crate) type Transport = transport::Transport<()>;

pub(super) fn load(dir: &Path, origin: &str, keys: &mut Keys) -> Result<(Policy, Transport)> {
    let files = Files::open(dir)?;
    let policy: Policy =
        serde_json::from_slice(&files.read("relay.json")?).map_err(|_| Error::InvalidInput)?;
    policy.check(origin)?;
    let mut transport = Transport::new(
        policy.control,
        keys,
        files.read("control-ca.der")?,
        files.read("control.der")?,
        files.read("control.key")?,
    )?;
    transport.pin(keys, files.read("instance.der")?, "/relay/v1/control", ())?;
    Ok((policy, transport))
}
