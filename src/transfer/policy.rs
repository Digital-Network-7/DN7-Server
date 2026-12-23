//! File-specific operator approvals. Ordinary terminal permission never
//! entails read, list or publish permission on a remote filesystem.
use super::{CAPACITY, Registry};
use crate::{
    assignment::Binding,
    error::{Error, Result},
    terminal,
    transport::{self, Files, Keys, Validity},
    web::canonical_id,
};
use dn7_protocol::{
    transfer::v1::{CONTROL_PATH, Operation},
    types::{AccountId, ByteCount, DeviceId, IdentityId, RelayId},
};
use serde::Deserialize;
use std::{collections::HashSet, net::SocketAddr, num::NonZeroU16, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    control: SocketAddr,
    data: SocketAddr,
    relay_id: RelayId,
    instance_id: String,
    #[serde(deserialize_with = "crate::json::objects")]
    bindings: Vec<Permission>,
}

// Keep the configuration flat and reject duplicate and unknown fields before
// splitting the common target from the operation-specific authorization.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permission {
    owner_id: AccountId,
    device_id: DeviceId,
    device_version: i64,
    identity_id: IdentityId,
    identity_version: i64,
    host: String,
    port: NonZeroU16,
    username: String,
    kind: String,
    algorithm: String,
    fingerprint: String,
    #[serde(default)]
    require_owner_confirmation: bool,
    budget_ref: String,
    root_ref: String,
    operations: Vec<String>,
    max_bytes: ByteCount,
}

pub(super) struct Approval {
    pub target: Binding,
    pub root_ref: String,
    pub operations: Vec<Operation>,
    pub max_bytes: ByteCount,
}
pub(super) struct Policy {
    pub relay_id: RelayId,
    pub instance_id: String,
    pub addresses: [SocketAddr; 2],
    pub origin: String,
    pub bindings: Vec<Approval>,
    pub validity: Validity,
}

impl Permission {
    fn check(self) -> Result<Approval> {
        fn reference(s: &str) -> bool {
            (1..=128).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
                && !matches!(s, "." | "..")
        }
        let mut operations = Vec::new();
        for text in self.operations {
            let op = match text.as_str() {
                "download" => Operation::Download,
                "upload" => Operation::Upload,
                "list" => Operation::List,
                _ => return Err(Error::InvalidInput),
            };
            if operations.contains(&op) {
                return Err(Error::InvalidInput);
            }
            operations.push(op);
        }
        let target = Binding {
            owner_id: self.owner_id,
            device_id: self.device_id,
            device_version: self.device_version,
            identity_id: self.identity_id,
            identity_version: self.identity_version,
            host: self.host,
            port: self.port,
            username: self.username,
            kind: self.kind,
            algorithm: self.algorithm,
            fingerprint: self.fingerprint,
            require_owner_confirmation: self.require_owner_confirmation,
            budget_ref: self.budget_ref,
        };
        if target.host != "127.0.0.1"
            || target.kind != "private_key"
            || target.algorithm != "ssh-ed25519"
            || operations.is_empty()
            || !reference(&self.root_ref)
            || !reference(&target.budget_ref)
            || !target.valid()
        {
            return Err(Error::InvalidInput);
        }
        Ok(Approval {
            target,
            operations,
            root_ref: self.root_ref,
            max_bytes: self.max_bytes,
        })
    }
}

pub(crate) type Transport = transport::Transport<()>;

pub(crate) fn load(
    dir: &Path,
    origin: &str,
    terminals: &terminal::Registry,
    keys: &mut Keys,
) -> Result<(Registry, Transport)> {
    let files = Files::open(dir)?;
    let config: Config = crate::json::read(&files.read("transfer.json")?)?;
    canonical_id(&config.instance_id)?;
    let browser = url::Url::parse(origin).map_err(|_| Error::InvalidInput)?;
    let addresses = [config.control, config.data];
    if browser.scheme() != "https"
        || browser
            .host_str()
            .is_none_or(|s| s.trim_matches(['[', ']']) == config.data.ip().to_string())
        || config.data == config.control
        || config.data.port() == 443
        || addresses
            .iter()
            .any(|a| !a.ip().is_loopback() || a.port() == 0)
        || config.bindings.len() > CAPACITY
    {
        return Err(Error::InvalidInput);
    }
    let mut seen = HashSet::new();
    let bindings = config
        .bindings
        .into_iter()
        .map(Permission::check)
        .collect::<Result<Vec<_>>>()?;
    if !bindings.iter().all(|b| {
        seen.insert(b.target.device_id) && bindings.iter().all(|x| b.target.compatible(&x.target))
    }) || !terminals.compatible(
        &config.instance_id,
        &addresses,
        bindings.iter().map(|b| &b.target),
    ) {
        return Err(Error::InvalidInput);
    }
    for approval in &bindings {
        let target = &approval.target;
        dn7_protocol::transfer::enrollment::Binding {
            relay_id: config.relay_id,
            instance_id: &config.instance_id,
            data: config.data,
            control: config.control,
            origin,
            device_id: target.device_id,
            device_version: target.device_version as u64,
            identity_id: target.identity_id,
            identity_version: target.identity_version as u64,
            host: &target.host,
            port: target.port.get(),
            username: &target.username,
            kind: &target.kind,
            algorithm: &target.algorithm,
            fingerprint: &target.fingerprint,
            budget_ref: &target.budget_ref,
            operations: &approval.operations,
            max_bytes: approval.max_bytes,
        }
        .verify_authority(&approval.root_ref)
        .map_err(|_| Error::InvalidInput)?;
    }
    let (transport, validity) = transport::relay(&files, config.control, keys, CONTROL_PATH)?;
    let policy = Policy {
        relay_id: config.relay_id,
        instance_id: config.instance_id,
        addresses,
        origin: format!("https://{}", config.data),
        bindings,
        validity,
    };
    Ok((Registry::new(Some(policy))?, transport))
}
