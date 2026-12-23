//! An immutable per-boot assignment. The Server loads only the Relay's public
//! leaf certificate. SSH identity material stays outside this directory.

use crate::{
    error::{Error, Result},
    validation,
    web::canonical_id,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use dn7_protocol::types::{AccountId, DeviceId, IdentityId, RelayId};
use rusqlite::{Transaction, params};
use serde::Deserialize;
use std::{
    collections::HashSet, fs, net::SocketAddr, os::unix::fs::MetadataExt, path::Path, sync::Arc,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime},
        server::WebPkiClientVerifier,
    },
};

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

pub(super) struct Transport {
    pub address: SocketAddr,
    pub tls: TlsAcceptor,
    pub approved_leaf: Vec<u8>,
}

pub(super) fn load(dir: &Path, origin: &str) -> Result<(Policy, Transport)> {
    let metadata = dir.symlink_metadata().map_err(|_| Error::InvalidInput)?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(Error::InvalidInput);
    }
    let read = |name: &str| -> Result<Vec<u8>> {
        let path = dir.join(name);
        let metadata = path.symlink_metadata().map_err(|_| Error::InvalidInput)?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.len() == 0
            || metadata.len() > 256 * 1024
            || (name == "control.key" && metadata.mode() & 0o077 != 0)
        {
            return Err(Error::InvalidInput);
        }
        fs::read(path).map_err(|_| Error::InvalidInput)
    };
    let policy: Policy =
        serde_json::from_slice(&read("relay.json")?).map_err(|_| Error::InvalidInput)?;
    policy.check(origin)?;
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(read("control-ca.der")?))
        .map_err(|_| Error::InvalidInput)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| Error::InvalidInput)?;
    let approved_leaf = read("instance.der")?;
    verifier
        .verify_client_cert(
            &CertificateDer::from(approved_leaf.as_slice()),
            &[],
            UnixTime::now(),
        )
        .map_err(|_| Error::InvalidInput)?;
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidInput)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(read("control.der")?)],
            PrivatePkcs8KeyDer::from(read("control.key")?).into(),
        )
        .map_err(|_| Error::InvalidInput)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let transport = Transport {
        address: policy.control,
        tls: TlsAcceptor::from(Arc::new(tls)),
        approved_leaf,
    };
    Ok((policy, transport))
}
