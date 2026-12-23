//! Shared immutable host approvals. A matching ID alone never authorizes a dial.
use crate::{error::Result, validation};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use dn7_protocol::types::{AccountId, DeviceId, IdentityId};
use rusqlite::{Transaction, params};
use serde::Deserialize;

#[derive(Deserialize, Clone, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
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
    #[serde(default)]
    pub require_owner_confirmation: bool,
    pub budget_ref: String,
}

impl Binding {
    /// Called inside a serialized transaction. The static mapping cannot turn
    /// an unlinked identity, a moved host or a stale approval into a grant.
    pub fn current(&self, tx: &Transaction<'_>) -> Result<bool> {
        Ok(self.matches_inventory(tx)? && crate::host_keys::permits(tx, self)?)
    }

    pub(crate) fn matches_inventory(&self, tx: &Transaction<'_>) -> Result<bool> {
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

    pub(crate) fn valid(&self) -> bool {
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
            && (!self.require_owner_confirmation || self.algorithm == "ssh-ed25519")
            && printable(&self.budget_ref)
            && fingerprint.is_some_and(|bytes| bytes.len() == 32)
    }
}

impl Binding {
    /// One budget per account across both data planes. Identical devices
    /// must also agree on the exact destination and credential references.
    pub(crate) fn compatible(&self, other: &Self) -> bool {
        (self.owner_id == other.owner_id) == (self.budget_ref == other.budget_ref)
            && (self.device_id != other.device_id || self == other)
    }
}

/// A delayed reply must not cross either the login or certificate deadline,
/// even if the SQLite writer or a network send is temporarily blocked.
pub(crate) fn window(
    tx: &Transaction<'_>,
    owner: &str,
    login: ring::digest::Digest,
    peer: crate::transport::Validity,
) -> Result<crate::transport::Validity> {
    let (start, end) = tx.query_row(
        "SELECT issued_at,expires_at FROM browser_sessions WHERE token_hash=? AND owner_id=?",
        params![login.as_ref(), owner],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let session = crate::transport::Validity::seconds(start, end)
        .map_err(|_| crate::error::Error::Unauthorized)?;
    Ok(peer.intersect(session))
}
