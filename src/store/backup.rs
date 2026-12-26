//! Optional, out-of-process backup worker. The HTTP service never starts this
//! code or receives storage credentials. Public errors contain no remote text,
//! paths, key material, record contents or signed headers.
use serde::{Deserialize, Serialize};
use std::io;
use uuid::Uuid;

mod archive;
mod catalog;
mod config;
mod envelope;
mod private;
mod s3;
mod snapshot;
mod transfer;
mod worker;
pub use worker::execute;
#[cfg(test)]
pub(crate) use worker::rehearse_ledger;

/// Stable error categories suitable for unattended operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Config,
    Access,
    Busy,
    Space,
    Clock,
    Storage,
    Schema,
    Limit,
    Integrity,
    Transport,
    Remote,
    Authentication,
    NotFound,
    UploadExpired,
    InvalidPart,
    RemoteConflict,
    ObjectMissing,
    RepairRequired,
    Incomplete,
    Disabled,
}
type Result<T> = std::result::Result<T, Error>;

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        match value.kind() {
            io::ErrorKind::StorageFull => Self::Space,
            io::ErrorKind::PermissionDenied => Self::Access,
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData => Self::Integrity,
            _ => Self::Storage,
        }
    }
}
impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode;
        match value.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                #[cfg(test)]
                eprintln!("backup SQLite contention: {:?}", value.sqlite_error_code());
                Self::Busy
            }
            Some(ErrorCode::DiskFull) => Self::Space,
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Self::Integrity,
            _ => Self::Storage,
        }
    }
}
impl From<orion::errors::UnknownCryptoError> for Error {
    fn from(_: orion::errors::UnknownCryptoError) -> Self {
        Self::Integrity
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Environment {
    Test,
    Production,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(i64)]
enum Kind {
    Full = 0,
    Metering = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    environment: Environment,
    dataset: Uuid,
    id: Uuid,
    kind: Kind,
    created_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema: usize,
    records: u64,
    first_ms: Option<i64>,
    last_ms: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "dn7_protocol::strict::optional_object"
    )]
    range: Option<archive::Range>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    #[serde(deserialize_with = "crate::json::object")]
    batch: Batch,
    #[serde(deserialize_with = "crate::json::object")]
    inventory: Inventory,
    plain_bytes: u64,
    plain_sha256: [u8; 32],
    stored_bytes: u64,
    stored_sha256: [u8; 32],
}

#[cfg(test)]
pub(super) struct Temp(std::path::PathBuf);
#[cfg(test)]
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("dn7-backup-test-{}", Uuid::new_v4()));
        private::create_dir(&path).unwrap();
        Self(path)
    }
    fn child(&self, name: &str) -> std::path::PathBuf {
        let path = self.0.join(name);
        private::create_dir(&path).unwrap();
        path
    }
    fn database(&self) -> (std::path::PathBuf, rusqlite::Connection) {
        let path = self.child("data");
        let mut db = super::connect(&path).unwrap();
        super::migrate(&mut db).unwrap();
        (path, db)
    }
}
#[cfg(test)]
impl Drop for Temp {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
pub(super) trait Objects {
    // Publish a new object. Implementations must never replace an existing key.
    fn put(&self, key: &str, body: &[u8]) -> Result<()>;
    fn start(&self, key: &str) -> Result<String>;
    fn part(&self, key: &str, id: &str, number: u16, body: &[u8]) -> Result<String>;
    fn complete(&self, key: &str, id: &str, etags: &[String]) -> Result<()>;
    fn get_small(&self, key: &str, limit: usize) -> Result<Vec<u8>>;
    fn range(&self, key: &str, offset: u64, count: usize, total: u64) -> Result<Vec<u8>>;
}

fn now_ms() -> Result<i64> {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Clock)
}
