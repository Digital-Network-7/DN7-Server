//! Separate references to credentials and workload. Validation does not
//! require the live source database or a reachable remote during recovery.
use super::{Batch, Environment, Error, Kind, Result, private, snapshot::Limits};
use orion::aead::SecretKey;
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MIB: u64 = 1 << 20;
const MAX_CONFIG: u64 = 16384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub environment: Environment,
    pub dataset: Uuid,
    pub source: PathBuf,
    pub state: PathBuf,
    pub key_file: PathBuf,
    pub daily_archive: bool,
    pub full_interval_days: Option<u16>,
    pub utc_minute: u16,
    pub max_mib: u32,
    pub reserve_mib: u32,
    pub wal_growth_mib: u32,
    #[serde(default, deserialize_with = "dn7_protocol::strict::optional_object")]
    pub s3: Option<Storage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Storage {
    pub enabled: bool,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub credentials_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    pub access_key: String,
    pub secret_key: String,
}

impl Storage {
    pub(super) fn credentials(&self) -> Result<Credentials> {
        crate::json::read(&private::read(&self.credentials_file, MAX_CONFIG)?)
            .map_err(|_| Error::Config)
    }
    pub(super) fn target(&self) -> Result<[u8; 32]> {
        super::s3::target(&self.endpoint, &self.region, &self.bucket)?;
        let data = serde_json::to_vec(&[&self.endpoint, &self.region, &self.bucket, &self.prefix])
            .map_err(|_| Error::Config)?;
        Ok(digest(&SHA256, &data).as_ref().try_into().expect("SHA-256"))
    }
}

impl Config {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let info: Self =
            crate::json::read(&private::read(path, MAX_CONFIG)?).map_err(|_| Error::Config)?;
        info.check(path)?;
        Ok(info)
    }
    fn check(&self, path: &Path) -> Result<()> {
        private::directory(&self.state)?;
        let outside = |p: &Path| {
            p.is_absolute()
                && !p.starts_with(&self.source)
                && !p.starts_with(&self.state)
                && p.components()
                    .all(|part| !matches!(part, std::path::Component::ParentDir))
        };
        if self.dataset.is_nil()
            || !self.source.is_absolute()
            || self.source.starts_with(&self.state)
            || self.state.starts_with(&self.source)
            || self
                .source
                .components()
                .any(|p| matches!(p, std::path::Component::ParentDir))
            || !outside(path)
            || !outside(&self.key_file)
            || path == self.key_file
            || self.utc_minute >= 1440
            || self
                .full_interval_days
                .is_some_and(|days| !(1..=365).contains(&days))
            || !(1..=65536).contains(&self.max_mib)
            || self.reserve_mib == 0
            || self.wal_growth_mib == 0
        {
            return Err(Error::Config);
        }
        if let Some(s) = &self.s3
            && (!outside(&s.credentials_file)
                || s.credentials_file == path
                || s.credentials_file == self.key_file
                || s.prefix.len() > 200
                || !s.prefix.ends_with('/')
                || s.prefix[..s.prefix.len() - 1].split('/').any(|p| {
                    matches!(p, "" | "." | "..")
                        || !p
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                }))
        {
            return Err(Error::Config);
        }
        Ok(())
    }
    pub(super) fn key(&self) -> Result<SecretKey> {
        let bytes = private::read(&self.key_file, 32)?;
        if bytes.len() != 32 {
            return Err(Error::Config);
        }
        SecretKey::try_from(bytes.as_slice()).map_err(|_| Error::Config)
    }
    pub(super) fn limits(&self) -> Limits {
        Limits {
            max_bytes: u64::from(self.max_mib) * MIB,
            floor: u64::from(self.reserve_mib) * MIB,
            wal_growth: u64::from(self.wal_growth_mib) * MIB,
        }
    }
    pub(super) fn remote(&self) -> Result<&Storage> {
        self.s3
            .as_ref()
            .filter(|s| s.enabled)
            .ok_or(Error::Disabled)
    }
}

impl Batch {
    pub(super) fn key(&self, storage: &Storage) -> Result<String> {
        let env = match self.environment {
            Environment::Test => "test",
            Environment::Production => "production",
        };
        let kind = match self.kind {
            Kind::Full => "full",
            Kind::Metering => "metering",
        };
        let date = time::OffsetDateTime::from_unix_timestamp(self.created_ms / 1000)
            .map_err(|_| Error::Clock)?
            .date();
        if self.created_ms <= 0 || date.year() > 9999 {
            return Err(Error::Clock);
        }
        Ok(format!(
            "{}{env}/{}/{date}/{kind}/{}-{}",
            storage.prefix, self.dataset, self.created_ms, self.id
        ))
    }
}

#[cfg(test)]
impl super::Temp {
    pub(super) fn config(&self, source: PathBuf) -> Config {
        Config {
            environment: Environment::Test,
            dataset: super::snapshot::identity(&source).unwrap_or_else(|_| Uuid::new_v4()),
            source,
            state: self.child("state"),
            key_file: self.0.join("key"),
            daily_archive: true,
            full_interval_days: Some(1),
            utc_minute: 0,
            max_mib: 64,
            reserve_mib: 1,
            wal_growth_mib: 32,
            s3: Some(Storage {
                enabled: true,
                endpoint: "https://store.invalid".into(),
                region: "us-east-1".into(),
                bucket: "server-backups".into(),
                prefix: "test-server/".into(),
                credentials_file: self.0.join("credentials"),
            }),
        }
    }
}
