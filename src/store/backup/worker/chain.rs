//! Separately held, authenticated metering indexes. Export reads a single
//! queue snapshot. Listing and verification work without a queue, a live
//! Server, a writable spool or any access to the storage provider.
use super::super::{
    Batch, Environment, Error, Kind, Manifest, Result, archive, config::Config, envelope, private,
};
use super::{Destination, destination, status};
use orion::aead::{self, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashSet, fs, path::Path};
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

const LIMIT: usize = 16_384;
const MAX_INDEX: u64 = 4 * 1024 * 1024;
const PAGE: usize = 100;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Local,
    Verified,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: Uuid,
    created_ms: i64,
    digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    // Distinct from all existing sealed manifests and catalog markers.
    metering_index: u8,
    environment: Environment,
    dataset: Uuid,
    scope: Scope,
    #[serde(deserialize_with = "crate::json::objects")]
    ordered: Vec<Entry>,
}

impl Index {
    fn validate(&self, cfg: &Config) -> Result<()> {
        if self.metering_index != 1
            || self.environment != cfg.environment
            || self.dataset != cfg.dataset
        {
            return Err(Error::Integrity);
        }
        if self.ordered.is_empty() {
            return Err(Error::Incomplete);
        }
        if self.ordered.len() > LIMIT {
            return Err(Error::Limit);
        }
        let mut seen = HashSet::with_capacity(self.ordered.len());
        for e in &self.ordered {
            if e.id.is_nil() || e.created_ms <= 0 || !seen.insert(e.id) {
                return Err(Error::Integrity);
            }
        }
        Ok(())
    }
    fn batch(&self, e: &Entry) -> Batch {
        Batch {
            environment: self.environment,
            dataset: self.dataset,
            id: e.id,
            created_ms: e.created_ms,
            kind: Kind::Metering,
        }
    }
    fn summary(&self) -> Value {
        json!({"scope":self.scope,"batches":self.ordered.len(),
           "first":self.ordered.first().map(|e|self.batch(e)),
           "last":self.ordered.last().map(|e|self.batch(e)),
           "chain_verified":false,"source_checked":false,"remote_checked":false,"automatic_deletion":false})
    }
    fn open(cfg: &Config, key: &SecretKey, policy: &Path, index: &Path) -> Result<Self> {
        destination::check_input(cfg, policy, index, false)?;
        let bytes = private::read(index, MAX_INDEX)?;
        let clear = Zeroizing::new(aead::open(key, &bytes)?);
        let data: Self = crate::json::read(&clear).map_err(|_| Error::Integrity)?;
        data.validate(cfg)?;
        Ok(data)
    }
}

pub(super) fn export(cfg: &Config, key: &SecretKey, kind: &str, path: &Path) -> Result<Value> {
    let scope = match kind {
        "local" => Scope::Local,
        "verified" => Scope::Verified,
        _ => return Err(Error::Config),
    };
    let dest = Destination::new(cfg, path)?;
    // A 'verified' index can vouch for only a historically verified prefix.
    // No current existence, unexported events or later commits are implied.
    let index = status::inspect(cfg, key, |tx, _, bound| {
        if scope == Scope::Verified && !bound {
            return Err(Error::Incomplete);
        }
        let mut stmt = tx.prepare(
            "SELECT id,created_ms,digest,phase FROM jobs
           WHERE kind=1 AND phase>0 ORDER BY seq LIMIT ?",
        )?;
        let mut rows = stmt.query([(LIMIT + 1) as i64])?;
        let mut ordered = Vec::new();
        while let Some(row) = rows.next()? {
            let phase = row.get::<_, i64>(3)?;
            if !(super::catalog::LOCAL..=super::catalog::VERIFIED).contains(&phase) {
                return Err(Error::Integrity);
            }
            if scope == Scope::Verified && phase != super::catalog::VERIFIED {
                // A later verified job past an unverified one would hide a gap.
                if tx
                    .prepare(
                        "SELECT 1 FROM jobs WHERE kind=1 AND phase=5 AND seq>
                    (SELECT min(seq) FROM jobs WHERE kind=1 AND phase BETWEEN 1 AND 4)",
                    )?
                    .exists([])?
                {
                    return Err(Error::Integrity);
                }
                break;
            }
            if ordered.len() == LIMIT {
                return Err(Error::Limit);
            }
            ordered.push(Entry {
                id: Uuid::from_bytes(row.get(0)?),
                created_ms: row.get(1)?,
                digest: row.get(2)?,
            });
        }
        Ok(Index {
            metering_index: 1,
            environment: cfg.environment,
            dataset: cfg.dataset,
            scope,
            ordered,
        })
    })?;
    index.validate(cfg)?;
    let clear = Zeroizing::new(serde_json::to_vec(&index).map_err(|_| Error::Integrity)?);
    let bytes = aead::seal(key, &clear)?;
    if bytes.len() as u64 > MAX_INDEX {
        return Err(Error::Limit);
    }
    private::reserve(dest.parent, bytes.len() as u64, cfg.limits().floor)?;
    private::Scratch::new(dest.parent)?.save(&bytes, path)?;
    Ok(index.summary())
}

pub(super) fn list(
    cfg: &Config,
    key: &SecretKey,
    policy: &Path,
    path: &Path,
    start: &str,
) -> Result<Value> {
    let offset: usize = start.parse().map_err(|_| Error::Config)?;
    if offset.to_string() != start {
        return Err(Error::Config);
    }
    let index = Index::open(cfg, key, policy, path)?;
    if offset >= index.ordered.len() {
        return Err(Error::Config);
    }
    let end = (offset + PAGE).min(index.ordered.len());
    let mut report = index.summary();
    report["entries"] = json!(
        index.ordered[offset..end]
            .iter()
            .map(|e| index.batch(e))
            .collect::<Vec<_>>()
    );
    report["next"] = json!((end < index.ordered.len()).then_some(end));
    Ok(report)
}

fn exact_files(index: &Index, input: &Path) -> Result<()> {
    let mut files = HashSet::with_capacity(index.ordered.len() * 2);
    for e in &index.ordered {
        let b = index.batch(e);
        files.insert(b.blob(input));
        files.insert(b.proof(input));
    }
    for entry in fs::read_dir(input)? {
        if !files.remove(&entry?.path()) {
            return Err(Error::Integrity);
        }
    }
    if !files.is_empty() {
        return Err(Error::Incomplete);
    }
    Ok(())
}

pub(super) fn verify(
    cfg: &Config,
    key: &SecretKey,
    policy: &Path,
    path: &Path,
    input: &Path,
) -> Result<Value> {
    let index = Index::open(cfg, key, policy, path)?;
    destination::check_input(cfg, policy, input, true)?;
    destination::separate(input, path)?;
    exact_files(&index, input)?;
    let mut chain = archive::Chain::default();
    for entry in &index.ordered {
        let b = index.batch(entry);
        let bytes = private::read(&b.proof(input), envelope::MAX_MANIFEST as u64)?;
        let m = Manifest::parse(key, &bytes, b, cfg.limits().max_bytes)?;
        if m.stored_sha256 != entry.digest {
            return Err(Error::Integrity);
        }
        archive::verify_blob(key, &m, &b.blob(input))?;
        chain.append(m)?;
    }
    let (receipts, renewals, undated) = chain.counts();
    let mut report = index.summary();
    report["verification"] = json!("indexed_metering_prefix");
    report["chain_verified"] = json!(true);
    report["receipts"] = json!(receipts);
    report["renewals"] = json!(renewals);
    report["undated"] = json!(undated);
    Ok(report)
}
