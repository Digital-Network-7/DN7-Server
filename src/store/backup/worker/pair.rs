//! Explicit, offline restoration from an isolated copy of one sealed pair.
#[cfg(test)]
mod tests;

use super::super::{
    Batch, Error, Kind, Manifest, Result, config::Config, envelope, private, transfer,
};
use orion::aead::SecretKey;
use serde_json::Value;
use std::{fs, io::ErrorKind, os::unix::fs::MetadataExt, path::Path};

fn overlaps(a: &Path, b: &Path) -> bool {
    // Even a missing source has a reserved name. A case-only distinction
    // is not portable to a recovery host with a case-insensitive volume.
    a.iter()
        .zip(b)
        .all(|(left, right)| match (left.to_str(), right.to_str()) {
            (Some(a), Some(b)) => a == b || a.to_uppercase() == b.to_uppercase(),
            _ => left == right,
        })
}

// Check identities as well as spellings, including alternate names for
// existing directories that a filesystem may normalize differently.
fn outside(path: &Path, protected: &Path) -> Result<()> {
    let root = match protected.symlink_metadata() {
        Ok(info) => (info.dev(), info.ino()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for ancestor in path.ancestors() {
        match ancestor.symlink_metadata() {
            Ok(info) if (info.dev(), info.ino()) == root => return Err(Error::Access),
            Ok(_) => (),
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

// A disaster recovery host need not have a live source directory. Reject
// aliases even if only an ancestor of that configured path still exists.
fn check_source(source: &Path) -> Result<()> {
    for path in source.ancestors() {
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Ok(info) if info.is_dir() && path.canonicalize()?.as_os_str() == path.as_os_str() => {
                return Ok(());
            }
            _ => break,
        }
    }
    Err(Error::Access)
}

fn check_paths(policy: &Path, cfg: &Config, input: &Path, target: &Path) -> Result<()> {
    private::directory(input)?;
    check_source(&cfg.source)?;
    let parent = target.parent().ok_or(Error::Access)?;
    let name = target.file_name().ok_or(Error::Access)?;
    if parent.join(name).as_os_str() != target.as_os_str()
        || overlaps(input, target)
        || [&cfg.source, &cfg.state, &cfg.key_file]
            .into_iter()
            .map(|p| p.as_path())
            .chain([policy])
            .chain(cfg.s3.iter().map(|s| s.credentials_file.as_path()))
            .any(|p| overlaps(input, p) || overlaps(target, p))
        || !matches!(target.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound)
    {
        return Err(Error::Access);
    }
    private::directory(parent)?;
    outside(parent, input)?;
    for protected in [&cfg.source, &cfg.state] {
        outside(parent, protected)?;
        outside(input, protected)?;
        outside(protected, input)?;
    }
    Ok(())
}

pub(super) fn restore(
    policy: &Path,
    cfg: &Config,
    key: &SecretKey,
    batch: Batch,
    input: &Path,
    target: &Path,
) -> Result<Value> {
    check_paths(policy, cfg, input, target)?;
    let blob = batch.blob(input);
    let proof = batch.proof(input);
    for entry in fs::read_dir(input)? {
        let path = entry?.path();
        if path != blob && path != proof {
            return Err(Error::Config);
        }
    }
    let bytes = private::read(&proof, envelope::MAX_MANIFEST as u64)?;
    let manifest = Manifest::parse(key, &bytes, batch, cfg.limits().max_bytes)?;

    // No catalog, worker lock, remote or source is opened. Only the new
    // target's private parent can hold plaintext during verification.
    let parent = target.parent().ok_or(Error::Access)?;
    let plaintext = transfer::restore(cfg, key, &manifest, &blob, parent)?;
    private::create_dir(target)?;
    // The filesystem can finally resolve aliases for a previously missing
    // source. Never install plaintext under such an alias.
    if let Err(e) = outside(&cfg.source, target) {
        fs::remove_dir(target)?;
        return Err(e);
    }
    let mut report = super::publish(plaintext, &manifest, target)?;
    report["verification"] = Value::from("single_pair");
    if batch.kind == Kind::Metering {
        report["chain_verified"] = Value::Bool(false);
    }
    Ok(report)
}
