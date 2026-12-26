//! Explicit, offline restoration from an isolated copy of one sealed pair.
#[cfg(test)]
mod tests;

use super::super::{
    Batch, Error, Kind, Manifest, Result, config::Config, envelope, private, transfer,
};
use super::Destination;
use orion::aead::SecretKey;
use serde_json::Value;
use std::{fs, path::Path};

pub(super) fn restore(
    policy: &Path,
    cfg: &Config,
    key: &SecretKey,
    batch: Batch,
    input: &Path,
    target: &Path,
) -> Result<Value> {
    let destination = Destination::new(cfg, target)?;
    destination.check_pair(policy, input)?;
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
    let plaintext = transfer::restore(cfg, key, &manifest, &blob, destination.parent)?;
    let mut report = destination.publish(plaintext, &manifest)?;
    report["verification"] = Value::from("single_pair");
    if batch.kind == Kind::Metering {
        report["chain_verified"] = Value::Bool(false);
    }
    Ok(report)
}
