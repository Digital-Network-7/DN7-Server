//! Shared isolation and no-replace publication for all restore commands.
use super::super::{Error, Kind, Manifest, Result, config::Config, private};
use serde_json::{Value, json};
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

fn protected(cfg: &Config) -> impl Iterator<Item = &Path> {
    [cfg.source.as_path(), &cfg.state, &cfg.key_file]
        .into_iter()
        .chain(cfg.s3.iter().map(|s| s.credentials_file.as_path()))
}

/// Reject a recovery input in any managed tree, even when the queue and
/// source database have disappeared and only their configured paths remain.
pub(super) fn check_input(
    cfg: &Config,
    policy: &Path,
    input: &Path,
    directory: bool,
) -> Result<()> {
    check_source(&cfg.source)?;
    let dir = if directory {
        input
    } else {
        let parent = input.parent().ok_or(Error::Access)?;
        if parent
            .join(input.file_name().ok_or(Error::Access)?)
            .as_os_str()
            != input.as_os_str()
        {
            return Err(Error::Access);
        }
        parent
    };
    private::directory(dir)?;
    if protected(cfg).chain([policy]).any(|p| overlaps(input, p)) {
        return Err(Error::Access);
    }
    for protected in [&cfg.source, &cfg.state] {
        outside(dir, protected)?;
        if directory {
            outside(protected, dir)?;
        }
    }
    Ok(())
}

pub(super) fn separate(input: &Path, index: &Path) -> Result<()> {
    if overlaps(input, index) {
        return Err(Error::Access);
    }
    outside(index, input)
}

pub(super) struct Destination<'a> {
    cfg: &'a Config,
    target: &'a Path,
    pub(super) parent: &'a Path,
}

impl<'a> Destination<'a> {
    pub(super) fn new(cfg: &'a Config, target: &'a Path) -> Result<Self> {
        check_source(&cfg.source)?;
        let parent = target.parent().ok_or(Error::Access)?;
        let name = target.file_name().ok_or(Error::Access)?;
        if parent.join(name).as_os_str() != target.as_os_str()
            || protected(cfg).any(|p| overlaps(target, p))
            || !matches!(target.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound)
        {
            return Err(Error::Access);
        }
        private::directory(parent)?;
        outside(parent, &cfg.source)?;
        outside(parent, &cfg.state)?;
        Ok(Self {
            cfg,
            target,
            parent,
        })
    }

    pub(super) fn check_pair(&self, policy: &Path, input: &Path) -> Result<()> {
        check_input(self.cfg, policy, input, true)?;
        if overlaps(input, self.target) || overlaps(self.target, policy) {
            return Err(Error::Access);
        }
        outside(self.parent, input)
    }

    pub(super) fn publish(self, plaintext: private::Scratch, manifest: &Manifest) -> Result<Value> {
        // A remote read can take minutes. Recheck the parent before mkdir.
        private::directory(self.parent)?;
        outside(self.parent, &self.cfg.source)?;
        outside(self.parent, &self.cfg.state)?;
        private::create_dir(self.target)?;
        // The filesystem can now resolve aliases for a previously missing
        // source. Never install plaintext under such an alias.
        if let Err(e) = outside(&self.cfg.source, self.target) {
            fs::remove_dir(self.target)?;
            return Err(e);
        }
        let batch = manifest.batch;
        let filename = match batch.kind {
            Kind::Full => "control.sqlite3",
            Kind::Metering => "metering.jsonl",
        };
        plaintext.publish(&self.target.join(filename))?;
        Ok(
            json!({"restored":batch,"schema":manifest.inventory.schema,"records":manifest.inventory.records}),
        )
    }
}
