//! All named files live under private, pre-provisioned directories.
//! No credential ever goes in a CLI argument or the backup catalog.
use super::{Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

fn owner() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub(super) fn directory(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.canonicalize()?.as_os_str() != path.as_os_str() {
        return Err(Error::Access);
    }
    let info = path.symlink_metadata()?;
    if !info.is_dir() || info.uid() != owner() || info.mode() & 0o077 != 0 {
        return Err(Error::Access);
    }
    for parent in path.ancestors().skip(1) {
        let data = parent.symlink_metadata()?;
        if !data.is_dir()
            || ![0, owner()].contains(&data.uid())
            || (data.mode() & 0o022 != 0 && data.mode() & 0o1000 == 0)
        {
            return Err(Error::Access);
        }
    }
    Ok(())
}

pub(super) fn create_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    directory(path)?;
    sync_dir(path.parent().ok_or(Error::Access)?)
}

pub(super) fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

pub(super) fn valid(info: &fs::Metadata) -> bool {
    info.is_file() && info.nlink() == 1 && info.uid() == owner() && info.mode() & 0o077 == 0
}

pub(super) fn write_new(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !valid(&file.metadata()?) {
        return Err(Error::Access);
    }
    Ok(file)
}

pub(super) fn open(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    let name = path.symlink_metadata()?;
    if !valid(&info) || info.dev() != name.dev() || info.ino() != name.ino() {
        return Err(Error::Access);
    }
    Ok(file)
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    directory(path.parent().ok_or(Error::Access)?)?;
    let file = open(path)?;
    let len = file.metadata()?.len();
    if !(1..=limit).contains(&len) {
        return Err(Error::Limit);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len as usize));
    file.take(len + 1).read_to_end(&mut out)?;
    if out.len() as u64 != len {
        return Err(Error::Storage);
    }
    Ok(out)
}

pub(super) fn available(path: &Path) -> Result<u64> {
    let stat = rustix::fs::statvfs(path).map_err(|_| Error::Storage)?;
    stat.f_bavail.checked_mul(stat.f_frsize).ok_or(Error::Space)
}

pub(super) fn reserve(path: &Path, bytes: u64, floor: u64) -> Result<()> {
    if available(path)?
        .checked_sub(bytes)
        .is_none_or(|n| n < floor)
    {
        return Err(Error::Space);
    }
    Ok(())
}

/// Scratch names never overlap credentials, the live database or final
/// artifacts. Only the owner holding the worker lock may recover leftovers.
pub(super) struct Scratch {
    path: PathBuf,
    file: File,
}
impl Scratch {
    pub(super) fn new(dir: &Path) -> Result<Self> {
        let path = dir.join(format!(".dn7-{}.part", Uuid::new_v4()));
        let file = write_new(&path)?;
        Ok(Self { path, file })
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
    pub(super) fn file(&self) -> &File {
        &self.file
    }
    pub(super) fn publish(self, path: &Path) -> Result<()> {
        // Publish in one no-replace operation. A crash can never leave two
        // hard-linked names that fail the next startup's ownership check.
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        let parent = path.parent().ok_or(Error::Access)?;
        let source = self.path.parent().ok_or(Error::Access)?;
        directory(source)?;
        directory(parent)?;
        self.file.sync_all()?;
        let current = self.path.symlink_metadata()?;
        let saved = self.file.metadata()?;
        if !valid(&current) || saved.dev() != current.dev() || saved.ino() != current.ino() {
            return Err(Error::Access);
        }
        renameat_with(CWD, &self.path, CWD, path, RenameFlags::NOREPLACE)
            .map_err(|err| Error::from(std::io::Error::from(err)))?;
        sync_dir(parent)?;
        if source != parent {
            sync_dir(source)?;
        }
        Ok(())
    }
    pub(super) fn save(self, bytes: &[u8], path: &Path) -> Result<()> {
        self.file().write_all(bytes)?;
        self.publish(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let (Ok(old), Ok(now)) = (self.file.metadata(), self.path.symlink_metadata())
            && old.dev() == now.dev()
            && old.ino() == now.ino()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// Before the first binding, the only possible leftovers of a legitimate
// setup are the empty lock and the queue file itself. Even a scratch name
// could belong to a previous owner whose queue has been lost.
pub(super) fn check_unbound(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name != "worker.lock" && name != "queue.sqlite3" {
            return Err(Error::Config);
        }
        let info = entry.path().symlink_metadata()?;
        if !valid(&info) {
            return Err(Error::Access);
        }
        if name == "worker.lock" && info.len() != 0 {
            return Err(Error::Config);
        }
    }
    Ok(())
}

fn scratch_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".dn7-") else {
        return false;
    };
    let Some((id, tail)) = rest.split_once(".part") else {
        return false;
    };
    matches!(tail, "" | "-journal" | "-shm" | "-wal")
        && Uuid::parse_str(id)
            .is_ok_and(|value| value.get_version_num() == 4 && value.to_string() == id)
}

// Only under the validated queue lock in a dedicated, previously claimed
// spool. Never run this on a data directory or a recovery destination.
pub(super) fn sweep(dir: &Path) -> Result<()> {
    directory(dir)?;
    let mut changed = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_none_or(|name| !scratch_name(name))
        {
            continue;
        }
        let p = entry.path();
        let info = p.symlink_metadata()?;
        if !valid(&info) {
            return Err(Error::Access);
        }
        fs::remove_file(p)?;
        changed = true;
    }
    if changed {
        sync_dir(dir)?
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{Temp, catalog::Catalog};
    use orion::aead::SecretKey;
    #[test]
    fn orphan_cleanup_requires_catalog_ownership_and_the_matching_key() {
        let t = Temp::new();
        let cfg = t.config(t.child("source"));
        let key = SecretKey::generate().unwrap();
        let unknown = cfg.state.join(".dn7-foreign.part");
        write_new(&unknown).unwrap();
        assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Config)));
        assert!(unknown.exists());
        fs::remove_file(&unknown).unwrap();
        let owner = Catalog::open(&cfg, &key).unwrap();
        let part = cfg.state.join(format!(".dn7-{}.part", Uuid::new_v4()));
        let sidecar = part.with_extension("part-journal");
        for file in [&part, &sidecar, &unknown] {
            write_new(file).unwrap();
        }
        assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Busy)));
        drop(owner);
        assert!(Catalog::open(&cfg, &SecretKey::generate().unwrap()).is_err());
        assert!(part.exists() && sidecar.exists());
        drop(Catalog::open(&cfg, &key).unwrap());
        assert!(!part.exists() && !sidecar.exists() && unknown.exists());
        fs::hard_link(&unknown, &part).unwrap();
        assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Access)));
        assert!(part.exists() && unknown.exists());
        fs::remove_file(&part).unwrap();
        std::os::unix::fs::symlink(&unknown, &part).unwrap();
        assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Access)));
        assert!(part.exists() && unknown.exists());
    }
    #[test]
    fn publication_never_replaces_an_existing_destination() {
        let t = Temp::new();
        let dir = t.child("out");
        let existing = dir.join("data");
        Scratch::new(&dir)
            .unwrap()
            .save(b"first", &existing)
            .unwrap();
        assert!(
            Scratch::new(&dir)
                .unwrap()
                .save(b"second", &existing)
                .is_err()
        );
        assert_eq!(fs::read(&existing).unwrap(), b"first");
    }
}
