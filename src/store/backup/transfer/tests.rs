//! Isolated remote transport tests.

mod recovery;
use super::*;
use crate::backup::{Environment, Temp};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

#[derive(Default)]
struct Remote {
    parts: RefCell<BTreeMap<u16, Vec<u8>>>,
    data: RefCell<Vec<u8>>,
    proof: RefCell<Vec<u8>>,
    starts: Cell<usize>,
    merges: Cell<usize>,
    uploads: RefCell<Vec<u16>>,
    ranges: RefCell<Vec<u64>>,
    fail_part: Cell<u16>,
    lose_merge: Cell<bool>,
    reject_merge: Cell<Option<Error>>,
    lose_proof: Cell<bool>,
    corrupt: Cell<bool>,
    absent: Cell<bool>,
}
impl Objects for Remote {
    fn put(&self, key: &str, body: &[u8]) -> Result<()> {
        assert!(key.starts_with("test-server/test/"));
        if key.ends_with(".manifest") {
            assert!(!self.data.borrow().is_empty() && !self.ranges.borrow().is_empty());
            if self.proof.borrow().is_empty() {
                *self.proof.borrow_mut() = body.to_vec();
            } else if !self.lose_proof.get() {
                return Err(Error::RemoteConflict);
            }
            if self.lose_proof.get() {
                return Err(Error::Transport);
            }
        } else {
            assert!(key.ends_with(".blob") && body.len() < (SINGLE as usize));
            if !self.data.borrow().is_empty() {
                return Err(Error::RemoteConflict);
            }
            *self.data.borrow_mut() = body.to_vec();
        }
        Ok(())
    }
    fn start(&self, _: &str) -> Result<String> {
        self.starts.set(self.starts.get() + 1);
        Ok("attempt&1".into())
    }
    fn part(&self, _: &str, id: &str, n: u16, body: &[u8]) -> Result<String> {
        assert_eq!(id, "attempt&1");
        assert!(!body.is_empty() && body.len() <= PART as usize);
        self.uploads.borrow_mut().push(n);
        if self.fail_part.get() == n {
            return Err(Error::Transport);
        }
        self.parts.borrow_mut().insert(n, body.to_vec());
        Ok(format!("\"tag-{n}\""))
    }
    fn complete(&self, _: &str, id: &str, tags: &[String]) -> Result<()> {
        assert_eq!(id, "attempt&1");
        self.merges.set(self.merges.get() + 1);
        if let Some(failure) = self.reject_merge.take() {
            self.parts.borrow_mut().remove(&2);
            return Err(failure);
        }
        let data = &mut *self.data.borrow_mut();
        assert!(data.is_empty());
        for (n, tag) in tags.iter().enumerate() {
            let part = n as u16 + 1;
            assert_eq!(tag, &format!("\"tag-{part}\""));
            data.extend(self.parts.borrow_mut().remove(&part).unwrap());
        }
        if self.lose_merge.replace(false) {
            return Err(Error::Transport);
        }
        Ok(())
    }
    fn get_small(&self, key: &str, limit: usize) -> Result<Vec<u8>> {
        assert!(key.ends_with(".manifest"));
        let proof = self.proof.borrow();
        if proof.is_empty() {
            return Err(Error::ObjectMissing);
        }
        if proof.len() > limit {
            return Err(Error::Limit);
        }
        Ok(proof.clone())
    }
    fn range(&self, key: &str, offset: u64, count: usize, total: u64) -> Result<Vec<u8>> {
        assert!(key.ends_with(".blob") && count <= PART as usize);
        if self.absent.get() {
            return Err(Error::Transport);
        }
        let data = self.data.borrow();
        if data.is_empty() {
            return Err(Error::ObjectMissing);
        }
        assert_eq!(data.len() as u64, total);
        self.ranges.borrow_mut().push(offset);
        let mut bytes = data[offset as usize..offset as usize + count].to_vec();
        if self.corrupt.get() {
            bytes[0] ^= 1;
        }
        Ok(bytes)
    }
}

fn reserve_job(c: &Catalog<'_>) -> Job {
    c.begin(Kind::Full, 1778000100100).unwrap()
}

fn prepare(c: &Catalog<'_>) -> Manifest {
    let job = reserve_job(c);
    let (file, inv) = snapshot::full(&c.config.source, &c.config.state, c.config.limits()).unwrap();
    stage(c, job, file, inv).unwrap()
}

fn next(c: &Catalog<'_>) -> Job {
    c.pending(None, false).unwrap().unwrap()
}

#[test]
fn multipart_reuses_recorded_parts_and_reconciles_lost_completion_by_independent_restore() {
    let tmp = Temp::new();
    let (dir, writer) = tmp.database();
    // The primary key occupies both a table and an index, about 17 MiB together.
    writer
        .execute(
            "INSERT INTO auth_attempts VALUES(randomblob(8912896),1,1)",
            [],
        )
        .unwrap();
    let config = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let remote = Remote::default();
    let m = {
        let c = Catalog::open(&config, &key).unwrap();
        let m = prepare(&c);
        assert_eq!(m.stored_bytes.div_ceil(PART), 3);
        remote.fail_part.set(2);
        assert_eq!(send(&c, &remote, next(&c)), Err(Error::Transport));
        assert_eq!(next(&c).phase, catalog::PARTS);
        assert_eq!(*remote.uploads.borrow(), [1, 2, 2, 2]);
        assert!(remote.proof.borrow().is_empty());
        m
    };
    {
        let c = Catalog::open(&config, &key).unwrap();
        remote.fail_part.set(0);
        remote.lose_merge.set(true);
        remote.absent.set(true);
        assert_eq!(send(&c, &remote, next(&c)), Err(Error::Transport));
        assert_eq!(next(&c).phase, catalog::COMPLETING);
        assert_eq!(*remote.uploads.borrow(), [1, 2, 2, 2, 2, 3]);
        assert!(remote.proof.borrow().is_empty());
    }
    let c = Catalog::open(&config, &key).unwrap();
    remote.absent.set(false);
    // A committed remote object can outlive the local encrypted payload.
    // Its authenticated manifest is still required.
    std::fs::rename(m.batch.blob(&config.state), tmp.0.join("held-blob")).unwrap();
    send(&c, &remote, next(&c)).unwrap();
    assert!(c.pending(None, false).unwrap().is_none());
    assert_eq!(remote.starts.get(), 1);
    assert_eq!(remote.merges.get(), 1);
    assert_eq!(*remote.ranges.borrow(), [0, PART, PART * 2]);
    assert_eq!(
        c.db.query_row("SELECT count(*) FROM parts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(remote_proof(&config, &key, &remote, m.batch).unwrap(), m);
    assert_eq!(
        writer
            .query_row("SELECT count(*) FROM auth_attempts", [], |r| r
                .get::<_, u64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn failed_remote_validation_or_ambiguous_manifest_keeps_local_and_never_marks_success() {
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let mut config = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let remote = Remote::default();
    let c = Catalog::open(&config, &key).unwrap();
    let m = prepare(&c);
    remote.corrupt.set(true);
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Integrity));
    assert_eq!(next(&c).phase, catalog::UPLOADED);
    assert!(remote.proof.borrow().is_empty());
    checked_blob(&m.batch.blob(&config.state), &m).unwrap();
    remote.corrupt.set(false);
    remote.lose_proof.set(true);
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Transport));
    assert_eq!(next(&c).phase, catalog::UPLOADED);
    let valid = remote.proof.borrow().clone();
    remote.proof.borrow_mut()[12] ^= 1;
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Integrity));
    *remote.proof.borrow_mut() = valid;
    send(&c, &remote, next(&c)).unwrap();
    assert!(c.pending(None, false).unwrap().is_none());
    assert!(matches!(Catalog::open(&config, &key), Err(Error::Busy)));
    drop(c);
    assert!(matches!(
        Catalog::open(&config, &SecretKey::generate().unwrap()),
        Err(Error::Integrity)
    ));
    config.environment = Environment::Production;
    assert!(matches!(Catalog::open(&config, &key), Err(Error::Config)));
    config.environment = Environment::Test;
    config.s3.as_mut().unwrap().bucket = "other".into();
    assert!(matches!(Catalog::open(&config, &key), Err(Error::Config)));
}

#[test]
fn crash_between_local_file_publication_and_commit_never_reassigns_a_complete_batch() {
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let mut config = tmp.config(dir);
    config.s3 = None;
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&config, &key).unwrap();
    let job = reserve_job(&c);
    Scratch::new(&config.state)
        .unwrap()
        .save(b"incomplete", &job.batch.blob(&config.state))
        .unwrap();
    assert!(!recover(&c, job).unwrap());
    assert!(!job.batch.blob(&config.state).exists());
    let m = prepare(&c);
    assert_ne!(job.batch.id, m.batch.id);
    c.db.execute(
        "UPDATE jobs SET phase=0,stored_bytes=NULL,digest=NULL,records=NULL",
        [],
    )
    .unwrap();
    drop(c);
    let restart = Catalog::open(&config, &key).unwrap();
    assert!(recover(&restart, restart.pending(None, true).unwrap().unwrap()).unwrap());
    let ready = next(&restart);
    assert_eq!(m.batch, ready.batch);
    assert_eq!(
        send(&restart, &Remote::default(), ready),
        Err(Error::Disabled)
    );
}

#[test]
fn signed_https_publication_is_last_and_the_download_is_independently_restorable() {
    use crate::backup::s3::fixture::{reply, serve};
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let m = prepare(&c);
    let base = m.batch.key(cfg.remote().unwrap()).unwrap();
    let data = std::fs::read(m.batch.blob(&cfg.state)).unwrap();
    assert!(!data.windows(15).any(|w| w == b"SQLite format 3"));
    let proof = std::fs::read(m.batch.proof(&cfg.state)).unwrap();
    let range = format!(
        "Content-Range: bytes 0-{}/{}\r\n",
        data.len() - 1,
        data.len()
    );
    let (remote, t) = serve(vec![
        reply(200, "ETag: \"body\"\r\n", b""),
        reply(206, &range, &data),
        reply(404, "", b""),
        reply(200, "ETag: \"proof\"\r\n", b""),
        reply(200, "", &proof),
        reply(200, "", &proof),
        reply(206, &range, &data),
    ]);
    send(&c, &remote, next(&c)).unwrap();
    drop(c);
    let m2 = remote_proof(&cfg, &key, &remote, m.batch).unwrap();
    let body = fetch(&cfg, &remote, &format!("{base}.blob"), &m2).unwrap();
    let closed = restore(&cfg, &key, &m2, body.path(), &tmp.child("restore")).unwrap();
    assert_eq!(snapshot::verify(closed.path()).unwrap(), m.inventory);
    let calls = t.join().unwrap();
    assert_eq!(calls.len(), 7);
    assert_eq!(calls[0].target, format!("/server-backups/{base}.blob"));
    assert_eq!(calls[3].target, format!("/server-backups/{base}.manifest"));
    assert_eq!(calls[0].body, data);
    assert_eq!(calls[3].body, proof);
    assert_eq!(calls[1].method, "GET");
    assert_eq!(calls[3].method, "PUT");
    assert_eq!(calls[4].method, "GET");
}
