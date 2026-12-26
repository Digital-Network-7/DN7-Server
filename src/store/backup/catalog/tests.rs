use super::*;
use crate::backup::{Temp, snapshot, transfer};
use std::{ffi::OsStr, fs, io::Write, os::unix::fs::symlink};

fn put(path: &Path, data: &[u8]) {
    private::write_new(path).unwrap().write_all(data).unwrap();
}

fn unbound(cfg: &Config, sql: &str) -> PathBuf {
    let path = cfg.state.join("queue.sqlite3");
    put(&path, &[]);
    if !sql.is_empty() {
        Connection::open(&path).unwrap().execute_batch(sql).unwrap();
    }
    path
}

// Exercise a real published snapshot. A lost journal is not an invitation
// to start a new batch chain or collect somebody else's scratch files.
fn lost_journal(sql: &str) {
    let tmp = Temp::new();
    let (source, _writer) = tmp.database();
    let cfg = tmp.config(source);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let job = c.begin(Kind::Full, 1).unwrap();
    let (file, inv) = snapshot::full(&cfg.source, &cfg.state, cfg.limits()).unwrap();
    transfer::stage(&c, job, file, inv).unwrap();
    assert!(c.pending(Some(Kind::Full), false).unwrap().is_some());
    drop(c);

    let queue = cfg.state.join("queue.sqlite3");
    fs::write(&queue, []).unwrap();
    if !sql.is_empty() {
        Connection::open(&queue)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
    let part = cfg.state.join(format!(".dn7-{}.part", Uuid::new_v4()));
    put(&part, b"unfinished");
    let files = [
        queue,
        job.batch.blob(&cfg.state),
        job.batch.proof(&cfg.state),
        part,
    ];
    let before = files.each_ref().map(|p| fs::read(p).unwrap());
    for _ in 0..2 {
        let reopened = Catalog::open(&cfg, &key);
        if let Ok(c) = reopened {
            let jobs: u64 =
                c.db.query_row("SELECT count(*) FROM jobs", [], |r| r.get(0))
                    .unwrap();
            panic!(
                "lost journal rebound with {jobs} jobs, scratch retained={}",
                files[3].exists()
            );
        }
        for (file, original) in files.iter().zip(&before) {
            assert_eq!(&fs::read(file).unwrap(), original);
        }
    }
}

#[test]
fn published_batch_prevents_rebinding_a_truncated_queue() {
    lost_journal("");
}

#[test]
fn published_batch_prevents_rebinding_a_blank_sqlite_database() {
    lost_journal("VACUUM");
}

#[test]
fn published_batch_prevents_rebinding_an_empty_catalog() {
    lost_journal(SCHEMA);
}

#[test]
fn empty_first_start_can_resume_before_and_after_schema_commit() {
    for sql in ["", "VACUUM", SCHEMA] {
        let tmp = Temp::new();
        let cfg = tmp.config(tmp.child("source"));
        let key = SecretKey::generate().unwrap();
        unbound(&cfg, sql);
        let c = Catalog::open(&cfg, &key).unwrap();
        let job = c.begin(Kind::Metering, 1).unwrap();
        drop(c);
        let part = cfg.state.join(format!(".dn7-{}.part", Uuid::new_v4()));
        put(&part, b"partial");
        let c = Catalog::open(&cfg, &key).unwrap();
        assert_eq!(c.pending(None, true).unwrap().unwrap().batch, job.batch);
        assert!(!part.exists());
    }
}

#[test]
fn stray_sqlite_sidecars_are_preserved_before_a_first_claim() {
    let mut failed = 0;
    for (stage, sql) in [("truncated", ""), ("blank", "VACUUM"), ("unbound", SCHEMA)] {
        for ext in ["-journal", "-wal", "-shm"] {
            let tmp = Temp::new();
            let cfg = tmp.config(tmp.child("source"));
            let queue = unbound(&cfg, sql);
            let before = fs::read(&queue).unwrap();
            let path = cfg.state.join(format!("queue.sqlite3{ext}"));
            put(&path, b"orphan");
            let refused = Catalog::open(&cfg, &SecretKey::generate().unwrap()).is_err();
            let unchanged = fs::read(queue).unwrap() == before;
            let preserved = fs::read(&path).is_ok_and(|b| b == b"orphan");
            if !refused || !unchanged || !preserved {
                eprintln!(
                    "{stage} {ext}, refused={refused}, unchanged={unchanged}, preserved={preserved}"
                );
                failed += 1;
            }
        }
    }
    assert_eq!(failed, 0);
}

#[test]
fn hot_rollback_of_a_bound_queue_recovers_the_last_committed_cursor() {
    let tmp = Temp::new();
    let mut cfg = tmp.config(tmp.child("source"));
    let key = SecretKey::generate().unwrap();
    let mut c = Catalog::open(&cfg, &key).unwrap();
    let job = c.begin(Kind::Metering, 1).unwrap();
    c.db.execute("UPDATE scope SET archived_window=77", [])
        .unwrap();
    let tx = c.db.transaction().unwrap();
    tx.execute("UPDATE scope SET archived_window=1234", [])
        .unwrap();
    tx.execute("DELETE FROM jobs", []).unwrap();
    tx.cache_flush().unwrap();
    // Capture a copy of the database and its real hot rollback journal,
    // including an uncommitted change to the page holding the marker.
    let copy = tmp.child("hot ?mode=memory#%2F队列");
    for name in ["queue.sqlite3", "queue.sqlite3-journal"] {
        put(&copy.join(name), &fs::read(cfg.state.join(name)).unwrap());
    }
    tx.rollback().unwrap();
    drop(c);
    cfg.state = copy;
    let journal = cfg.state.join("queue.sqlite3-journal");
    let pending = fs::read(&journal).unwrap();
    assert!(!pending.is_empty());
    assert!(Catalog::open(&cfg, &SecretKey::generate().unwrap()).is_err());
    assert_eq!(fs::read(&journal).unwrap(), pending);
    let c = Catalog::open(&cfg, &key).unwrap();
    assert_eq!(c.pending(None, true).unwrap().unwrap().batch, job.batch);
    let value: u64 =
        c.db.query_row("SELECT archived_window FROM scope", [], |row| row.get(0))
            .unwrap();
    assert_eq!(value, 77);
    assert!(!journal.exists());
}

#[test]
fn legacy_database_metadata_prevents_claim_even_without_tables() {
    for sql in [
        "PRAGMA user_version=5",
        "CREATE TABLE old(seq INTEGER); DROP TABLE old",
        "CREATE TABLE old(id INTEGER PRIMARY KEY)",
        "PRAGMA application_id=555",
    ] {
        let tmp = Temp::new();
        let cfg = tmp.config(tmp.child("source"));
        let queue = unbound(&cfg, sql);
        let before = fs::read(&queue).unwrap();
        assert!(Catalog::open(&cfg, &SecretKey::generate().unwrap()).is_err());
        assert_eq!(fs::read(queue).unwrap(), before);
    }
}

#[test]
fn unbound_queue_with_legacy_records_cannot_be_claimed() {
    for sql in [
        "INSERT INTO health VALUES('full',1,1,NULL,0)",
        "INSERT INTO jobs(id,kind,created_ms) VALUES(zeroblob(16),0,1)",
        "PRAGMA user_version=5",
    ] {
        let tmp = Temp::new();
        let cfg = tmp.config(tmp.child("source"));
        let path = unbound(&cfg, SCHEMA);
        Connection::open(&path).unwrap().execute_batch(sql).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            Catalog::open(&cfg, &SecretKey::generate().unwrap()),
            Err(Error::Integrity | Error::Schema)
        ));
        assert_eq!(fs::read(path).unwrap(), before);
    }
}

#[test]
fn unknown_files_block_claiming_an_unbound_catalog() {
    let part = format!(".dn7-{}.part", Uuid::new_v4());
    for name in [
        OsStr::new(&part),
        OsStr::new("legacy.copy"),
        OsStr::new("遗留%2F#?"),
        OsStr::new(".schedule"),
        OsStr::new(".readback-partial"),
        OsStr::new("worker.lock"),
        #[cfg(target_os = "linux")]
        std::os::unix::ffi::OsStrExt::from_bytes(b"\xff"),
    ] {
        let tmp = Temp::new();
        let cfg = tmp.config(tmp.child("source"));
        let queue = unbound(&cfg, SCHEMA);
        let before = fs::read(&queue).unwrap();
        let other = cfg.state.join(name);
        put(&other, b"prior owner");
        assert!(Catalog::open(&cfg, &SecretKey::generate().unwrap()).is_err());
        assert_eq!(fs::read(queue).unwrap(), before);
        assert_eq!(fs::read(other).unwrap(), b"prior owner");
    }
}

#[test]
fn unbound_queue_rejects_special_paths_and_preserves_their_targets() {
    for name in [
        "queue.sqlite3",
        "worker.lock",
        "queue.sqlite3-wal",
        "leftover",
    ] {
        for symbolic in [true, false] {
            let tmp = Temp::new();
            let cfg = tmp.config(tmp.child("source"));
            if name != "queue.sqlite3" {
                unbound(&cfg, "");
            }
            let target = tmp.0.join("original");
            put(&target, b"other");
            let path = cfg.state.join(name);
            if symbolic {
                symlink(&target, &path).unwrap();
            } else {
                fs::hard_link(&target, &path).unwrap();
            }
            assert!(Catalog::open(&cfg, &SecretKey::generate().unwrap()).is_err());
            assert_eq!(fs::read(path).unwrap(), b"other");
            assert_eq!(fs::read(target).unwrap(), b"other");
        }
    }
}

#[test]
fn upgrade_preserves_exact_queue_and_requires_ownership_before_ddl() {
    let tmp = Temp::new();
    let (source, _writer) = tmp.database();
    let mut cfg = tmp.config(source);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let job = c.begin(Kind::Full, 7).unwrap();
    let (file, inv) = snapshot::full(&cfg.source, &cfg.state, cfg.limits()).unwrap();
    let expected = transfer::stage(&c, job, file, inv).unwrap();
    c.db.execute_batch(
        "DROP TABLE transfer_recovery;
        INSERT INTO health VALUES('send_full',10,8,'transport',1);
        UPDATE scope SET archived_window=33",
    )
    .unwrap();
    drop(c);
    let path = cfg.state.join("queue.sqlite3");
    let before = fs::read(&path).unwrap();
    assert!(Catalog::open(&cfg, &SecretKey::generate().unwrap()).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    cfg.s3.as_mut().unwrap().prefix = "another-prefix/".into();
    assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Config)));
    assert_eq!(fs::read(&path).unwrap(), before);
    cfg.s3.as_mut().unwrap().prefix = "test-server/".into();
    for _ in 0..2 {
        let c = Catalog::open(&cfg, &key).unwrap();
        let restored = c.pending(None, false).unwrap().unwrap();
        assert_eq!(restored.batch, job.batch);
        assert_eq!(restored.phase, LOCAL);
        assert_eq!(c.proof(restored.batch).unwrap().0, expected);
        assert!(c.db.prepare("SELECT 1 FROM health,scope WHERE task='send_full' AND checked_ms=10 AND success_ms=8 AND last_error='transport' AND failures=1 AND archived_window=33").unwrap().exists([]).unwrap());
        assert!(
            !c.db
                .prepare("SELECT 1 FROM transfer_recovery")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }
    let db = Connection::open(&path).unwrap();
    db.execute_batch("DROP TABLE transfer_recovery; CREATE TABLE transfer_recovery(job BLOB)")
        .unwrap();
    drop(db);
    let modified = fs::read(&path).unwrap();
    assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Schema)));
    assert_eq!(fs::read(&path).unwrap(), modified);
}
