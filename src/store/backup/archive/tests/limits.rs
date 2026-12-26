use super::*;
use crate::backup::s3::fixture::{reply, serve};

fn large_prefix(db: &mut Connection) {
    seed(db, false);
    let tx = db.transaction().unwrap();
    for start in (1..=8192u64).step_by(64) {
        for seq in start..start + 64 {
            tx.prepare_cached("INSERT INTO traffic_receipts VALUES(7,?,?)")
                .unwrap()
                .execute(params![seq.to_be_bytes(), [255u8; 32]])
                .unwrap();
        }
        group(&tx, start, start + 63, 64);
    }
    seal(&tx);
    tx.commit().unwrap();
}

#[test]
fn lowering_the_capture_limit_allows_progress_without_reopening_oversized_payloads() {
    for verified in [true, false] {
        let tmp = Temp::new();
        let (dir, mut db) = tmp.database();
        large_prefix(&mut db);
        let mut cfg = tmp.config(dir);
        cfg.max_mib = 2;
        let key = SecretKey::generate().unwrap();
        let c = Catalog::open(&cfg, &key).unwrap();
        let job = c.begin(Kind::Metering, TIME).unwrap();
        let (file, inv) = capture(&c, job.batch).unwrap().unwrap();
        let old = transfer::stage(&c, job, file, inv).unwrap();
        assert!(old.plain_bytes > 1 << 20);
        let proof = c.proof(job.batch).unwrap().1;
        let path = old.batch.blob(&cfg.state);
        if verified {
            publish_one(&c, &std::fs::read(&path).unwrap(), &proof);
        }
        drop(c);

        cfg.max_mib = 1;
        let c = Catalog::open(&cfg, &key).unwrap();
        assert!(matches!(c.proof(old.batch), Err(Error::Limit)));
        let (remote, peer) = serve(vec![reply(200, "", &proof)]);
        if !verified {
            let first = c.pending(None, false).unwrap().unwrap();
            assert_eq!(transfer::send(&c, &remote, first), Err(Error::Limit));
        }
        assert_eq!(
            transfer::remote_proof(&cfg, &key, &remote, old.batch),
            Err(Error::Limit)
        );
        assert_eq!(peer.join().unwrap().len(), 1);
        add(&db, 8193);
        group(&db, 8193, 8193, 1);
        seal(&db);
        let job = c.begin(Kind::Metering, TIME + 1).unwrap();
        let (file, inv) = capture(&c, job.batch).unwrap().unwrap();
        assert_eq!(inv.records, 1);
        assert_eq!(inv.range.unwrap().previous, Some(old.stored_sha256));
        let next = transfer::stage(&c, job, file, inv).unwrap();
        assert!(next.plain_bytes <= 1 << 20);
        let pending = c.pending(None, false).unwrap().unwrap().batch;
        assert_eq!(pending, if verified { next.batch } else { old.batch });
        drop(c);

        for cap in [2, 1] {
            cfg.max_mib = cap;
            let c = Catalog::open(&cfg, &key).unwrap();
            assert!(capture(&c, batch(&c)).unwrap().is_none());
            if cap == 2 {
                let (prior, _) = c.proof(old.batch).unwrap();
                transfer::restore(&cfg, &key, &prior, &path, &cfg.state).unwrap();
            } else {
                assert!(matches!(c.proof(old.batch), Err(Error::Limit)));
            }
        }
    }
}

#[test]
fn new_batches_split_before_staging_and_never_split_a_sealed_group() {
    let tmp = Temp::new();
    let (dir, mut db) = tmp.database();
    large_prefix(&mut db);
    let mut cfg = tmp.config(dir);
    cfg.max_mib = 1;
    let key = SecretKey::generate().unwrap();
    let mut received = 0;
    for i in 0..2 {
        let c = Catalog::open(&cfg, &key)
            .unwrap_or_else(|error| panic!("cannot open archive batch {}: {error:?}", i + 1));
        let job = c.begin(Kind::Metering, TIME + i).unwrap();
        if i == 0 {
            assert!(matches!(
                export(&c, job.batch, 2048, || Ok(())),
                Err(Error::Limit)
            ));
            assert!(previous(&c).unwrap().is_none());
        }
        let (file, inv) = capture(&c, job.batch).unwrap().unwrap();
        assert!(file.file().metadata().unwrap().len() <= 1 << 20);
        assert_eq!(inv.records % 64, 0);
        received += inv.records;
        assert_eq!(
            inv.range.unwrap().to,
            Cursor::Events((received / 64) as i64)
        );
        transfer::stage(&c, job, file, inv).unwrap();
    }
    assert_eq!(received, 8192);
    let c = Catalog::open(&cfg, &key).unwrap();
    assert!(capture(&c, batch(&c)).unwrap().is_none());
}

#[test]
fn cursor_metadata_always_requires_a_bounded_authentic_manifest_and_archive_size() {
    let tmp = Temp::new();
    let (dir, db) = tmp.database();
    seed(&db, false);
    add(&db, 1);
    group(&db, 1, 1, 1);
    seal(&db);
    let mut cfg = tmp.config(dir);
    cfg.max_mib = 1024;
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let job = c.begin(Kind::Metering, TIME).unwrap();
    let (file, inv) = capture(&c, job.batch).unwrap().unwrap();
    let m = transfer::stage(&c, job, file, inv).unwrap();
    let path = m.batch.proof(&cfg.state);
    let mut oversized = m;
    oversized.plain_bytes = MAX_BYTES + 1;
    std::fs::write(&path, oversized.serialize(&key).unwrap()).unwrap();
    assert_eq!(previous(&c), Err(Error::Limit));
    std::fs::write(&path, vec![0; crate::backup::envelope::MAX_MANIFEST + 1]).unwrap();
    assert_eq!(previous(&c), Err(Error::Limit));
    let mut bytes = m.serialize(&key).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert_eq!(previous(&c), Err(Error::Integrity));
    let mut other = m;
    other.stored_sha256[0] ^= 1;
    std::fs::write(&path, other.serialize(&key).unwrap()).unwrap();
    assert_eq!(previous(&c), Err(Error::Integrity));
}
