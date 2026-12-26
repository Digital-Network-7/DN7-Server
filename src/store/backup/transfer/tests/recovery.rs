use super::*;

#[test]
fn signed_collision_is_reconciled_by_full_restore_without_replacing_the_object() {
    use crate::backup::s3::fixture::{reply, serve};
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let m = prepare(&c);
    let bytes = std::fs::read(m.batch.blob(&cfg.state)).unwrap();
    let proof = std::fs::read(m.batch.proof(&cfg.state)).unwrap();
    let range = format!(
        "Content-Range: bytes 0-{}/{}\r\n",
        bytes.len() - 1,
        bytes.len()
    );
    // A conflicting payload must block publication. Never assume a matching
    // checksum or trust the writer that happened to claim the object first.
    let mut wrong = bytes.clone();
    wrong[128] ^= 1;
    let (remote, t) = serve(vec![reply(412, "", b""), reply(206, &range, &wrong)]);
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Integrity));
    assert_eq!(t.join().unwrap().len(), 2);
    assert_ne!(next(&c).phase, catalog::VERIFIED);

    let (remote, t) = serve(vec![
        reply(412, "", b""),
        reply(206, &range, &bytes),
        reply(404, "", b"<Error><Code>NoSuchKey</Code></Error>"),
        reply(409, "", b""),
        reply(200, "", &proof),
    ]);
    send(&c, &remote, next(&c)).unwrap();
    let calls = t.join().unwrap();
    assert_eq!(calls.len(), 5);
    assert_eq!(calls[1].method, "GET");
    assert_eq!(calls[4].method, "GET");
    assert!(c.pending(None, false).unwrap().is_none());
}

#[test]
fn absent_parts_are_rebuilt_once_under_the_same_batch_even_after_restart() {
    let tmp = Temp::new();
    let (dir, writer) = tmp.database();
    writer
        .execute(
            "INSERT INTO auth_attempts VALUES(randomblob(8912896),1,1)",
            [],
        )
        .unwrap();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let remote = Remote::default();
    let m = {
        let c = Catalog::open(&cfg, &key).unwrap();
        let m = prepare(&c);
        remote.reject_merge.set(Some(Error::InvalidPart));
        assert!(send(&c, &remote, next(&c)).is_err());
        assert!(remote.proof.borrow().is_empty());
        assert_eq!(next(&c).phase, catalog::PARTS);
        m
    };
    let c = Catalog::open(&cfg, &key).unwrap();
    assert_eq!(next(&c).batch, m.batch);
    send(&c, &remote, next(&c)).unwrap();
    assert_eq!(*remote.uploads.borrow(), [1, 2, 3, 1, 2, 3]);
    assert_eq!(remote.starts.get(), 1);
    assert_eq!(remote.merges.get(), 2);
    assert_eq!(remote_proof(&cfg, &key, &remote, m.batch).unwrap(), m);
}

#[test]
fn two_missing_reads_without_a_manifest_can_repair_an_uploaded_blob_once() {
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let remote = Remote::default();
    let m = {
        let c = Catalog::open(&cfg, &key).unwrap();
        let m = prepare(&c);
        remote.corrupt.set(true);
        assert!(send(&c, &remote, next(&c)).is_err());
        remote.corrupt.set(false);
        remote.data.borrow_mut().clear();
        assert!(send(&c, &remote, next(&c)).is_err());
        assert_eq!(next(&c).phase, catalog::UPLOADED);
        assert!(remote.data.borrow().is_empty());
        assert!(send(&c, &remote, next(&c)).is_err());
        assert_eq!(next(&c).phase, catalog::UPLOADED);
        m
    };
    let c = Catalog::open(&cfg, &key).unwrap();
    // The second observation has to be sufficiently later than the first.
    assert_eq!(
        c.db.execute(
            "UPDATE transfer_recovery SET missing_ms=missing_ms-60001",
            []
        )
        .unwrap(),
        1
    );
    assert!(send(&c, &remote, next(&c)).is_err());
    assert_eq!(next(&c).phase, catalog::LOCAL);
    assert_eq!(next(&c).batch, m.batch);
    assert!(remote.proof.borrow().is_empty());
    send(&c, &remote, next(&c)).unwrap();
    assert_eq!(remote_proof(&cfg, &key, &remote, m.batch).unwrap(), m);
    assert!(c.pending(None, false).unwrap().is_none());
}

#[test]
fn persistent_part_loss_waits_for_a_batch_specific_permit_and_never_skips_the_head() {
    let tmp = Temp::new();
    let (dir, writer) = tmp.database();
    writer
        .execute(
            "INSERT INTO auth_attempts VALUES(randomblob(8912896),1,1)",
            [],
        )
        .unwrap();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let remote = Remote::default();
    let m = {
        let c = Catalog::open(&cfg, &key).unwrap();
        let m = prepare(&c);
        remote.reject_merge.set(Some(Error::InvalidPart));
        assert_eq!(send(&c, &remote, next(&c)), Err(Error::Incomplete));
        remote.reject_merge.set(Some(Error::InvalidPart));
        assert_eq!(send(&c, &remote, next(&c)), Err(Error::RepairRequired));
        assert_eq!(next(&c).phase, catalog::COMPLETING);
        m
    };
    let c = Catalog::open(&cfg, &key).unwrap();
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::RepairRequired));
    assert_eq!(remote.merges.get(), 2);
    let other = Batch {
        id: Uuid::new_v4(),
        ..m.batch
    };
    assert_eq!(permit(&c, other), Err(Error::Config));
    permit(&c, m.batch).unwrap();
    assert_eq!(permit(&c, m.batch), Err(Error::Config));
    remote.reject_merge.set(Some(Error::InvalidPart));
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Incomplete));
    assert_eq!(next(&c).phase, catalog::PARTS);
    send(&c, &remote, next(&c)).unwrap();
    assert_eq!(remote_proof(&cfg, &key, &remote, m.batch).unwrap(), m);
    assert_eq!(permit(&c, m.batch), Err(Error::NotFound));
}

#[test]
fn missing_data_cannot_override_a_published_proof_or_a_damaged_local_file() {
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let remote = Remote::default();
    let c = Catalog::open(&cfg, &key).unwrap();
    let m = prepare(&c);
    c.mark(m.batch.id, catalog::LOCAL, catalog::UPLOADED)
        .unwrap();
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Incomplete));
    c.db.execute(
        "UPDATE transfer_recovery SET missing_ms=missing_ms-60001",
        [],
    )
    .unwrap();
    let proof = std::fs::read(m.batch.proof(&cfg.state)).unwrap();
    *remote.proof.borrow_mut() = proof.clone();
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::RemoteConflict));
    assert_eq!(next(&c).phase, catalog::UPLOADED);
    assert_eq!(&*remote.proof.borrow(), &proof);
    remote.proof.borrow_mut().clear();
    let local = m.batch.blob(&cfg.state);
    let original = std::fs::read(&local).unwrap();
    std::fs::write(&local, b"interrupted").unwrap();
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Integrity));
    assert_eq!(next(&c).phase, catalog::UPLOADED);
    // If the remote does reappear it can be verified and published in place.
    *remote.data.borrow_mut() = original;
    send(&c, &remote, next(&c)).unwrap();
    assert_eq!(&*remote.proof.borrow(), &proof);
    assert!(c.pending(None, false).unwrap().is_none());
}

#[test]
fn gateway_or_untyped_not_found_never_triggers_automatic_repair() {
    use crate::backup::s3::fixture::{reply, serve};
    let tmp = Temp::new();
    let (dir, _) = tmp.database();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let m = prepare(&c);
    c.mark(m.batch.id, catalog::LOCAL, catalog::UPLOADED)
        .unwrap();
    let (client, peer) = serve(vec![
        reply(404, "", b"<html>no route</html>"),
        reply(404, "", b""),
        reply(
            404,
            "",
            b"<Error><Code>NoSuchKey</Code><Key>unrelated</Key></Error>",
        ),
        reply(404, "", b"<Error><Code>NoSuchBucket</Code></Error>"),
    ]);
    for _ in 0..4 {
        assert!(send(&c, &client, next(&c)).is_err());
        assert_eq!(next(&c).phase, catalog::UPLOADED);
    }
    assert_eq!(peer.join().unwrap().len(), 4);
    assert!(
        !c.db
            .prepare("SELECT 1 FROM transfer_recovery")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn expired_upload_id_can_be_replaced_but_cannot_commit_a_missing_object() {
    let tmp = Temp::new();
    let (dir, writer) = tmp.database();
    writer
        .execute(
            "INSERT INTO auth_attempts VALUES(randomblob(8912896),1,1)",
            [],
        )
        .unwrap();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let remote = Remote::default();
    let c = Catalog::open(&cfg, &key).unwrap();
    let m = prepare(&c);
    remote.reject_merge.set(Some(Error::UploadExpired));
    assert_eq!(send(&c, &remote, next(&c)), Err(Error::Incomplete));
    assert_eq!(next(&c).phase, catalog::LOCAL);
    assert_eq!(next(&c).batch, m.batch);
    assert!(remote.proof.borrow().is_empty());
    send(&c, &remote, next(&c)).unwrap();
    assert_eq!(remote.starts.get(), 2);
    assert_eq!(remote_proof(&cfg, &key, &remote, m.batch).unwrap(), m);
}
