use super::*;
use std::io::{BufRead, BufReader};

// An earlier receipt group can still grow after a different task or
// allocation opens a later group. The last event alone cannot prove lineage.
#[test]
fn restored_unsealed_prefix_with_the_same_last_event_cannot_resume_a_newer_archive() {
    let tmp = Temp::new();
    let (dir, db) = tmp.database();
    seed(&db, false);
    add(&db, 1);
    group(&db, 1, 1, 1);
    let b = renewal(&db, CONTROL);
    db.execute(
        "INSERT INTO meter_archive_events(kind,allocation_id,request_ids,records)
         VALUES('renewal',?,?,1)",
        params![ALLOC, b.as_bytes()],
    )
    .unwrap();
    let mut cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let full = c.begin(Kind::Full, TIME).unwrap();
    let (file, inv) = snapshot::full(&cfg.source, &cfg.state, cfg.limits()).unwrap();
    let original = transfer::stage(&c, full, file, inv).unwrap();

    // A2 extends event 1 in the original database. B1 stays at event 2.
    add(&db, 2);
    db.execute(
        "UPDATE meter_archive_events SET records=2,last_sequence=? WHERE event_id=1",
        [2u64.to_be_bytes()],
    )
    .unwrap();
    seal(&db);
    let job = c.begin(Kind::Metering, TIME + 1).unwrap();
    let (file, inv) = capture(&c, job.batch).unwrap().unwrap();
    assert_eq!(inv.records, 3);
    let archived = transfer::stage(&c, job, file, inv).unwrap();
    assert!(capture(&c, batch(&c)).unwrap().is_none());

    let target = tmp.child("restored");
    transfer::restore(&cfg, &key, &original, &full.batch.blob(&cfg.state), &target)
        .unwrap()
        .publish(&target.join("control.sqlite3"))
        .unwrap();
    drop(c);
    let mut restored = store::connect(&target).unwrap();
    store::migrate(&mut restored).unwrap();
    let tx = restored.transaction().unwrap();
    crate::metering::recover(&tx).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        encode(&read::event(&db, 2).unwrap()).unwrap(),
        encode(&read::event(&restored, 2).unwrap()).unwrap()
    );
    assert_ne!(
        encode(&read::event(&db, 1).unwrap()).unwrap(),
        encode(&read::event(&restored, 1).unwrap()).unwrap()
    );
    assert_eq!(
        Source::observe(&db).unwrap(),
        Source::observe(&restored).unwrap()
    );
    cfg.source = target;
    let c = Catalog::open(&cfg, &key).unwrap();
    assert!(matches!(capture(&c, batch(&c)), Err(Error::Integrity)));
    assert_eq!(previous(&c).unwrap(), Some(archived));
}

#[test]
fn split_batches_use_the_first_covering_seal_even_if_newer_epochs_already_exist() {
    let tmp = Temp::new();
    let (dir, db) = tmp.database();
    seed(&db, false);
    for n in 1..=12 {
        add(&db, n);
        group(&db, n, n, 1);
        if n == 8 || n == 12 {
            seal(&db);
        }
    }
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let first = Seal::covering(&db, 1, 12).unwrap();
    let second = Seal::covering(&db, 9, 12).unwrap();
    assert_eq!(first.through_event, 8);
    assert_eq!(second.through_event, 12);
    assert_ne!(first.id, second.id);
    let mut received = 0;
    let mut pages = 0;
    let mut chain = Chain::default();
    let mut previous_seal: Option<Seal> = None;
    for i in 0..12 {
        let c = Catalog::open(&cfg, &key).unwrap();
        let job = c.begin(Kind::Metering, TIME + i).unwrap();
        let (file, inv) = export(&c, job.batch, 1550, || Ok(())).unwrap().unwrap();
        let range = inv.range.unwrap();
        received += inv.records;
        assert_eq!(range.to, Cursor::Events(received as i64));
        assert_eq!(range.seal, Some(if received <= 8 { first } else { second }));
        let m = transfer::stage(&c, job, file, inv).unwrap();
        verify_blob(&key, &m, &m.batch.blob(&cfg.state)).unwrap();
        if let Some(last) = previous_seal {
            let mut bad = m;
            let seal = bad.inventory.range.as_mut().unwrap().seal.as_mut().unwrap();
            seal.id = if last == *seal {
                Uuid::new_v4()
            } else {
                last.id
            };
            assert_eq!(chain.append(bad), Err(Error::Integrity));
        }
        chain.append(m).unwrap();
        previous_seal = range.seal;
        assert_eq!(chain.counts(), (received, 0, 0));
        pages += 1;
        if received == 12 {
            assert!(capture(&c, batch(&c)).unwrap().is_none());
            for invalid in [
                None,
                Some(first),
                Some(Seal {
                    id: Uuid::nil(),
                    ..second
                }),
            ] {
                let mut changed = m;
                changed.inventory.range.as_mut().unwrap().seal = invalid;
                assert!(matches!(
                    transfer::restore(&cfg, &key, &changed, &m.batch.blob(&cfg.state), &cfg.state),
                    Err(Error::Integrity)
                ));
            }
            break;
        }
    }
    assert_eq!(received, 12);
    assert!(pages >= 3);
}

#[test]
fn a_v1_event_archive_still_restores_and_uploads_but_needs_a_fresh_queue_to_continue() {
    let tmp = Temp::new();
    let (dir, mut db) = database_at(&tmp, 30);
    seed(&db, false);
    add(&db, 1);
    group(&db, 1, 1, 1);
    seal(&db);
    let mut cfg = tmp.config(dir);
    cfg.dataset = Source::observe(&db).unwrap().id;
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let job = c.begin(Kind::Metering, TIME).unwrap();

    // Reproduce the old writer using a schema-30 event and the canonical
    // format-1 header. No fabricated seal can be attached during migration.
    let head = Header {
        format: 1,
        schema: 30,
        batch: job.batch,
        legacy_task: 0,
        legacy_control: 0,
        from: Cursor::Receipts(0, 0),
        previous: None,
    };
    let mut inv = head.inventory().unwrap();
    let mut raw = encode(&head).unwrap();
    let frame = read::event(&db, 1).unwrap();
    let bytes = encode(&frame).unwrap();
    raw.extend_from_slice(&bytes);
    advance(&mut inv, &frame, &bytes).unwrap();
    let file = Scratch::new(&cfg.state).unwrap();
    file.file().write_all(&raw).unwrap();
    let m = transfer::stage(&c, job, file, inv).unwrap();
    assert_eq!(Chain::default().append(m), Err(Error::Schema));
    assert!(!serde_json::to_string(&m).unwrap().contains("\"seal\""));
    drop(c);
    store::migrate(&mut db).unwrap();
    add(&db, 2);
    group(&db, 2, 2, 1);
    seal(&db);

    let c = Catalog::open(&cfg, &key).unwrap();
    let (old, proof) = c.proof(job.batch).unwrap();
    assert_eq!(old, m);
    let path = job.batch.blob(&cfg.state);
    let body = std::fs::read(&path).unwrap();
    let restored = transfer::restore(&cfg, &key, &old, &path, &cfg.state).unwrap();
    assert_eq!(std::fs::read(restored.path()).unwrap(), raw);
    drop(restored);
    assert!(matches!(capture(&c, batch(&c)), Err(Error::Schema)));
    publish_one(&c, &body, &proof);
    assert!(matches!(capture(&c, batch(&c)), Err(Error::Schema)));
    assert_eq!(previous(&c).unwrap(), Some(m));
    drop(c);
    cfg.state = tmp.child("fresh");
    cfg.s3.as_mut().unwrap().prefix = "fresh/".into();
    let c = Catalog::open(&cfg, &key).unwrap();
    let (file, inv) = capture(&c, batch(&c)).unwrap().unwrap();
    assert_eq!(inv.records, 2);
    let range = inv.range.unwrap();
    assert_eq!(range.previous, None);
    assert_eq!(range.seal.unwrap().through_event, 2);
    let header = BufReader::new(private::open(file.path()).unwrap())
        .lines()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::from_str::<Header>(&header).unwrap().format, 2);
    assert_eq!(std::fs::read(path).unwrap(), body);
}
