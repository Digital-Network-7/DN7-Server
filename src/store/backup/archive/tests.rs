use super::super::{Temp, transfer};
use super::*;
use crate::store::{self, APPLICATION_ID, MIGRATION_LOG};
use orion::aead::SecretKey;
use rusqlite::params;

mod chain;
mod limits;
mod seals;

const CONTROL: &str = "35373972-9a30-4317-8aac-068a9dac12e3";
const ALLOC: &str = "21dd1dfc-f460-4b4f-a8ff-6596edba1da0";
const OWNER: &str = "318c17f3-d60b-4519-baae-3c3163464182";
const DAY_UTC: i64 = 1796083200;
const TIME: i64 = 1796428876123;

fn seed(db: &Connection, legacy: bool) {
    db.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,'test@example.invalid','disabled',1)",[OWNER]).unwrap();
    db.execute(
        "INSERT INTO traffic_periods VALUES(?,?,'{}')",
        params![OWNER, DAY_UTC],
    )
    .unwrap();
    db.execute("INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,phase,permission,totals,expires_ms,rate_until_ms) VALUES(?,?,?,?,'orphaned','{}','{}',2000,2250)",params![ALLOC,OWNER,DAY_UTC,CONTROL]).unwrap();
    if !legacy {
        db.execute(
            "INSERT INTO meter_generations(control_id,closed) VALUES(?,1)",
            [CONTROL],
        )
        .unwrap();
    }
    db.execute("INSERT INTO traffic_tasks(id,allocation_id,kind,task_id,max_bytes) VALUES(7,?,'upload',?,zeroblob(8))",params![ALLOC,Uuid::new_v4().to_string()]).unwrap();
}
fn add(db: &Connection, seq: u64) {
    db.execute(
        "INSERT INTO traffic_receipts VALUES(7,?,randomblob(32))",
        [seq.to_be_bytes()],
    )
    .unwrap();
}
fn group(db: &Connection, a: u64, b: u64, n: i64) {
    db.execute(
        "INSERT INTO meter_archive_events(kind,utc_day,task,first_sequence,last_sequence,records)
        VALUES('receipt',?,7,?,?,?)",
        params![DAY_UTC, a.to_be_bytes(), b.to_be_bytes(), n],
    )
    .unwrap();
}
fn seal(db: &Connection) {
    db.execute("UPDATE meter_archive_source SET sealed_through=(SELECT max(event_id) FROM meter_archive_events)",[]).unwrap();
}
fn renewal(db: &Connection, control: &str) -> Uuid {
    let id = Uuid::new_v4();
    db.execute(
        "INSERT INTO traffic_renewals VALUES(?,?,?,1500)",
        params![control, id.to_string(), ALLOC],
    )
    .unwrap();
    id
}
fn batch(c: &Catalog<'_>) -> Batch {
    Batch {
        dataset: c.config.dataset,
        environment: c.config.environment,
        id: Uuid::new_v4(),
        created_ms: TIME,
        kind: Kind::Metering,
    }
}
fn publish_one(c: &Catalog<'_>, body: &[u8], proof: &[u8]) {
    use crate::backup::s3::fixture::{reply, serve};

    let range = format!(
        "Content-Range: bytes 0-{}/{}\r\n",
        body.len() - 1,
        body.len()
    );
    let (remote, t) = serve(vec![
        reply(200, "ETag: \"body\"\r\n", b""),
        reply(206, &range, body),
        reply(404, "", b""),
        reply(200, "ETag: \"proof\"\r\n", b""),
        reply(200, "", proof),
    ]);
    let pending = c.pending(Some(Kind::Metering), false).unwrap().unwrap();
    transfer::send(c, &remote, pending).unwrap();
    assert_eq!(t.join().unwrap().len(), 5);
    assert!(c.pending(None, false).unwrap().is_none());
}
fn database_at(tmp: &Temp, version: usize) -> (std::path::PathBuf, Connection) {
    let dir = tmp.child("data");
    let db = store::connect(&dir).unwrap();
    db.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    db.execute_batch(MIGRATION_LOG).unwrap();
    for (i, sql) in MIGRATIONS[..version].iter().enumerate() {
        db.execute_batch(sql).unwrap();
        db.execute(
            "INSERT INTO schema_migrations VALUES(?,?)",
            params![i + 1, digest(&SHA256, sql.as_bytes()).as_ref()],
        )
        .unwrap();
    }
    (dir, db)
}
fn prior_schema(tmp: &Temp) -> (std::path::PathBuf, Connection) {
    let (dir, db) = database_at(tmp, 27);
    seed(&db, true);
    (dir, db)
}

#[test]
fn archive_round_trip_accounts_for_gaps_zero_limits_unsigned_max_and_undated_groups() {
    let tmp = Temp::new();
    let (dir, db) = tmp.database();
    seed(&db, false);
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    add(&db, 1);
    add(&db, u64::MAX);
    group(&db, 1, u64::MAX, 2);
    assert!(capture(&c, batch(&c)).unwrap().is_none());
    seal(&db);
    let a = renewal(&db, CONTROL);
    let b = renewal(&db, CONTROL);
    db.execute(
        "INSERT INTO meter_archive_events(kind,allocation_id,request_ids,records)
            VALUES('renewal',?,?,2)",
        params![ALLOC, [*a.as_bytes(), *b.as_bytes()].concat()],
    )
    .unwrap();
    let job = c.begin(Kind::Metering, TIME).unwrap();
    let (src, inv) = capture(&c, job.batch).unwrap().unwrap();
    assert_eq!(inv.records, 2);
    assert_eq!(inv.first_ms, Some(DAY_UTC * 1000));
    assert_eq!(inv.last_ms, Some((DAY_UTC + DAY) * 1000 - 1));
    let range = inv.range.unwrap();
    assert_eq!((range.receipts, range.renewals, range.undated), (2, 0, 0));
    let first = transfer::stage(&c, job, src, inv).unwrap();
    let restored = transfer::restore(
        &cfg,
        &key,
        &first,
        &first.batch.blob(&cfg.state),
        &cfg.state,
    )
    .unwrap();
    let raw = std::fs::read_to_string(restored.path()).unwrap();
    assert!(raw.contains("18446744073709551615") && raw.contains("\"max_bytes\":0"));
    drop(c);
    seal(&db);
    let c = Catalog::open(&cfg, &key).unwrap();
    let next = c.begin(Kind::Metering, TIME + 1).unwrap();
    let (src, inv) = capture(&c, next.batch).unwrap().unwrap();
    let range = inv.range.unwrap();
    assert_eq!(range.previous, Some(first.stored_sha256));
    assert_eq!((range.receipts, range.renewals, range.undated), (0, 2, 2));
    assert_eq!((inv.first_ms, inv.last_ms), (None, None));
    transfer::stage(&c, next, src, inv).unwrap();
    assert!(capture(&c, batch(&c)).unwrap().is_none());
    assert_eq!(
        db.query_row("SELECT count(*) FROM traffic_receipts", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        2
    );
    assert!(db.execute("DELETE FROM traffic_renewals", []).is_err());
}

#[test]
fn legacy_upgrade_exports_every_sealed_key_once_even_across_small_batches() {
    let tmp = Temp::new();
    let (dir, mut db) = prior_schema(&tmp);
    for i in 1..=130 {
        add(&db, 2 * i);
        renewal(&db, CONTROL);
    }
    add(&db, u64::MAX);
    store::migrate(&mut db).unwrap();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let mut receipts = 0;
    let mut renewals = 0;
    let mut chain = Chain::default();
    let mut prev = None;
    for n in 0..10 {
        let c = Catalog::open(&cfg, &key).unwrap();
        let job = c.begin(Kind::Metering, TIME + n).unwrap();
        let Some((src, inv)) = export(&c, job.batch, 11500, || Ok(())).unwrap() else {
            assert!(!transfer::recover(&c, job).unwrap());
            break;
        };
        let range = inv.range.unwrap();
        assert_eq!(prev, range.previous);
        receipts += range.receipts;
        renewals += range.renewals;
        assert_eq!(range.undated, inv.records);
        assert!(inv.first_ms.is_none());
        let m = transfer::stage(&c, job, src, inv).unwrap();
        verify_blob(&key, &m, &m.batch.blob(&cfg.state)).unwrap();
        chain.append(m).unwrap();
        prev = Some(m.stored_sha256);
    }
    assert_eq!((receipts, renewals), (131, 130));
    assert_eq!(chain.counts(), (131, 130, 261));
    let c = Catalog::open(&cfg, &key).unwrap();
    assert!(capture(&c, batch(&c)).unwrap().is_none());
}
#[test]
fn orphan_renewal_fails_closed_even_if_it_only_exists_in_the_pre_upgrade_table() {
    let tmp = Temp::new();
    let (dir, mut db) = prior_schema(&tmp);
    renewal(&db, &Uuid::new_v4().to_string());
    store::migrate(&mut db).unwrap();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    assert!(matches!(capture(&c, batch(&c)), Err(Error::Integrity)));
    assert!(previous(&c).unwrap().is_none());
}
#[test]
fn concurrent_writer_cannot_extend_an_export_or_advance_a_failed_batch() {
    let tmp = Temp::new();
    let (dir, db) = tmp.database();
    seed(&db, false);
    for n in 1..=68 {
        add(&db, n);
        group(&db, n, n, 1);
    }
    seal(&db);
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let job = c.begin(Kind::Metering, TIME).unwrap();
    assert!(matches!(
        export(&c, job.batch, 100, || Ok(())),
        Err(Error::Limit)
    ));
    assert!(matches!(
        export(&c, job.batch, MAX_BYTES, || Err(Error::Busy)),
        Err(Error::Busy)
    ));
    assert!(previous(&c).unwrap().is_none());
    let (file, inv) = export(&c, job.batch, MAX_BYTES, || {
        add(&db, 70);
        group(&db, 70, 70, 1);
        seal(&db);
        Ok(())
    })
    .unwrap()
    .unwrap();
    assert_eq!(inv.records, 68);
    assert_eq!(inv.range.unwrap().seal.unwrap().through_event, 68);
    transfer::stage(&c, job, file, inv).unwrap();
    let next = capture(&c, batch(&c)).unwrap().unwrap().1;
    assert_eq!(next.records, 1);
    assert_eq!(next.range.unwrap().seal.unwrap().through_event, 69);
}
#[test]
fn a_corrupt_group_or_missing_receipt_never_advances_the_cursor() {
    let tmp = Temp::new();
    let (dir, db) = tmp.database();
    seed(&db, false);
    add(&db, 1);
    add(&db, 5);
    group(&db, 1, 5, 3);
    seal(&db);
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    assert!(matches!(capture(&c, batch(&c)), Err(Error::Integrity)));
    assert!(previous(&c).unwrap().is_none());
}
