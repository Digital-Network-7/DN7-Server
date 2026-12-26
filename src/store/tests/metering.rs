//! Upgrade populated ledgers across the archive and recovery migrations.
use super::*;

fn ledger_at(root: &Temp, version: usize) -> Connection {
    let db = existing_accounts(root);
    for (index, migration) in MIGRATIONS[..version].iter().enumerate().skip(5) {
        db.execute_batch(migration).unwrap();
        db.execute(
            "INSERT INTO schema_migrations VALUES(?,?)",
            params![index + 1, digest(&SHA256, migration.as_bytes()).as_ref()],
        )
        .unwrap();
    }
    db
}

#[test]
fn schema_30_adopts_only_the_closed_prefix_and_seals_new_events_in_the_owner_transaction() {
    let root = Temp::new();
    let mut db = ledger_at(&root, 30);
    db.execute_batch(
        "INSERT INTO traffic_periods VALUES('old',1796083200,'{}');
         INSERT INTO meter_generations(control_id,relay_id,instance_id,closed)
             VALUES('control','relay','instance',0);
         INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,
             phase,permission,totals,expires_ms,rate_until_ms)
             VALUES('a','old',1796083200,'control','active','{}','{}',1400,1650);
         INSERT INTO traffic_tasks(id,allocation_id,kind,task_id) VALUES(7,'a','terminal','one');
         INSERT INTO traffic_receipts VALUES(7,x'0000000000000001',zeroblob(32)),
             (7,x'0000000000000002',randomblob(32));
         INSERT INTO meter_archive_events(kind,task,first_sequence,last_sequence,records)
             SELECT 'receipt',task,sequence,sequence,1 FROM traffic_receipts ORDER BY sequence;
         UPDATE meter_archive_source SET sealed_through=1;",
    )
    .unwrap();
    let seals = |db: &Connection| {
        db.prepare("SELECT through_event,seal_id FROM meter_archive_seals ORDER BY through_event")
            .unwrap()
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, [u8; 16]>(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    migrate(&mut db).unwrap();
    let old = seals(&db);
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].0, 1);
    assert_ne!(old[0].1, [0; 16]);
    let tx = db.transaction().unwrap();
    crate::metering::recover(&tx).unwrap();
    let rolled_back = seals(&tx);
    assert_eq!(rolled_back.len(), 2);
    tx.rollback().unwrap();
    assert_eq!(seals(&db), old);
    assert!(
        db.query_row(
            "SELECT sealed_through=1 AND (SELECT phase='active' FROM traffic_allocations)
         FROM meter_archive_source",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    let tx = db.transaction().unwrap();
    crate::metering::recover(&tx).unwrap();
    tx.commit().unwrap();
    let committed = seals(&db);
    assert_eq!(committed.len(), 2);
    assert_eq!(committed[0], old[0]);
    assert_eq!(committed[1].0, 2);
    assert_ne!(committed[1].1, old[0].1);
    assert_ne!(committed[1].1, rolled_back[1].1);
    migrate(&mut db).unwrap();
    let tx = db.transaction().unwrap();
    crate::metering::recover(&tx).unwrap();
    tx.commit().unwrap();
    for sql in [
        "UPDATE meter_archive_seals SET seal_id=randomblob(16)",
        "DELETE FROM meter_archive_seals",
        "INSERT OR REPLACE INTO meter_archive_seals VALUES(1,randomblob(16))",
        "INSERT OR REPLACE INTO meter_archive_seals VALUES(2,randomblob(16))",
        "INSERT INTO meter_archive_seals VALUES(3,randomblob(16))",
        "UPDATE meter_archive_source SET sealed_through=1",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
    assert_eq!(seals(&db), committed);
}

#[test]
fn schema_29_indexes_recoverable_shares_without_rewriting_evidence() {
    let root = Temp::new();
    let mut db = ledger_at(&root, 29);
    db.execute_batch(
        "INSERT INTO traffic_periods VALUES('old',1796083200,'{}');
         INSERT INTO meter_generations(control_id,relay_id,instance_id,closed)
             VALUES('control','relay','instance',0);
         INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,
             phase,permission,totals,expires_ms,rate_until_ms,receipt)
             SELECT value,'old',1796083200,'control',value,'{}','{}',1400,1650,
                    CASE WHEN value='settled' THEN '{}' END
             FROM json_each(json_array('active','draining','orphaned','conflict','settled'));
         INSERT INTO meter_settlements VALUES('settled',1000,42);
         INSERT INTO traffic_tasks(id,allocation_id,kind,task_id,complete)
             VALUES(9,'settled','terminal','one',1);
         INSERT INTO traffic_receipts VALUES(9,x'ffffffffffffffff',zeroblob(32));
         INSERT INTO traffic_renewals VALUES('control','request','settled',1400);",
    )
    .unwrap();
    let source: [u8; 16] = db
        .query_row("SELECT source_id FROM meter_archive_source", [], |r| {
            r.get(0)
        })
        .unwrap();
    migrate(&mut db).unwrap();
    assert!(
        db.query_row(
            "SELECT count(*)=5 AND min(phase=allocation_id) FROM traffic_allocations",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    let count = |db: &Connection| {
        db.query_row(
            "SELECT count(*) FROM traffic_allocations INDEXED BY meter_recoverable
         WHERE phase IN ('active','draining')",
            [],
            |r| r.get::<_, usize>(0),
        )
        .unwrap()
    };
    assert_eq!(count(&db), 2);
    for _ in 0..2 {
        let tx = db.transaction().unwrap();
        crate::metering::recover(&tx).unwrap();
        tx.commit().unwrap();
        migrate(&mut db).unwrap();
        assert_eq!(count(&db), 0);
        assert!(db.query_row(
            "SELECT source_id=? AND
             (SELECT closed FROM meter_generations WHERE control_id='control') AND
             (SELECT count(*)=5 AND sum(phase='orphaned')=3 AND
                sum(phase='conflict')=1 AND sum(phase='settled' AND receipt='{}')=1
              FROM traffic_allocations) AND
             (SELECT observed_wall=1000 AND observed_elapsed=42
              FROM meter_settlements WHERE allocation_id='settled') AND
             (SELECT digest=zeroblob(32) FROM traffic_receipts WHERE task=9 AND sequence=x'ffffffffffffffff') AND
             (SELECT expires_ms=1400 FROM traffic_renewals WHERE request_id='request')
             FROM meter_archive_source",
            [source],|r|r.get::<_,bool>(0)
        ).unwrap());
    }
}

#[test]
fn historical_meter_evidence_keeps_its_keys_without_acquiring_dates() {
    for version in [13, 27] {
        let root = Temp::new();
        let mut db = ledger_at(&root, version);
        db.execute_batch(
            r#"INSERT INTO traffic_periods VALUES('old',1796083200,
                 '{"known":{"up":18446744073709551614,"down":1,"high":12},"reserved":600}');
               INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,
                    phase,permission,totals,expires_ms,rate_until_ms,receipt)
               VALUES ('a','old',1796083200,'control','settled','{}','{}',1500,1750,'{}'),
                      ('b','old',1796083200,'control','active','{}','{}',1600,1850,NULL);
               INSERT INTO traffic_tasks(id,allocation_id,kind,task_id,last_report,complete)
               VALUES(8,'a','terminal','one','{}',1),(61,'b','terminal','two',NULL,0);
               INSERT INTO traffic_receipts VALUES(8,x'ffffffffffffffff',zeroblob(32));
               INSERT INTO traffic_renewals VALUES('control','request','a',1400),
                   ('mismatched','request','a',1300);"#,
        )
        .unwrap();
        migrate(&mut db).unwrap();
        let source = |db: &Connection| {
            db.query_row(
                "SELECT source_id,legacy_task,legacy_control,sealed_through
                 FROM meter_archive_source WHERE singleton=1",
                [],
                |r| {
                    Ok((
                        r.get::<_, [u8; 16]>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .unwrap()
        };
        let id = source(&db).0;
        assert_ne!(id, [0; 16]);
        for _ in 0..2 {
            migrate(&mut db).unwrap();
            let tx = db.transaction().unwrap();
            crate::metering::recover(&tx).unwrap();
            tx.commit().unwrap();
            assert_eq!(source(&db), (id, 61, 2, 0));
            assert!(db.query_row(
                r#"SELECT closed AND closed_wall IS NULL AND closed_elapsed IS NULL
                    AND (SELECT count(*)=0 FROM meter_settlements)
                    AND (SELECT count(*)=0 FROM meter_archive_events)
                    AND (SELECT elapsed=0 AND trusted=0 FROM meter_retention_clock)
                    AND (SELECT phase='orphaned' FROM traffic_allocations WHERE allocation_id='b')
                    AND (SELECT json_extract(totals,'$.reserved')=600 FROM traffic_periods)
                    AND (SELECT utc_day IS NULL AND totals='{"up":18446744073709551614,"down":1,"high":12}' FROM meter_daily)
                    AND EXISTS (SELECT 1 FROM traffic_receipts WHERE task=8
                         AND sequence=x'ffffffffffffffff' AND digest=zeroblob(32))
                    AND EXISTS (SELECT 1 FROM traffic_renewals WHERE control_id='control'
                         AND request_id='request' AND allocation_id='a' AND expires_ms=1400)
                    AND EXISTS (SELECT 1 FROM meter_generations JOIN traffic_renewals USING(control_id)
                         WHERE control_id='mismatched' AND closed AND expires_ms=1300)
                   FROM meter_generations WHERE control_id='control'"#,
                [], |r|r.get::<_,bool>(0)
            ).unwrap());
            for sql in [
                "DELETE FROM traffic_receipts",
                "UPDATE traffic_receipts SET digest=zeroblob(32)",
                "DELETE FROM traffic_renewals",
                "UPDATE traffic_renewals SET expires_ms=2200",
                "INSERT OR REPLACE INTO traffic_receipts VALUES(8,x'ffffffffffffffff',randomblob(32))",
                "INSERT OR REPLACE INTO traffic_renewals VALUES('control','request','a',2200)",
                "UPDATE meter_generations SET closed=0",
                "DELETE FROM meter_generations",
                "INSERT OR REPLACE INTO meter_generations(control_id,relay_id,instance_id,closed) VALUES('control','r','i',0)",
                "UPDATE meter_archive_source SET legacy_task=0",
            ] {
                assert!(db.execute(sql, []).is_err(), "{sql}");
            }
        }
    }
}
