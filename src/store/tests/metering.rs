//! Upgrade a populated early ledger and the most recent pre-archive schema.
use super::*;

#[test]
fn historical_meter_evidence_keeps_its_keys_without_acquiring_dates() {
    for version in [13, 27] {
        let root = Temp::new();
        let mut db = existing_accounts(&root);
        for (index, migration) in MIGRATIONS[..version].iter().enumerate().skip(5) {
            db.execute_batch(migration).unwrap();
            db.execute(
                "INSERT INTO schema_migrations VALUES(?,?)",
                params![index + 1, digest(&SHA256, migration.as_bytes()).as_ref()],
            )
            .unwrap();
        }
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
