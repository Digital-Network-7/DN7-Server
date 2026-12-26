use super::*;
use crate::backup::Temp;
use std::{fs, os::unix::fs::symlink};

const TEST: Limits = Limits {
    max_bytes: 32 << 20,
    floor: 1 << 20,
    wal_growth: 8 << 20,
};

#[test]
fn online_wal_snapshot_is_one_view_during_concurrent_commits_and_restores_without_sidecars() {
    let temp = Temp::new();
    let (dir, writer) = temp.database();
    let spool = temp.child("spool");
    writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint=0;
        INSERT INTO auth_attempts VALUES(zeroblob(2097152),10,1);",
        )
        .unwrap();
    let mut steps = 0;
    let (file, inv) = capture(&dir, &spool, TEST, || {
        writer.execute("UPDATE auth_attempts SET attempts=attempts+1", [])?;
        steps += 1;
        Ok(())
    })
    .unwrap();
    assert!(steps > 0);
    let attempts = |c: &Connection| {
        c.query_row("SELECT attempts FROM auth_attempts", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(attempts(&writer), 1 + steps);
    assert_eq!(attempts(&read_db(file.path()).unwrap()), 1);
    assert_eq!(inv.schema, MIGRATIONS.len());
    assert_eq!(inv, verify(file.path()).unwrap());
    assert_eq!(fs::read_dir(&spool).unwrap().count(), 1);
    let target = temp.child("target");
    file.publish(&target.join(DB)).unwrap();
    let mut restored = crate::store::connect(&target).unwrap();
    crate::store::migrate(&mut restored).unwrap();
    assert_eq!(attempts(&restored), 1);
    assert_eq!(attempts(&writer), 1 + steps);
}

#[test]
fn reject_disk_pressure_wal_growth_unknown_history_and_drift_without_touching_live_rows() {
    let temp = Temp::new();
    let (dir, writer) = temp.database();
    let spool = temp.child("spool");
    writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint=0;
        INSERT INTO auth_attempts VALUES(zeroblob(2097152),10,1);",
        )
        .unwrap();
    assert!(matches!(
        full(
            &dir,
            &spool,
            Limits {
                floor: u64::MAX,
                ..TEST
            }
        ),
        Err(Error::Space)
    ));
    assert!(matches!(
        full(
            &dir,
            &spool,
            Limits {
                max_bytes: 1,
                ..TEST
            }
        ),
        Err(Error::Limit)
    ));
    assert!(matches!(
        capture(
            &dir,
            &spool,
            Limits {
                wal_growth: 0,
                ..TEST
            },
            || {
                writer.execute("INSERT INTO auth_attempts VALUES(randomblob(32),100,1)", [])?;
                Ok(())
            }
        ),
        Err(Error::Busy)
    ));
    writer
        .execute_batch("CREATE TABLE unexpected(marker TEXT)")
        .unwrap();
    assert!(matches!(full(&dir, &spool, TEST), Err(Error::Schema)));
    writer.execute_batch("DROP TABLE unexpected; UPDATE schema_migrations SET checksum=zeroblob(32) WHERE version=1").unwrap();
    assert!(matches!(full(&dir, &spool, TEST), Err(Error::Schema)));
    assert_eq!(fs::read_dir(spool).unwrap().count(), 0);
    assert_eq!(
        writer
            .query_row("SELECT count(*) FROM auth_attempts", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[test]
fn no_linked_files_in_source_or_configuration() {
    let temp = Temp::new();
    let (dir, writer) = temp.database();
    let data = dir.join(DB);
    let other = temp.0.join("alias");
    fs::hard_link(&data, &other).unwrap();
    assert!(matches!(source(&dir), Err(Error::Access)));
    assert!(matches!(private::read(&other, 64), Err(Error::Access)));
    fs::remove_file(&other).unwrap();
    symlink(&data, &other).unwrap();
    assert!(private::open(&other).is_err());
    let alternate = temp.child("other");
    symlink(&data, alternate.join(DB)).unwrap();
    assert!(matches!(source(&alternate), Err(Error::Access)));
    drop(writer);
}
