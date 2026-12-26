use super::*;
use crate::backup::{Temp, catalog::Catalog};
use rusqlite::Connection;

fn populate(db: &Connection, n: usize) {
    db.execute(
        "WITH RECURSIVE all_rows(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM all_rows WHERE n<?)
      INSERT INTO jobs(id,kind,created_ms,phase,stored_bytes,records,digest,verified_ms)
      SELECT randomblob(16),1,n,5,128,1,randomblob(32),n+1 FROM all_rows",
        [n as u64],
    )
    .unwrap();
}

#[test]
fn limit_is_applied_to_the_requested_verified_prefix_only() {
    let tmp = Temp::new();
    let cfg = tmp.config(tmp.0.join("lost"));
    let key = SecretKey::generate().unwrap();
    let catalog = Catalog::open(&cfg, &key).unwrap();
    populate(&catalog.db, LIMIT);
    catalog
        .db
        .execute(
            "INSERT INTO jobs(id,kind,created_ms,phase,stored_bytes,records,digest)
        VALUES(randomblob(16),1,42,1,128,1,randomblob(32))",
            [],
        )
        .unwrap();
    let index = tmp.0.join("verified");
    assert_eq!(
        export(&cfg, &key, "verified", &index).unwrap()["batches"],
        LIMIT
    );
    let other = tmp.0.join("larger");
    assert_eq!(export(&cfg, &key, "local", &other), Err(Error::Limit));
    catalog
        .db
        .execute("UPDATE jobs SET phase=5,verified_ms=43 WHERE phase=1", [])
        .unwrap();
    assert_eq!(export(&cfg, &key, "verified", &other), Err(Error::Limit));
    assert!(!other.exists());
}

#[test]
fn index_pages_follow_queue_order_and_verified_gaps_fail_closed() {
    let t = Temp::new();
    let config = t.config(t.0.join("missing"));
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&config, &key).unwrap();
    let path = t.0.join("index");
    let policy = t.0.join("policy.json");
    for scope in ["local", "verified"] {
        assert_eq!(export(&config, &key, scope, &path), Err(Error::Incomplete));
        assert!(!path.exists());
    }
    populate(&c.db, PAGE + 1);
    // An incomplete full snapshot and a pending metering capture have
    // no place in this prefix, even after a crash.
    c.begin(Kind::Full, 551).unwrap();
    c.begin(Kind::Metering, 552).unwrap();
    let summary = export(&config, &key, "verified", &path).unwrap();
    assert_eq!(summary["scope"], "verified");
    assert_eq!(summary["batches"], PAGE + 1);
    let first = list(&config, &key, &policy, &path, "0").unwrap();
    assert_eq!(first["next"], PAGE);
    assert_eq!(first["entries"][0]["created_ms"], 1);
    assert_eq!(first["entries"][PAGE - 1]["created_ms"], PAGE);
    let last = list(&config, &key, &policy, &path, &PAGE.to_string()).unwrap();
    assert!(last["next"].is_null());
    assert_eq!(last["entries"].as_array().unwrap().len(), 1);
    assert_eq!(last["entries"][0], summary["last"]);
    for invalid in ["+1", "01", "101", "18446744073709551615"] {
        assert_eq!(
            list(&config, &key, &policy, &path, invalid),
            Err(Error::Config)
        );
    }
    c.db.execute("UPDATE jobs SET phase=4,verified_ms=NULL WHERE seq=2", [])
        .unwrap();
    let later = t.0.join("later");
    assert_eq!(
        export(&config, &key, "verified", &later),
        Err(Error::Integrity)
    );
    assert!(!later.exists());
    let mut changed = config;
    changed.s3.as_mut().unwrap().bucket = "elsewhere".into();
    assert_eq!(
        export(&changed, &key, "verified", &later),
        Err(Error::Config)
    );
    assert!(!later.exists());
    // The saved index remains independently readable. It says nothing
    // about the current contents of a storage service.
    changed.s3 = None;
    assert_eq!(list(&changed, &key, &policy, &path, "0").unwrap(), first);
    changed.environment = Environment::Production;
    assert_eq!(
        list(&changed, &key, &policy, &path, "0"),
        Err(Error::Integrity)
    );
    changed.environment = Environment::Test;
    changed.dataset = Uuid::new_v4();
    assert_eq!(
        list(&changed, &key, &policy, &path, "0"),
        Err(Error::Integrity)
    );
}
