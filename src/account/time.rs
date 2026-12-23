//! Browser expiry uses a durable upper observation and the actual wall time.
//! Never accept a not-yet-issued credential, even on a clock regression.
//! A passed deadline deletes the login before executing a fallible request.
use crate::error::{Error, Result};
use rusqlite::Transaction;

fn high_water(tx: &Transaction<'_>) -> Result<i64> {
    Ok(tx
        .prepare_cached("SELECT observed_at FROM browser_clock WHERE singleton=1")?
        .query_row([], |row| row.get(0))?)
}

fn advance(tx: &Transaction<'_>, now: i64) -> Result<()> {
    if tx
        .prepare_cached("UPDATE browser_clock SET observed_at=? WHERE singleton=1")?
        .execute([now])?
        != 1
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

pub(crate) fn expire(tx: &Transaction<'_>, now: i64) -> Result<()> {
    let high = high_water(tx)?;
    // Avoid periodic clock writes on a node with no active browser users.
    if now > high
        && tx
            .prepare_cached("SELECT 1 FROM browser_sessions LIMIT 1")?
            .exists([])?
    {
        advance(tx, now)?;
    }
    tx.prepare_cached("DELETE FROM browser_sessions WHERE expires_at<=?")?
        .execute([now.max(high)])?;
    Ok(())
}

pub(super) fn issue(tx: &Transaction<'_>, now: i64) -> Result<()> {
    let high = high_water(tx)?;
    if now < high {
        // Protect the lifetime bound without conflating a skewed clock with
        // a storage fault that would fence otherwise healthy control links.
        return Err(Error::BrowserClockBehind);
    }
    if now > high {
        advance(tx, now)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_logins_cannot_reappear_after_clock_regression_or_a_failed_request() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::store::test_schema(&db);
        db.execute_batch(
            "INSERT INTO accounts(id,email,password_hash,created_at) VALUES('a','a@example.invalid','test',1);
             INSERT INTO browser_sessions VALUES(zeroblob(32),'a',100,86500);
             INSERT INTO browser_sessions VALUES(randomblob(32),'a',200,86600);"
        ).unwrap();
        let tx = db.transaction().unwrap();
        expire(&tx, 86499).unwrap();
        assert_eq!(
            tx.query_row("SELECT count(*) FROM browser_sessions", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        expire(&tx, 86500).unwrap();
        tx.commit().unwrap();
        let failed = db.transaction().unwrap();
        failed.rollback().unwrap();
        let tx = db.transaction().unwrap();
        expire(&tx, 85000).unwrap();
        assert_eq!(high_water(&tx).unwrap(), 86500);
        assert_eq!(
            tx.query_row("SELECT count(*) FROM browser_sessions", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert!(
            !tx.prepare("SELECT 1 FROM browser_sessions WHERE token_hash=zeroblob(32)")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert_eq!(issue(&tx, 86499), Err(Error::BrowserClockBehind));
        issue(&tx, 86500).unwrap();
        assert!(
            tx.execute("UPDATE browser_clock SET observed_at=1", [])
                .is_err()
        );
        assert!(tx.execute("DELETE FROM browser_clock", []).is_err());
        assert!(
            tx.execute("INSERT OR REPLACE INTO browser_clock VALUES(1,1)", [])
                .is_err()
        );
    }
}
