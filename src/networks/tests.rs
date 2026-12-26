use super::*;
use rusqlite::Connection;

pub(super) const END: i64 = 2_000_000_000;
const DAY_S: i64 = DAY as i64;

pub(super) fn setup() -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    crate::store::test_schema(&db);
    let tx = db.transaction().unwrap();
    tx.execute(
        "INSERT INTO accounts(id,email,password_hash,created_at,plan,membership_started_at,membership_ends_at)
            VALUES('u','u@example.invalid','dummy',1,'pro',1,?)",
        [END],
    ).unwrap();
    tx.execute_batch(
        "INSERT INTO network_profiles(owner_id) VALUES('u');
         INSERT INTO private_networks(id,owner_id,name,name_key,region,created_at,state,revision)
            VALUES('ad696cf2-28f3-4d47-a54b-a8bb65cf9427','u','A','a','overseas',1,'eligible',1);
         INSERT INTO network_deliveries(network_id,relay_id,revision,acknowledged,retry_at)
            SELECT id,'test',1,1,0 FROM private_networks;",
    )
    .unwrap();
    reconcile(&tx, "u", END - 9 * DAY_S).unwrap();
    tx.commit().unwrap();
    db
}

fn step(db: &mut Connection, now: i64) -> Result<()> {
    let tx = db.transaction()?;
    tick(&tx, now)?;
    tx.commit()?;
    Ok(())
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn no_client_required_milestones_and_deadlines_are_exact_and_durable() {
    let mut db = setup();
    for (i, days) in [7, 3, 1].into_iter().enumerate() {
        let at = END - days * DAY_S;
        step(&mut db, at - 1).unwrap();
        assert_eq!(count(&db, "SELECT count(*) FROM network_notices"), i as i64);
        for now in [at, at, at - 120] {
            step(&mut db, now).unwrap();
            assert_eq!(
                count(&db, "SELECT count(*) FROM network_notices"),
                i as i64 + 1
            );
            assert_eq!(count(&db, "SELECT min(days) FROM network_notices"), days);
        }
    }
    step(&mut db, END - 1).unwrap();
    assert_eq!(count(&db, "SELECT revision FROM network_deliveries"), 1);
    for now in [END, END, END - 3600, END + 1] {
        step(&mut db, now).unwrap();
        assert_eq!(
            count(&db, "SELECT count(*) FROM accounts WHERE plan='free'"),
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM admin_events WHERE action='membership.expire'"
            ),
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM network_deliveries WHERE revision=2 AND acknowledged=1"
            ),
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM private_networks WHERE state='frozen_region'"
            ),
            1
        );
    }
}

#[test]
fn renewal_supersedes_old_notices_and_missed_windows_coalesce() {
    let mut db = setup();
    step(&mut db, END - DAY_S).unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM network_notices"), 1);
    let new_end = END + 30 * DAY_S;
    db.execute(
        "UPDATE accounts SET membership_revision=membership_revision+1,membership_ends_at=?",
        [new_end],
    )
    .unwrap();
    step(&mut db, END - 1).unwrap();
    step(&mut db, END).unwrap();
    assert_eq!(
        count(&db, "SELECT next_notice FROM network_profiles"),
        new_end - 7 * DAY_S
    );
    assert_eq!(count(&db, "SELECT revision FROM network_deliveries"), 1);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM network_notices WHERE membership_revision=2"
        ),
        0
    );
    step(&mut db, new_end - 2 * DAY_S).unwrap();
    assert_eq!(
        count(
            &db,
            "SELECT days FROM network_notices WHERE membership_revision=2"
        ),
        3
    );
}

#[test]
fn suspension_fences_carriers_even_for_an_entitled_network() {
    let mut db = setup();
    for (suspended, rev) in [(1, 2), (1, 2), (0, 3)] {
        db.execute("UPDATE accounts SET suspended=?", [suspended])
            .unwrap();
        step(&mut db, END - 1).unwrap();
        assert_eq!(
            count(&db, "SELECT disabled FROM private_networks"),
            suspended
        );
        assert_eq!(count(&db, "SELECT revision FROM network_deliveries"), rev);
    }
}

#[test]
fn downstream_failure_rolls_back_expiration_ledger_and_clock() {
    let mut db = setup();
    db.execute_batch(
        "CREATE TRIGGER faulty_delivery BEFORE UPDATE ON network_deliveries
         BEGIN SELECT RAISE(ABORT,'disk'); END;",
    )
    .unwrap();
    assert!(step(&mut db, END).is_err());
    assert_eq!(count(&db, "SELECT count(*) FROM network_changes"), 0);
    assert_eq!(
        count(&db, "SELECT count(*) FROM accounts WHERE plan='pro'"),
        1
    );
    assert_eq!(count(&db, "SELECT count(*) FROM admin_events"), 0);
    assert_eq!(count(&db, "SELECT observed_at FROM membership_clock"), 0);
    db.execute_batch("DROP TRIGGER faulty_delivery").unwrap();
    step(&mut db, END).unwrap();
    assert_eq!(count(&db, "SELECT revision FROM network_deliveries"), 2);
}

#[test]
fn restored_overdue_rows_cannot_be_extended_by_a_clock_rollback() {
    let mut db = setup();
    db.execute("UPDATE membership_clock SET observed_at=?", [END])
        .unwrap();
    step(&mut db, END - 1).unwrap();
    assert_eq!(
        count(&db, "SELECT count(*) FROM accounts WHERE plan='free'"),
        1
    );
    assert_eq!(count(&db, "SELECT observed_at FROM membership_clock"), END);
}

mod carrier;
