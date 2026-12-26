use super::*;
use rusqlite::Connection;

fn setup() -> (Connection, i64) {
    let mut db = Connection::open_in_memory().unwrap();
    crate::store::test_schema(&db);
    let tx = db.transaction().unwrap();
    let start = tx
        .query_row("SELECT unixepoch('2026-12-24T10:00:00+08:00')", [], |r| {
            r.get(0)
        })
        .unwrap();
    for (id, name) in [("one", "alpha"), ("two", "bravo")] {
        tx.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?1,?2||'@dn7.cn','unused',?3)",params![id,name,start]).unwrap();
        register(&tx, id, name, &format!("{id}@example.invalid"), None, start).unwrap();
    }
    tx.commit().unwrap();
    (db, start)
}
fn rename(value: &str, confirm: Option<&str>) -> Change {
    Change::Rename {
        name: value.into(),
        release: confirm.map(str::to_owned),
    }
}
fn restore(value: &str) -> Change {
    Change::Restore { name: value.into() }
}
fn execute(db: &mut Connection, rev: i64, op: Change, now: i64) -> Result<Profile> {
    let tx = db.transaction()?;
    let profile = apply(&tx, "one", rev, op, now)?;
    tx.commit()?;
    Ok(profile)
}

#[test]
fn calendar_boundary_and_new_year_restore_do_not_restore_credits() {
    let (mut db, start) = setup();
    let x = execute(&mut db, 1, rename("ZULU", None), start).unwrap();
    assert_eq!((x.year, x.remaining, x.name.as_str()), (2026, 0, "zulu"));
    assert_eq!(x.next_reset_at, start + 7 * 86400 + 14 * 3600);
    assert_eq!(
        execute(
            &mut db,
            2,
            rename("next", Some("alpha")),
            x.next_reset_at - 1
        ),
        Err(Error::RenameSpent)
    );
    let y = execute(&mut db, 2, restore("alpha"), x.next_reset_at).unwrap();
    assert_eq!((y.year, y.remaining, y.name.as_str()), (2027, 0, "alpha"));
    assert!(!y.protected.unwrap().can_restore);
    assert_eq!(
        execute(&mut db, 3, restore("zulu"), x.next_reset_at + 1),
        Err(Error::OperationConflict)
    );
    assert_eq!(
        execute(&mut db, 3, rename("next", None), x.next_reset_at + HOLD + 5),
        Err(Error::RenameSpent)
    );
    assert_eq!(
        execute(&mut db, 3, rename("next", None), y.next_reset_at)
            .unwrap()
            .year,
        2028
    );
}

#[test]
fn same_year_restore_does_not_allow_bouncing_or_double_spending() {
    let (mut db, at) = setup();
    let old = execute(&mut db, 1, rename("gamma", None), at).unwrap();
    let new = execute(&mut db, 2, restore("alpha"), at + 1).unwrap();
    assert_eq!(old.next_reset_at, new.next_reset_at);
    assert_eq!(new.remaining, 0);
    assert_eq!(
        execute(&mut db, 3, restore("gamma"), at + 2),
        Err(Error::OperationConflict)
    );
    assert_eq!(
        execute(&mut db, 3, rename("bravo", Some("gamma")), at + 3),
        Err(Error::RenameSpent)
    );
    let next = execute(
        &mut db,
        3,
        rename("delta", Some("gamma")),
        new.next_reset_at,
    )
    .unwrap();
    assert_eq!(next.protected.unwrap().name, "alpha");
}

#[test]
fn second_change_requires_exact_early_release_and_preserves_claim_on_conflict() {
    let (mut db, at) = setup();
    let now = execute(&mut db, 1, rename("gamma", None), at)
        .unwrap()
        .next_reset_at;
    for release in [None, Some("other")] {
        assert_eq!(
            execute(&mut db, 2, rename("delta", release), now),
            Err(Error::ReleaseRequired)
        );
    }
    assert_eq!(
        execute(&mut db, 1, rename("delta", Some("alpha")), now),
        Err(Error::VersionConflict)
    );
    assert_eq!(
        execute(&mut db, 2, rename("bravo", Some("alpha")), now),
        Err(Error::EmailTaken)
    );
    assert_eq!(
        available(&db.transaction().unwrap(), "alpha"),
        Err(Error::EmailTaken)
    );
    let x = execute(&mut db, 2, rename("delta", Some("alpha")), now).unwrap();
    assert_eq!(x.protected.unwrap().name, "gamma");
    let tx = db.transaction().unwrap();
    available(&tx, "alpha").unwrap();
    let y = apply(&tx, "two", 1, rename("alpha", None), now).unwrap();
    assert_eq!(y.name, "alpha");
    assert_eq!(read(&tx, "one", now).unwrap().name, "delta");
}

#[test]
fn release_at_exact_second_and_no_wall_clock_revival() {
    let (mut db, at) = setup();
    execute(&mut db, 1, rename("gamma", None), at).unwrap();
    let tx = db.transaction().unwrap();
    expire(&tx, at + HOLD - 1).unwrap();
    assert_eq!(available(&tx, "alpha"), Err(Error::EmailTaken));
    expire(&tx, at + HOLD).unwrap();
    available(&tx, "alpha").unwrap();
    assert_eq!(expire(&tx, at + HOLD - 1), Err(Error::BrowserClockBehind));
    assert_eq!(
        apply(&tx, "one", 2, restore("alpha"), at + HOLD),
        Err(Error::OperationConflict)
    );
    assert_eq!(read(&tx, "one", at + HOLD).unwrap().remaining, 1);
}

#[test]
fn invalid_names_reserved_routes_and_internal_recovery_addresses() {
    for value in [
        "ab",
        "a..b",
        "-abc",
        "abc.",
        "abc@dn7.cn",
        " 登录",
        "ADMIN",
        "PostMaster",
        "x/y",
        "abcdefghijklmnopqrstuvwxyz0123456",
    ] {
        assert!(normalize(value).is_err(), "{value}")
    }
    for email in ["a@dn7.cn", "  a@SuB.Dn7.cn", "x@", "invalid"] {
        assert!(external(email).is_err(), "{email}")
    }
    assert_eq!(normalize("WxAbcd1234").unwrap(), "wxabcd1234");
    assert_eq!(
        external(" Example@Example.org ").unwrap(),
        "example@example.org"
    );
}
