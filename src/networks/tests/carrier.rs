use super::*;
use crate::networks::{
    delivery::{self, Step},
    rebind,
};
use dn7_protocol::network::v1::{Action, Carrier, Change};

const A: &str = "7bb9f7c1-6032-4947-9ed7-000000000002";
const B: &str = "7bb9f7c1-6032-4947-9ed7-000000000003";
const CN: &str = "7bb9f7c1-6032-4947-9ed7-000000000004";
const DEVICE: &str = "7bb9f7c1-6032-4947-9ed7-000000000005";
const AGENT: &str = "7bb9f7c1-6032-4947-9ed7-000000000006";

fn peer(id: &str) -> Carrier {
    Carrier {
        relay_id: id.parse().unwrap(),
        instance_id: "7bb9f7c1-6032-4947-9ed7-000000000001".parse().unwrap(),
        region: Region::Overseas,
    }
}
fn fixture() -> Connection {
    let mut db = setup();
    let tx = db.transaction().unwrap();
    tx.execute("DELETE FROM network_deliveries", []).unwrap();
    tx.execute(
        "INSERT INTO agent_bindings VALUES('k','u',?,?,'device',1,NULL)",
        params![DEVICE, AGENT],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO route_partitions VALUES(?,'overseas'),(?,'overseas'),(?,'mainland')",
        params![A, B, CN],
    )
    .unwrap();
    assert!(request(&tx, CN).is_err());
    request(&tx, A).unwrap();
    tx.commit().unwrap();
    db
}

fn request(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<usize> {
    tx.execute(
        "INSERT INTO network_requests SELECT id,?,?,1 FROM private_networks",
        params![AGENT, id],
    )
}
fn take(tx: &Transaction<'_>, id: &str, now: i64, action: Action) -> Change {
    let Step::State(current) = delivery::next(tx, now, peer(id), None).unwrap() else {
        panic!("missing pending state")
    };
    assert_eq!(current.action, action);
    current
}

#[test]
fn expiry_supersedes_unacknowledged_state_and_reconnect_replays_only_latest() {
    let mut db = fixture();
    let sent = {
        let tx = db.transaction().unwrap();
        assert!(delivery::due(&tx, END - 2, A).unwrap());
        assert_eq!(
            delivery::next(&tx, END - 2, peer(B), Some("")),
            Ok(Step::Current)
        );
        let sent = take(&tx, A, END - 2, Action::Recheck);
        assert!(!delivery::due(&tx, END - 2, A).unwrap());
        assert_eq!(
            delivery::next(&tx, END - 2, peer(A), None).unwrap(),
            Step::Wait(1)
        );
        tx.commit().unwrap();
        sent
    };
    step(&mut db, END).unwrap();
    let tx = db.transaction().unwrap();
    assert!(!delivery::record(&tx, peer(A), sent).unwrap());
    let frozen = take(&tx, A, END, Action::Freeze);
    assert_eq!(frozen.revision, sent.revision + 1);
    assert!(
        !delivery::record(
            &tx,
            peer(A),
            Change {
                action: Action::Recheck,
                ..frozen
            }
        )
        .unwrap()
    );
    assert!(!delivery::record(&tx, peer(B), frozen).unwrap());
    assert_eq!(
        delivery::record(
            &tx,
            Carrier {
                region: Region::Mainland,
                ..peer(A)
            },
            frozen
        ),
        Err(Error::Forbidden)
    );
    assert!(delivery::record(&tx, peer(A), frozen).unwrap());
    assert_eq!(
        delivery::next(&tx, END, peer(A), None).unwrap(),
        Step::Current
    );
    assert_eq!(
        delivery::next(&tx, END, peer(A), Some("")).unwrap(),
        Step::State(frozen)
    );
    assert_eq!(
        delivery::next(&tx, END, peer(A), Some(&frozen.network_id.to_string())).unwrap(),
        Step::Current
    );
    tx.execute("DELETE FROM network_requests", []).unwrap();
    assert!(request(&tx, A).is_err());
    assert!(!delivery::record(&tx, peer(A), frozen).unwrap());
    let last = take(&tx, A, END, Action::Withdraw);
    assert!(delivery::record(&tx, peer(A), last).unwrap());
    assert!(!delivery::record(&tx, peer(A), last).unwrap());
    assert_eq!(count(&tx, "SELECT count(*) FROM network_deliveries"), 0);
}

#[test]
fn missed_receipts_back_off_persistently_without_stranding_a_backward_clock() {
    let mut db = fixture();
    let mut now = END - 100;
    for delay in [1, 2, 4, 4] {
        let tx = db.transaction().unwrap();
        take(&tx, A, now, Action::Recheck);
        assert_eq!(
            delivery::next(&tx, now, peer(A), None).unwrap(),
            Step::Wait(delay)
        );
        tx.commit().unwrap();
        now += delay as i64;
    }
    let tx = db.transaction().unwrap();
    assert!(delivery::due(&tx, now - 90, A).unwrap());
    take(&tx, A, now - 90, Action::Recheck);
}

#[test]
fn transfer_and_retirement_withdraw_only_the_old_carrier_without_reassigning_across_regions() {
    let mut db = fixture();
    let tx = db.transaction().unwrap();
    let a = take(&tx, A, END - 1, Action::Recheck);
    let id = AGENT.parse().unwrap();
    rebind(&tx, id, Some(peer(A).relay_id)).unwrap();
    assert!(delivery::record(&tx, peer(A), a).unwrap());
    rebind(&tx, id, Some(peer(B).relay_id)).unwrap();
    let withdrawn = take(&tx, A, END - 1, Action::Withdraw);
    let b = take(&tx, B, END - 1, Action::Recheck);
    assert_eq!(b.revision, withdrawn.revision);
    assert!(delivery::record(&tx, peer(A), withdrawn).unwrap());
    tx.execute(
        "INSERT INTO route_retirements VALUES(?,?,1)",
        params![B, END],
    )
    .unwrap();
    assert!(!delivery::record(&tx, peer(B), b).unwrap());
    let latest = take(&tx, B, END - 1, Action::Withdraw);
    assert_eq!(
        count(
            &tx,
            "SELECT count(*) FROM network_requests WHERE relay_id IS NULL"
        ),
        1
    );
    assert!(rebind(&tx, id, Some(peer(B).relay_id)).is_err());
    rebind(&tx, id, Some(peer(CN).relay_id)).unwrap();
    assert_eq!(
        count(
            &tx,
            "SELECT count(*) FROM network_requests WHERE relay_id IS NULL"
        ),
        1
    );
    assert!(delivery::record(&tx, peer(B), latest).unwrap());
    rebind(&tx, id, Some(peer(A).relay_id)).unwrap();
    assert!(take(&tx, A, END - 1, Action::Recheck).revision > latest.revision);
}

#[test]
fn credential_retirement_and_network_deletion_cannot_resurrect_an_intent() {
    for sql in [
        "UPDATE agent_bindings SET revoked_at=2",
        "UPDATE private_networks SET state='deleted',deleted_at=2,revision=revision+1",
    ] {
        let mut db = fixture();
        let tx = db.transaction().unwrap();
        tx.execute(sql, []).unwrap();
        assert_eq!(count(&tx, "SELECT count(*) FROM network_requests"), 0);
        assert!(request(&tx, A).is_err());
        let last = take(&tx, A, END, Action::Withdraw);
        assert!(delivery::record(&tx, peer(A), last).unwrap());
    }
}
