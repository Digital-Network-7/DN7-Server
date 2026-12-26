//! Encrypted snapshot plus incremental archive from actual ledger operations.
use super::*;
use crate::store::clock::Reading;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Settled,
    InFlight,
    Uncertain,
    Conflicting,
}

#[test]
fn restored_ledger_preserves_replay_proofs_reservations_and_closed_generations() {
    for state in [
        State::Settled,
        State::InFlight,
        State::Uncertain,
        State::Conflicting,
    ] {
        crate::backup::rehearse_ledger(
            |db| {
                let tx = db.transaction().unwrap();
                let owner: AccountId = id();
                tx.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,'restore@example.invalid','test',0)", [owner.to_string()]).unwrap();
                let b = spec(owner);
                let a = request(peer());
                Clock::start(
                    &tx,
                    Reading {
                        wall: MONTH,
                        mono: Instant::now(),
                    },
                )
                .unwrap();
                let g = grant(&tx, &b, &a, N).unwrap();
                let key: RequestId = id();
                let ledger = Ledger::at(&tx, a.control, N + 1000).unwrap();
                let renewed = ledger.renew(&b, g.scope, key, i64::MAX).unwrap();
                assert_eq!(renewed, ledger.renew(&b, g.scope, key, i64::MAX).unwrap());
                let old = report(&g, &a, 1, 3, 2, false);
                let mut last = report(&g, &a, 4, 7, 6, state != State::InFlight);
                if state == State::Uncertain {
                    last.unknown_down = ByteCount::new(13);
                    last.unknown_high = ByteCount::new(13);
                }
                ledger.report(old).unwrap();
                ledger.report(last).unwrap();
                ledger.report(old).unwrap();
                match state {
                    State::Settled => {
                        let proof = returned(&g, 1, 7, 6);
                        ledger.settle(proof).unwrap();
                        ledger.settle(proof).unwrap();
                        disconnect(&tx, a.control, MONTH + 1).unwrap();
                    }
                    State::Conflicting => assert_eq!(
                        ledger.report(report(&g, &a, 1, 3, 3, false)),
                        Err(denied(Denial::Conflict))
                    ),
                    State::Uncertain => assert_eq!(
                        ledger.settle(returned(&g, 1, 7, 6)),
                        Err(denied(Denial::Conflict))
                    ),
                    State::InFlight => {}
                }
                super::super::clock::seal(&tx).unwrap();
                let before = totals(&tx, &b);
                assert_eq!(
                    before.known,
                    Counts {
                        up: 7,
                        down: 6,
                        high: 13
                    }
                );
                assert_eq!(
                    before.reserved,
                    if state == State::Settled { 0 } else { 587 }
                );
                tx.commit().unwrap();
                (b, a, g, key, renewed.expires_at.unix_millis(), before, last)
            },
            |(b, a, g, key, expires, before, last), db, rows| {
                let tx = db.transaction().unwrap();
                assert_eq!(totals(&tx, &b), before);
                let proofs = tx
                    .prepare("SELECT sequence,digest FROM traffic_receipts ORDER BY sequence")
                    .unwrap()
                    .query_map([], |row| {
                        Ok((
                            u64::from_be_bytes(row.get::<_, [u8; 8]>(0)?),
                            row.get::<_, [u8; 32]>(1)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(proofs.len(), 2);
                assert_eq!((proofs[0].0, proofs[1].0), (1, 4));
                let mut receipts = Vec::new();
                let mut renewals = Vec::new();
                for row in rows {
                    assert_eq!(row["share"]["owner"], b.owner_id.to_string());
                    assert_eq!(row["share"]["period"], MONTH);
                    assert_eq!(
                        row["share"]["allocation"],
                        g.scope.allocation_id.to_string()
                    );
                    assert_eq!(row["utc_day"], MONTH);
                    if let Some(items) = row["rows"]["receipts"]["proofs"].as_array() {
                        receipts.extend(items.iter().cloned());
                    } else {
                        renewals.extend(
                            row["rows"]["renewals"]["requests"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .cloned(),
                        );
                    }
                }
                assert_eq!(json!(receipts), json!(proofs));
                assert_eq!(json!(renewals), json!([[key.to_string(), expires]]));
                recover(&tx).unwrap();
                recover(&tx).unwrap();
                let ledger = Ledger::at(&tx, a.control, N + 2000).unwrap();
                assert_eq!(ledger.report(last), Err(denied(Denial::Expired)));
                assert_eq!(
                    ledger.renew(&b, g.scope, key, i64::MAX),
                    Err(denied(Denial::Expired))
                );
                assert_eq!(
                    ledger.settle(returned(&g, 1, 7, 6)),
                    Err(denied(Denial::Expired))
                );
                assert!(register(&tx, a.control).is_err());
                assert_eq!(totals(&tx, &b), before);
                assert!(tx.execute("DELETE FROM traffic_receipts", []).is_err());
                tx.commit().unwrap();
            },
        );
    }
}
