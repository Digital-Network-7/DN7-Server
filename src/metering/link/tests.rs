//! A revoked first response may only release credit if writing was never
//! polled. Exercise the real SQL owner and the final socket send boundary.
use super::*;
use crate::{
    membership::Catalog,
    metering::{ledger::Ledger, policy::Budget, registry::Permission},
    transport::{Gate, Validity},
};
use dn7_protocol::{
    metering::v1::{Acquire, Control, Granted, Kind},
    types::{AccountId, ByteCount, UtcTimestamp},
};
use futures_util::Sink;
use serde_json::json;
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Instant as StdInstant,
};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Error;
use uuid::Uuid;

#[derive(Default)]
struct Writer {
    frames: Vec<Frame>,
    revoke_on_poll: Option<watch::Sender<()>>,
}
impl Sink<Frame> for Writer {
    type Error = Error;
    fn poll_ready(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Error>> {
        if self.revoke_on_poll.take().is_some() {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn start_send(mut self: Pin<&mut Self>, msg: Frame) -> std::result::Result<(), Error> {
        self.frames.push(msg);
        Ok(())
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Error>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Error>> {
        Poll::Ready(Ok(()))
    }
}
fn id<T: std::str::FromStr>() -> T {
    Uuid::new_v4().to_string().parse().ok().unwrap()
}

#[tokio::test]
async fn gate_closed_before_first_poll_refunds_only_a_proven_never_written_grant() {
    for before in [true, false] {
        let dir = std::env::temp_dir().join(format!("dn7-delivery-{}", Uuid::new_v4()));
        let db = Store::open(&dir).unwrap();
        let control = Control {
            relay_id: id(),
            instance_id: id(),
            control_id: id(),
        };
        let owner: AccountId = id();
        let (body,pending)=db.transaction(move|tx,wall|{
            tx.execute("INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,'a@example.invalid','test',0)",[owner.to_string()])?;
            let spec=Budget{owner_id:owner,bps:1_000,burst_bytes:ByteCount::new(30),high_bytes:ByteCount::new(150),
                overage:None,expires_at:UtcTimestamp::from_unix_millis((wall+600)*1_000).unwrap(),budget_ref:"fixture".into()};
            let plan:Catalog=serde_json::from_value(json!({"free":{"monthly_high_speed_bytes":"1000"},"pro":{},"ultra":{}})).unwrap();
            let q=Acquire{control,budget_ref:spec.budget_ref.clone(),kind:Kind::Terminal,task_id:id()};
            let journal=Ledger::at(tx,control,wall*1000)?;
            let (allocation,pending)=journal.reserve(&plan,&spec,&q,i64::MAX,None)?;
            Ok((Body::Granted(Granted{allocation,kind:q.kind,task_id:q.task_id}),pending))
        }).await.unwrap();
        assert!(pending.is_some());
        let validity = Validity::seconds(0, 4_102_444_800).unwrap();
        let (_owner, stopped) = watch::channel(());
        let (_events, events) = mpsc::channel(1);
        let mut channel = Channel {
            stopped,
            events,
            control,
            validity,
        };
        let (task, task_stopped) = watch::channel(());
        let (_share, share_stopped) = watch::channel(());
        let until = StdInstant::now() + Duration::from_secs(10);
        let permission = Permission {
            tasks: vec![Gate {
                stopped: task_stopped,
                validity,
                until,
            }],
            share: Gate {
                stopped: share_stopped,
                validity,
                until,
            },
            pending,
        };
        let request_id = Some(id());
        let response = Reply {
            message: Message { request_id, body },
            gate: Some(permission),
        };
        let mut writer = Writer::default();
        if before {
            drop(task)
        } else {
            writer.revoke_on_poll = Some(task)
        }
        let result = timeout(
            Duration::from_secs(2),
            send(&db, &mut channel, &mut writer, response),
        )
        .await
        .unwrap();
        if before {
            result.unwrap();
            assert_eq!(writer.frames.len(), 1);
            let sent = v1::decode(
                Direction::Down,
                writer.frames[0].clone().into_data().as_ref(),
            )
            .unwrap();
            assert_eq!(sent.request_id, request_id);
            assert_eq!(
                sent.body,
                Body::Denied(Denied {
                    control,
                    code: Denial::Expired
                })
            );
        } else {
            assert!(result.is_err());
            assert!(writer.frames.is_empty());
        }
        db.transaction(move |tx, _| {
            let row = tx.query_row(
                "SELECT t.withdrawn_ms IS NOT NULL,a.withdrawn_ms IS NOT NULL,p.totals
                FROM traffic_tasks t JOIN traffic_allocations a USING(allocation_id)
                JOIN traffic_periods p USING(owner_id,period)",
                [],
                |r| {
                    Ok((
                        r.get::<_, bool>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )?;
            assert_eq!((row.0, row.1), (before, before));
            let value: serde_json::Value = serde_json::from_str(&row.2).unwrap();
            assert_eq!(value["reserved"], if before { 0 } else { 150 });
            Ok(())
        })
        .await
        .unwrap();
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn renewal_tracks_all_originally_approved_tasks_until_the_last_gate_closes() {
    let valid = Validity::seconds(0, 4_102_444_800).unwrap();
    let gate = |watch: &watch::Sender<()>| Gate {
        stopped: watch.subscribe(),
        until: StdInstant::now() + Duration::from_secs(2),
        validity: valid,
    };
    let (a, _) = watch::channel(());
    let (b, _) = watch::channel(());
    let active = vec![gate(&a), gate(&b)];
    let expired = vec![gate(&a), gate(&b)];
    drop(a);
    assert_eq!(authorized(active, async { 8 }).await, Some(8));
    let task = async {
        drop(b);
        std::future::pending::<u8>().await
    };
    assert_eq!(
        timeout(Duration::from_secs(1), authorized(expired, task))
            .await
            .unwrap(),
        None
    );
}
