use super::*;
use crate::routes::{fixture, send};
use dn7_protocol::{
    route::v1::{self, Direction, LEASE_MS, Renewed},
    types::SequenceNumber,
};
use futures_util::Sink;
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio_tungstenite::tungstenite::{Error as TransportError, Message as Frame};

#[derive(Default)]
struct Wire {
    pending: bool,
    messages: Vec<Frame>,
}
impl Sink<Frame> for Wire {
    type Error = TransportError;
    fn poll_ready(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn start_send(mut self: Pin<&mut Self>, item: Frame) -> std::result::Result<(), Self::Error> {
        self.messages.push(item);
        Ok(())
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        if self.pending {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_close(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

fn valid() -> Validity {
    Validity::seconds(0, 4_102_444_800).unwrap()
}
fn response(peer: &Sender, direction: Direction) -> (Reply, watch::Sender<()>) {
    let (cancel, stopped) = watch::channel(());
    let gate = StandbyGate {
        permission: Gate {
            until: Instant::now() + Duration::from_secs(30),
            stopped,
            validity: valid(),
        },
        departed: peer.departed.clone(),
    };
    let renewal = Renewed {
        route: fixture(),
        sequence: SequenceNumber::new(1),
        ttl_ms: LEASE_MS,
    };
    let body = match direction {
        Direction::RelayDown => Body::Renewed(renewal),
        Direction::AgentDown => Body::Refreshed(renewal),
        _ => unreachable!(),
    };
    let message = Message {
        request_id: Some(fresh().unwrap()),
        body,
    };
    (
        Reply {
            message,
            gate: Some(gate),
        },
        cancel,
    )
}

#[tokio::test]
async fn cancellation_before_the_first_write_only_denies_that_reply() {
    for direction in [Direction::RelayDown, Direction::AgentDown] {
        for cause in 0..3 {
            let (_sink, mut channel) = Sender::open(valid(), 8);
            let (first, first_channel) = Sender::open(valid(), 8);
            let (second, _second_channel) = Sender::open(valid(), 8);
            let (mut canceled, cancel) = response(&first, direction);
            let first_id = canceled.message.request_id;
            let first_route = canceled.message.body.route();
            let (granted, _keep) = response(&second, direction);
            let second_id = granted.message.request_id;
            let second_route = granted.message.body.route();
            match cause {
                0 => drop(cancel),
                1 => drop(first_channel),
                _ => canceled.gate.as_mut().unwrap().permission.until = Instant::now(),
            }
            let mut wire = Wire::default();
            send(&mut wire, &mut channel, direction, canceled)
                .await
                .unwrap();
            send(&mut wire, &mut channel, direction, granted)
                .await
                .unwrap();
            assert_eq!(wire.messages.len(), 2);
            let decoded = |index: usize| {
                v1::decode(
                    direction,
                    wire.messages[index].to_text().unwrap().as_bytes(),
                )
                .unwrap()
            };
            let denied = decoded(0);
            assert_eq!(denied.request_id, first_id);
            match direction {
                Direction::RelayDown => {
                    assert!(matches!(denied.body,Body::Denied(route) if Some(route)==first_route))
                }
                Direction::AgentDown => assert!(matches!(denied.body, Body::Unavailable(_))),
                _ => unreachable!(),
            }
            let positive = decoded(1);
            assert_eq!(positive.request_id, second_id);
            assert_eq!(positive.body.route(), second_route);
            assert!(matches!(
                positive.body,
                Body::Renewed(_) | Body::Refreshed(_)
            ));
        }
    }
}

#[tokio::test]
async fn withdrawal_while_flushing_forbids_reusing_the_socket_for_a_denial() {
    let (_sender, mut channel) = Sender::open(valid(), 8);
    let (peer, partner) = Sender::open(valid(), 8);
    let (reply, _permit) = response(&peer, Direction::RelayDown);
    let mut wire = Wire {
        pending: true,
        ..Default::default()
    };
    {
        let mut write = std::pin::pin!(send(&mut wire, &mut channel, Direction::RelayDown, reply));
        assert!(futures_util::poll!(write.as_mut()).is_pending());
        drop(partner);
        assert!(write.await.is_err());
    }
    assert_eq!(wire.messages.len(), 1);
}

#[test]
fn retirement_stops_an_attached_relay_even_if_utc_recovers_before_socket_cleanup() {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    crate::store::test_schema(&db);
    let tx = db.transaction().unwrap();
    let route = fixture();
    let id = route.relay_id;
    let slot = fresh().unwrap();
    let now = crate::store::wall().unwrap();
    let end = now as u64 + 3600;
    let policy = crate::routes::policy::test_policy(route, slot, end);
    let mut registry = Registry::new(id, HashMap::from([(id, policy)]));
    let mut agents = agent::Registry::new(Default::default());
    registry.reset(&tx).unwrap();
    let (_, channel) = registry.connect(&tx, id).unwrap();
    assert!(registry.eligible(slot, id));
    // Observe retirement, then let the socket's copied UTC bound look
    // live again. The durable decision must still close this generation.
    registry
        .policies
        .get_mut(&id)
        .unwrap()
        .retirement
        .recover(&tx, end)
        .unwrap();
    assert!(!registry.eligible(slot, id));
    registry
        .maintain(&tx, &mut agents, Default::default())
        .unwrap();
    let report = registry.report(&tx, &mut agents, now).unwrap();
    assert_eq!(
        report["nodes"],
        serde_json::json!({"configured":1,"connected":0})
    );
    assert!(channel.stopped.has_changed().is_err());
    assert!(matches!(
        registry.connect(&tx, id),
        Err(Error::RelayUnavailable)
    ));
}
