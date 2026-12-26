//! Independent Relay mTLS link. No browser frame or payload may enter here.
use super::{
    Transport,
    registry::{Channel, Reply, StandbyGate},
};
use crate::{
    store::Store,
    transport::{LinkResult as Result, Socket, deliver},
};
use dn7_protocol::route::v1::{self, Body, Direction, Message, RelayControlId};
use futures_util::{SinkExt, StreamExt};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::Message as Frame;

const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);

pub(crate) async fn run(db: Store, listeners: Vec<(TcpListener, Transport)>) -> io::Result<()> {
    if listeners.is_empty() {
        return std::future::pending().await;
    }
    // Keep every listener owned by the Controller. A failed listener stops
    // the service and drops the remaining tasks without detaching workers.
    let mut running = listeners
        .into_iter()
        .map(|(listener, transport)| transport.run(db.clone(), listener, 8, connection))
        .collect::<futures_util::stream::FuturesUnordered<_>>();
    running
        .next()
        .await
        .unwrap_or_else(|| Err(io::Error::other("standby listeners closed")))
}

async fn connection(db: Store, transport: Arc<Transport>, io: TcpStream) -> Result<()> {
    let (socket, identity) = timeout(TIMEOUT, transport.accept(io, v1::MAX_BYTES)).await??;
    let (epoch, channel) = db
        .control(move |tx, _, registry| registry.routes.connect(tx, identity))
        .await
        .map_err(|_| "standby unavailable")?;
    let result = serve(&db, epoch, channel, socket).await;
    db.control(move |tx, _, registry| registry.routes.disconnect(tx, identity, epoch))
        .await
        .map_err(|_| "standby closed")?;
    result
}

/// A permission can be withdrawn between the transaction and the first poll.
/// Before any send poll, replace only that reply with a denial. Once writing
/// starts we must close the socket on cancellation to avoid resuming a partial
/// frame, even if the transport happened to make no progress.
pub(crate) async fn send<S>(
    socket: &mut S,
    channel: &mut Channel,
    direction: Direction,
    reply: Reply,
) -> Result<()>
where
    S: futures_util::Sink<Frame, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let encode = |msg: &Message| -> Result<Frame> {
        Ok(Frame::text(String::from_utf8(v1::encode(direction, msg)?)?))
    };
    let frame = encode(&reply.message)?;
    let mut started = false;
    let guarded_response = reply.gate.is_some();
    let result = guarded(channel, reply.gate, async {
        started = true;
        timeout(TIMEOUT, socket.send(frame)).await
    })
    .await;
    if let Some(result) = result {
        result??;
        return Ok(());
    }
    if started || !guarded_response {
        return Err("standby closed".into());
    }
    let rejection = Message {
        request_id: reply.message.request_id,
        body: match direction {
            Direction::AgentDown => super::registry::unavailable(),
            Direction::RelayDown => {
                Body::Denied(reply.message.body.route().ok_or("invalid reply")?)
            }
            _ => return Err("invalid channel".into()),
        },
    };
    let write = timeout(TIMEOUT, socket.send(encode(&rejection)?));
    let Some(result) = guarded(channel, None, write).await else {
        return Err("standby closed".into());
    };
    result??;
    Ok(())
}

pub(crate) async fn guarded<T>(
    channel: &mut Channel,
    gate: Option<StandbyGate>,
    send: impl Future<Output = T>,
) -> Option<T> {
    let (permission, mut departed) = match gate {
        Some(gate) => (Some(gate.permission), Some(gate.departed)),
        None => (None, None),
    };
    let guarded = deliver(&mut channel.stopped, channel.validity, permission, send);
    tokio::select! {
        biased;
        _ = async {
            if let Some(peer) = &mut departed {
                let _ = peer.changed().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => None,
        sent = guarded => sent,
    }
}

async fn serve(
    db: &Store,
    epoch: RelayControlId,
    mut channel: Channel,
    mut socket: Socket,
) -> Result<()> {
    let expires = Instant::from_std(channel.validity.deadline());
    let mut deadline = Instant::now() + IDLE;
    loop {
        let reply = tokio::select! {
            biased;
            _ = channel.stopped.changed() => break,
            _ = sleep_until(expires.min(deadline)) => break,
            event = channel.events.recv() => Reply {
                message: Message {
                    request_id: None,
                    body: Body::Stop(event.ok_or("standby closed")?),
                },
                gate: None,
            },
            next = socket.next() => {
                deadline = Instant::now() + IDLE;
                let message = match next {
                    Some(Ok(Frame::Text(raw))) => v1::decode(Direction::RelayUp, raw.as_bytes())?,
                    Some(Ok(Frame::Ping(_))) => {
                        timeout(TIMEOUT, socket.flush()).await??;
                        continue;
                    }
                    Some(Ok(Frame::Pong(_))) => continue,
                    _ => break,
                };
                let request = db.control(move |tx, _, registry| {
                    registry.routes.relay(tx, &mut registry.agents, epoch, message)
                });
                let reply = guarded(&mut channel, None, request)
                    .await.ok_or("standby closed")?.map_err(|_| "standby unavailable")?;
                let Some(reply) = reply else { continue };
                reply
            },
        };
        send(&mut socket, &mut channel, Direction::RelayDown, reply).await?;
    }
    Ok(())
}
