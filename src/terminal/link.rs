//! Authenticated Relay transport. A successful WebSocket upgrade receives a
//! fresh channel generation. Dropping the generation interrupts even blocked sends.

use super::{policy::Transport, registry::Bound};
use crate::transport::{LinkResult as Result, Socket};
use crate::{error::Error, store::Store};
use dn7_protocol::v1::{
    MAX_JSON_BYTES,
    control::{self, ServerMessage as Down},
};
use futures_util::{SinkExt, StreamExt};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::Message;
const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);

pub(super) async fn run(db: Store, listener: TcpListener, transport: Transport) -> io::Result<()> {
    let endpoint = Arc::new(transport);
    let mut workers = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                // Include inactive sockets in cleanup. When the DB cannot
                // check revocation, stop serving both interfaces.
                if !matches!(timeout(TIMEOUT,db.maintenance()).await,Ok(Ok(()))) {
                    return Err(io::Error::other("authorization store unavailable"));
                }
            }
            Some(_) = workers.join_next(), if !workers.is_empty() => {}
            next = listener.accept() => {
                let (io,_) = next?;
                if workers.len() >= 8 { continue }
                let endpoint=endpoint.clone();
                let db=db.clone();
                workers.spawn(async move{
                    // Raw transport errors can contain peer-supplied messages.
                    let _=connection(db,endpoint,io).await;
                });
            }
        }
    }
}

async fn connection(db: Store, transport: Arc<Transport>, io: TcpStream) -> Result<()> {
    let (socket, ()) = timeout(TIMEOUT, transport.accept(io, MAX_JSON_BYTES)).await??;
    let bound = db
        .coordinated(|tx, _, registry| registry.connect(tx))
        .await
        .map_err(store_error)?;
    let epoch = bound.epoch;
    let result = serve(&db, bound, socket).await;
    db.coordinated(move |tx, _, registry| registry.disconnect(tx, epoch))
        .await
        .map_err(store_error)?;
    result
}

fn store_error(_: Error) -> &'static str {
    "control generation ended"
}

async fn serve(db: &Store, mut owner: Bound, mut socket: Socket) -> Result<()> {
    let epoch = owner.epoch;
    let mut deadline = Instant::now() + IDLE;
    loop {
        let result = tokio::select! {
            biased;
            _ = owner.stopped.changed() => break,
            _ = sleep_until(deadline) => break,
            item = owner.revocations.recv() => Down::Revoked(item.ok_or("channel ended")?),
            message = socket.next() => {
                let msg = match message {
                    Some(Ok(Message::Text(body))) => control::decode_relay(body.as_bytes())?,
                    Some(Ok(Message::Ping(_))) => {
                        timeout(TIMEOUT,socket.flush()).await??;
                        deadline=Instant::now()+IDLE;
                        continue;
                    }
                    Some(Ok(Message::Pong(_))) => {
                        deadline=Instant::now()+IDLE;
                        continue;
                    }
                    _ => break
                };
                deadline=Instant::now()+IDLE;
                db.coordinated(move |tx,wall,registry|registry.handle(tx,epoch,msg,wall))
                    .await.map_err(store_error)?
            }
        };
        let frame = Message::text(String::from_utf8(control::encode_server(&result)?)?);
        tokio::select! {
            biased;
            _ = owner.stopped.changed() => break,
            ready = timeout(TIMEOUT,socket.send(frame)) => ready??,
        }
    }
    Ok(())
}
