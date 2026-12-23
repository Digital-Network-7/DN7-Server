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
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::Message;
const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);

pub(crate) async fn run(db: Store, listener: TcpListener, transport: Transport) -> io::Result<()> {
    transport.run(db, listener, 8, connection).await
}

async fn connection(db: Store, transport: Arc<Transport>, io: TcpStream) -> Result<()> {
    let (socket, ()) = timeout(TIMEOUT, transport.accept(io, MAX_JSON_BYTES)).await??;
    let bound = db
        .coordinated(|tx, _, registry| {
            registry
                .metering
                .require(crate::metering::Service::Terminal)?;
            registry.terminals.connect(tx)
        })
        .await
        .map_err(store_error)?;
    let epoch = bound.epoch;
    let result = serve(&db, bound, socket).await;
    db.coordinated(move |tx, _, registry| registry.terminals.disconnect(tx, epoch))
        .await
        .map_err(store_error)?;
    result
}

fn store_error(_: Error) -> &'static str {
    "control generation ended"
}

async fn serve(db: &Store, mut owner: Bound, mut socket: Socket) -> Result<()> {
    let epoch = owner.epoch;
    let expiry = Instant::from_std(owner.validity.deadline);
    let mut deadline = Instant::now() + IDLE;
    loop {
        let (result, gate) = tokio::select! {
            biased;
            _ = owner.stopped.changed() => break,
            _ = sleep_until(deadline.min(expiry)) => break,
            item = owner.revocations.recv() => (Down::Revoked(item.ok_or("channel ended")?),None),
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
                db.coordinated(move |tx,wall,registry|registry.terminals.handle(tx,epoch,msg,wall))
                    .await.map_err(store_error)?
            }
        };
        let frame = Message::text(String::from_utf8(control::encode_server(&result)?)?);
        let Some(ready) = crate::transport::deliver(
            &mut owner.stopped,
            owner.validity,
            gate,
            timeout(TIMEOUT, socket.send(frame)),
        )
        .await
        else {
            break;
        };
        ready??;
    }
    Ok(())
}
