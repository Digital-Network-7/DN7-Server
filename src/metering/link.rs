//! One metering socket per preapproved process. Neither a terminal control
//! nor a browser credential is meaningful here.
use super::{
    Registry, Transport,
    registry::{Channel, Reply},
};
use crate::{
    store::Store,
    transport::{LinkResult as Result, Socket, deliver},
};
use dn7_protocol::metering::v1::{self, Body, Denial, Denied, Direction, Message};
use futures_util::{SinkExt, StreamExt};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::Message as Frame;

const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);

pub(crate) async fn run(db: Store, listener: TcpListener, transport: Transport) -> io::Result<()> {
    transport.run(db, listener, 12, connection).await
}

async fn connection(db: Store, transport: Arc<Transport>, io: TcpStream) -> Result<()> {
    let (mut socket, peer) = timeout(TIMEOUT, transport.accept(io, v1::MAX_BYTES)).await??;
    let Some(Ok(Frame::Text(raw))) = timeout(TIMEOUT, socket.next()).await? else {
        return Err("expected open".into());
    };
    let request = v1::decode(Direction::Up, raw.as_bytes())?;
    if request.body != Body::Open(peer) {
        return Err("wrong metering peer".into());
    }
    let channel = db
        .control(move |tx, wall, db| Registry::connect(db, tx, wall, peer))
        .await
        .map_err(|_| "metering unavailable")?;
    let control = channel.control;
    let ready = Message {
        request_id: request.request_id,
        body: Body::Ready(control),
    };
    let outcome = serve(&db, channel, socket, ready).await;
    db.control(move |tx, wall, db| Registry::disconnect(db, tx, wall, control))
        .await
        .map_err(|_| "metering closed")?;
    outcome
}

fn frame(msg: &Message) -> Result<Frame> {
    Ok(Frame::text(String::from_utf8(v1::encode(
        Direction::Down,
        msg,
    )?)?))
}

/// Acquiring a new task requires that exact task to remain live. A renewal
/// covers a shared allocation and survives as long as at least one of the
/// tasks approved by the same SQL transaction still has a valid gate.
async fn authorized<T>(
    tasks: Vec<crate::transport::Gate>,
    send: impl Future<Output = T>,
) -> Option<T> {
    use std::{future::poll_fn, task::Poll};
    let stopped = futures_util::future::join_all(tasks.iter().map(|gate| {
        let mut watch = gate.stopped.clone();
        let validity = gate.validity.cap(gate.until);
        async move { deliver(&mut watch, validity, None, std::future::pending::<()>()).await }
    }));
    let mut send = std::pin::pin!(send);
    let guarded = poll_fn(|cx| {
        let now = std::time::Instant::now();
        if tasks.iter().any(|t| {
            now < t.until && t.validity.live(now) && t.stopped.has_changed().is_ok_and(|v| !v)
        }) {
            send.as_mut().poll(cx).map(Some)
        } else {
            Poll::Ready(None)
        }
    });
    tokio::select! {
        biased;
        _=stopped=>None,
        outcome=guarded=>outcome,
    }
}

async fn send<S>(db: &Store, channel: &mut Channel, socket: &mut S, reply: Reply) -> Result<()>
where
    S: futures_util::Sink<Frame, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let Some(gate) = reply.gate else {
        let write = timeout(TIMEOUT, socket.send(frame(&reply.message)?));
        deliver(&mut channel.stopped, channel.validity, None, write)
            .await
            .ok_or("channel ended")???;
        return Ok(());
    };
    // The share, business task and peer must all remain live through the
    // first and every subsequent poll of the response write.
    let encoded = frame(&reply.message)?;
    let mut polled = false;
    let sent = deliver(
        &mut channel.stopped,
        channel.validity,
        Some(gate.share),
        authorized(gate.tasks, async {
            polled = true;
            let result = timeout(TIMEOUT, socket.send(encoded)).await;
            if matches!(result, Ok(Ok(())))
                && let Some(proof) = &gate.pending
            {
                proof.delivered();
            }
            result
        }),
    )
    .await
    .flatten();
    if let Some(outcome) = sent {
        outcome??;
        return Ok(());
    }
    if polled {
        return Err("interrupted write".into());
    }
    if let Some(pending) = gate.pending {
        // A duplicate has no proof. A closed connection or rejected write
        // after the first poll must never issue a refund based on uncertainty.
        timeout(
            TIMEOUT,
            db.control(move |tx, _, registry| registry.metering.withdraw(tx, pending)),
        )
        .await?
        .map_err(|_| "metering withdrawal failed")?;
    }
    let denied = Message {
        request_id: reply.message.request_id,
        body: Body::Denied(Denied {
            control: channel.control,
            code: Denial::Expired,
        }),
    };
    let write = timeout(TIMEOUT, socket.send(frame(&denied)?));
    deliver(&mut channel.stopped, channel.validity, None, write)
        .await
        .ok_or("channel ended")???;
    Ok(())
}

async fn serve(db: &Store, mut channel: Channel, mut socket: Socket, ready: Message) -> Result<()> {
    let control = channel.control;
    let expiry = Instant::from_std(channel.validity.deadline());
    send(
        db,
        &mut channel,
        &mut socket,
        Reply {
            message: ready,
            gate: None,
        },
    )
    .await?;
    let mut deadline = Instant::now() + IDLE;
    loop {
        let reply = tokio::select! {
            biased;
            _=channel.stopped.changed()=>break,
            _=sleep_until(expiry.min(deadline))=>break,
            event=channel.events.recv()=>Reply{message:Message{
                request_id:None,body:Body::Stop(event.ok_or("channel ended")?),
            },gate:None},
            next=socket.next()=>{
                let at=std::time::Instant::now();
                deadline=Instant::now()+IDLE;
                let msg=match next{
                    Some(Ok(Frame::Text(raw)))=>v1::decode(Direction::Up,raw.as_bytes())?,
                    Some(Ok(Frame::Ping(_)))=>{timeout(TIMEOUT,socket.flush()).await??;continue},
                    Some(Ok(Frame::Pong(_)))=>continue,
                    _=>break,
                };
                let request=db.control(move|tx,_,db|Registry::handle(db,tx,control,msg,at));
                deliver(&mut channel.stopped,channel.validity,None,timeout(TIMEOUT,request))
                    .await.ok_or("metering channel ended")??.map_err(|_|"metering request failed")?
            }
        };
        send(db, &mut channel, &mut socket, reply).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
