//! A separately pinned bidirectional channel. Commit and renewal replies
//! remain tied to the active task while waiting to write to the socket.
use super::{
    policy::Transport,
    registry::{Channel, Reply},
};
use crate::{
    error::Error,
    store::Store,
    transport::{LinkResult as Result, Socket},
};
use dn7_protocol::transfer::v1::{self, Body, Direction, Message};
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
    transport.run(db, listener, 8, connection).await
}

fn store_error(_: Error) -> &'static str {
    "file authorization channel closed"
}

async fn connection(db: Store, transport: Arc<Transport>, io: TcpStream) -> Result<()> {
    let (socket, admission) =
        timeout(TIMEOUT, transport.accept_business(io, v1::MAX_BYTES)).await??;
    let channel = db
        .control(move |tx, wall, registry| {
            registry.metering.require(crate::metering::Service::Files)?;
            registry.transfers.connect(tx, wall, admission)
        })
        .await
        .map_err(store_error)?;
    let epoch = channel.epoch;
    let result = serve(&db, channel, socket).await;
    db.control(move |tx, wall, registry| registry.transfers.disconnect(tx, wall, epoch))
        .await
        .map_err(store_error)?;
    result
}

async fn serve(db: &Store, mut channel: Channel, mut socket: Socket) -> Result<()> {
    let epoch = channel.epoch;
    let expiry = Instant::from_std(channel.validity.deadline());
    let mut deadline = Instant::now() + IDLE;
    loop {
        let reply = tokio::select! {
            biased;
            _=channel.stopped.changed()=>break,
            _=sleep_until(deadline.min(expiry))=>break,
            event=channel.events.recv()=>Reply{
                message:Message{request_id:None,body:Body::Revoked(event.ok_or("channel ended")?)},guards:Default::default(),
            },
            next=socket.next()=>{
                let msg=match next{
                    Some(Ok(Frame::Text(bytes)))=>{
                        if channel.admission.observe(bytes.as_str())? {
                            deadline=Instant::now()+IDLE;
                            continue;
                        }
                        v1::decode_control(Direction::Up,bytes.as_bytes())?
                    }
                    Some(Ok(Frame::Ping(_)))=>{
                        timeout(TIMEOUT,socket.flush()).await??;
                        deadline=Instant::now()+IDLE;
                        continue;
                    }
                    Some(Ok(Frame::Pong(_)))=>{deadline=Instant::now()+IDLE;continue;}
                    _=>break,
                };
                deadline=Instant::now()+IDLE;
                let request=db.control(move |tx,wall,registry|{
                    registry.transfers.handle(tx,wall,epoch,msg,&registry.metering,registry.node)
                });
                crate::transport::deliver(&mut channel.stopped,channel.validity,None,request)
                    .await.ok_or("file authorization channel closed")?.map_err(store_error)?
            }
        };
        let text = String::from_utf8(v1::encode_control(Direction::Down, &reply.message)?)?;
        reply
            .guards
            .send(
                &mut channel.stopped,
                channel.validity,
                &mut socket,
                Frame::text(text),
                || {
                    let transfer_id = match reply.message.body {
                        Body::Granted(g) => g.transfer_id,
                        Body::Recorded(report) => report.transfer_id,
                        Body::Renewed(item) => item.transfer_id,
                        _ => return Err("no live reply".into()),
                    };
                    let error = Message {
                        request_id: reply.message.request_id,
                        body: Body::Denied(v1::Denied { transfer_id }),
                    };
                    Ok(Frame::text(String::from_utf8(v1::encode_control(
                        Direction::Down,
                        &error,
                    )?)?))
                },
            )
            .await?;
    }
    Ok(())
}
