//! Enrollment and control are different authenticated roles. No message can
//! switch roles, select a slot, recover an old socket or act as a browser.
use super::{
    CAPACITY,
    policy::{Role, Transport},
};
use crate::{
    store::Store,
    transport::{LinkResult as Result, Socket},
};
use dn7_protocol::agent::v1::{Body, Direction, MAX_BYTES, Message, decode, encode};
use futures_util::{SinkExt, StreamExt};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_tungstenite::tungstenite::Message as Frame;

const TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) async fn run(db: Store, listener: TcpListener, transport: Transport) -> io::Result<()> {
    let endpoint = Arc::new(transport);
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = workers.join_next(), if !workers.is_empty() => {}
            accepted = listener.accept() => {
                let (socket, _) = accepted?;
                if workers.len() >= 2 * CAPACITY + 8 { continue }
                let db = db.clone();
                let transport = endpoint.clone();
                workers.spawn(async move {
                    // Decode errors may contain peer-supplied text.
                    let _ = connection(db, transport, socket).await;
                });
            }
        }
    }
}

async fn send(socket: &mut Socket, message: Message) -> Result<()> {
    let data = encode(message.body.direction(), &message)?;
    timeout(TIMEOUT, socket.send(Frame::text(String::from_utf8(data)?))).await??;
    Ok(())
}

async fn next(socket: &mut Socket, direction: Direction) -> Result<Message> {
    loop {
        match socket.next().await {
            Some(Ok(Frame::Text(text))) => return Ok(decode(direction, text.as_bytes())?),
            Some(Ok(Frame::Ping(_))) => timeout(TIMEOUT, socket.flush()).await??,
            Some(Ok(Frame::Pong(_))) => {}
            _ => return Err("peer closed".into()),
        }
    }
}

async fn connection(db: Store, transport: Arc<Transport>, io: TcpStream) -> Result<()> {
    let (mut socket, peer) = timeout(TIMEOUT, transport.accept(io, MAX_BYTES)).await??;
    let direction = match peer.role {
        Role::Enrollment => Direction::EnrollmentRequest,
        Role::Control => Direction::ControlRequest,
    };
    let request = timeout(TIMEOUT, next(&mut socket, direction)).await??;
    let request_id = request.request_id;
    let opened = db
        .coordinated(move |tx, _, registry| registry.agents.open(tx, peer, request.body))
        .await
        .map_err(|_| "owner unavailable")?;
    let expected = match &opened.reply {
        Body::Registered(r) => Some(r.control),
        _ => None,
    };
    send(
        &mut socket,
        Message {
            request_id,
            body: opened.reply,
        },
    )
    .await?;
    let Some(mut event) = opened.event else {
        return Ok(());
    };
    loop {
        // The event receiver itself is the transport's liveness token. Closing
        // the socket invalidates it even if the SQLite queue is saturated.
        let response = tokio::select! {
            biased;
            pending = &mut event => {
                if let Ok(body) = pending {
                    send(&mut socket, Message { request_id: None, body }).await?;
                }
                break
            }
            reply = heartbeat(&db, &mut socket, direction, expected) => reply?,
        };
        send(&mut socket, response).await?;
    }
    Ok(())
}

async fn heartbeat(
    db: &Store,
    socket: &mut Socket,
    direction: Direction,
    expected: Option<dn7_protocol::agent::v1::Control>,
) -> Result<Message> {
    let message = next(socket, direction).await?;
    let (Some(control), Body::Heartbeat(heartbeat)) = (expected, message.body) else {
        return Err("invalid state".into());
    };
    let body = db
        .coordinated(move |_, _, registry| Ok(registry.agents.heartbeat(control, heartbeat)))
        .await
        .map_err(|_| "owner unavailable")?;
    Ok(Message {
        request_id: message.request_id,
        body,
    })
}
