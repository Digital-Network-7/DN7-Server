//! Enrollment and control are different authenticated roles. No message can
//! switch roles, select a slot, recover an old socket or act as a browser.
use super::{
    CAPACITY,
    policy::{Role, Transport},
};
use crate::{
    routes,
    store::Store,
    transport::{LinkResult as Result, Socket},
};
use dn7_protocol::agent::v1::{Body, Direction, MAX_BYTES, Message, decode, encode};
use dn7_protocol::placement::v1 as placement;
use dn7_protocol::route::v1::{self as route, ControlFrame};
use futures_util::{SinkExt, StreamExt};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot::error::TryRecvError,
    time::timeout,
};
use tokio_tungstenite::tungstenite::Message as Frame;

const TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) async fn run(db: Store, listener: TcpListener, transport: Transport) -> io::Result<()> {
    transport
        .run(db, listener, 2 * CAPACITY + 8, connection)
        .await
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
    let (opened, expected, mut channel) = db
        .control(move |tx, _, registry| {
            let opened = registry.agents.open(tx, peer, request.body)?;
            let (expected, channel) = match &opened.reply {
                Body::Registered(r) => {
                    let validity = registry.agents.control_validity(peer.slot)?;
                    let channel = registry.routes.attach(tx, peer.slot, r.control, validity)?;
                    (Some((r.control, validity)), channel)
                }
                _ => (None, None),
            };
            Ok((opened, expected, channel))
        })
        .await
        .map_err(|_| "owner unavailable")?;
    send(
        &mut socket,
        Message {
            request_id,
            body: opened.reply,
        },
    )
    .await?;
    let mut recorder = super::monitor::Recorder::default();
    let Some(mut event) = opened.event else {
        return Ok(());
    };
    loop {
        // Keep the Agent revocation and heartbeat path independent of standby.
        // Select only cancellation-safe input operations. Process the chosen
        // request to completion even when another notification arrives.
        let frame = tokio::select! {
            biased;
            pending = &mut event => {
                if let Ok(body) = pending {
                    send(&mut socket, Message { request_id: None, body }).await?;
                }
                break
            },
            pending = async {
                match channel.as_mut() {
                    Some(c) => c.events.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(revoked) = pending else { break };
                let message = route::Message {
                    request_id: None,
                    body: route::Body::Revoked(revoked),
                };
                let channel = channel.as_mut().ok_or("invalid standby")?;
                let reply = routes::Reply { message, gate: None };
                routes::send(&mut socket, channel, route::Direction::AgentDown, reply).await?;
                continue
            },
            frame = socket.next() => frame,
        };
        let raw = match frame {
            Some(Ok(Frame::Text(text))) => text,
            Some(Ok(Frame::Ping(_))) => {
                timeout(TIMEOUT, socket.flush()).await??;
                continue;
            }
            Some(Ok(Frame::Pong(_))) => continue,
            _ => break,
        };
        let Some((control, validity)) = expected else {
            return Err("invalid state".into());
        };
        if let Some(link) = channel.as_mut()
            && let Some(read) =
                placement::on_control(placement::Direction::AgentUp, raw.as_bytes())?
        {
            // A schedule is a correlated observation only. Allocation still
            // checks the live slot, current policy, budget and route proof.
            let request = db.control(move |tx, _, registry| {
                registry
                    .routes
                    .placement(tx, &mut registry.agents, control, read)
            });
            let reply = routes::guarded(link, None, request)
                .await
                .ok_or("placement closed")?
                .map_err(|_| "placement unavailable")?;
            let raw = placement::encode(placement::Direction::AgentDown, &reply)?;
            let frame = Frame::text(String::from_utf8(raw)?);
            let Some(sent) =
                routes::guarded(link, None, timeout(TIMEOUT, socket.send(frame))).await
            else {
                return Err("placement closed".into());
            };
            sent??;
            continue;
        }
        let request = if channel.is_some() {
            route::decode_control(route::Direction::AgentUp, raw.as_bytes())?
        } else {
            ControlFrame::Agent(decode(direction, raw.as_bytes())?)
        };
        match request {
            ControlFrame::Agent(message) => {
                let Body::Heartbeat(heartbeat) = message.body else {
                    return Err("invalid state".into());
                };
                // Keep comparison state private to this socket. Only an accepted
                // sequence can alter history. Publish it after the durable commit.
                let request = db.control(move |tx, _, registry| {
                    let reply = registry.agents.heartbeat(control, heartbeat);
                    if matches!(reply, Body::Received(_))
                        && registry.agents.authorized(tx, peer.slot, control)?
                    {
                        recorder.record(tx, &registry.agents.monitor, heartbeat)?;
                    }
                    Ok((reply, recorder))
                });
                let result = crate::transport::while_valid(validity, request)
                    .await
                    .ok_or("control expired")?;
                // An owner revocation or replacement may have committed ahead
                // of this heartbeat in the writer queue. The client stops on
                // denial, so deliver the committed event first on this link.
                match event.try_recv() {
                    Ok(Body::Revoked(id)) if id == control => {
                        let notice = Message {
                            request_id: None,
                            body: Body::Revoked(id),
                        };
                        crate::transport::while_valid(validity, send(&mut socket, notice))
                            .await
                            .ok_or("control expired")??;
                        break;
                    }
                    Ok(_) => return Err("unexpected control event".into()),
                    // A new connection or storage failure can close the
                    // sender without permanently retiring this installation.
                    Err(TryRecvError::Closed) => break,
                    Err(TryRecvError::Empty) => {}
                }
                let (body, next) = result.map_err(|_| "owner unavailable")?;
                recorder = next;
                send(
                    &mut socket,
                    Message {
                        request_id: message.request_id,
                        body,
                    },
                )
                .await?;
            }
            ControlFrame::Route(message) => {
                let channel = channel.as_mut().ok_or("invalid standby")?;
                let request = db.control(move |tx, _, registry| {
                    registry
                        .routes
                        .agent(tx, &mut registry.agents, control, message)
                });
                let reply = routes::guarded(channel, None, request)
                    .await
                    .ok_or("standby closed")?
                    .map_err(|_| "owner unavailable")?;
                if let Some(reply) = reply {
                    routes::send(&mut socket, channel, route::Direction::AgentDown, reply).await?;
                }
            }
        }
    }
    Ok(())
}
