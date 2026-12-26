//! One mutually authenticated invalidation link per carrier. This protocol
//! conveys neither device traffic nor permissions.
use super::{
    Error, Result,
    delivery::{self, Step},
};
use crate::{
    store::Store,
    transport::{self, Files, Keys, LinkResult, Socket, Transport, Validity},
};
use dn7_policy::identity::{self, Role};
use dn7_protocol::network::v1::{self, Carrier, Change, Direction, Notice};
use futures_util::{SinkExt, StreamExt, stream::FuturesUnordered};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore},
    time::{sleep, timeout},
};
use tokio_tungstenite::tungstenite::Message as Frame;
use uuid::Uuid;

const EXCHANGE: Duration = Duration::from_secs(5);
const REFRESH: Duration = Duration::from_secs(8);

#[derive(Clone, Copy)]
struct Peer {
    carrier: Carrier,
    valid: Validity,
}

struct Wake {
    id: String,
    pending: Notify,
    slot: Arc<Semaphore>,
}

pub(crate) struct Endpoint {
    transport: Transport<Peer>,
    wake: Arc<Wake>,
}
impl Endpoint {
    pub(crate) fn address(&self) -> SocketAddr {
        self.transport.address
    }
}

pub(crate) fn load(
    dir: &Path,
    address: SocketAddr,
    carrier: Carrier,
    keys: &mut Keys,
) -> Result<(Endpoint, Validity)> {
    if address.ip() != Ipv4Addr::LOCALHOST || address.port() < 1024 {
        return Err(Error::InvalidInput);
    }
    let files = Files::open(dir)?;
    let ca = files.read("control-ca.der")?;
    let server = files.read("control.der")?;
    let client = files.read("instance.der")?;
    if !identity::parse(&ca).is_some_and(|c| identity::has_role(&c, Role::Root))
        || !identity::parse(&client)
            .is_some_and(|c| identity::has_label(&c, &format!("{}.network", carrier.instance_id)))
    {
        return Err(Error::InvalidInput);
    }
    let valid = Validity::read(&ca)?
        .intersect(Validity::read(&server)?)
        .intersect(Validity::read(&client)?);
    let mut transport = Transport::tls13(address, keys, ca, server, files.read("control.key")?)?;
    transport.pin(keys, client, v1::CONTROL_PATH, Peer { carrier, valid })?;
    let wake = Arc::new(Wake {
        id: carrier.relay_id.to_string(),
        pending: Notify::new(),
        slot: Arc::new(Semaphore::new(1)),
    });
    Ok((Endpoint { transport, wake }, valid))
}

pub(crate) struct Watchers(Arc<Vec<Arc<Wake>>>);
pub(crate) fn watchers(listeners: &[(TcpListener, Endpoint)]) -> Watchers {
    Watchers(Arc::new(
        listeners.iter().map(|(_, e)| e.wake.clone()).collect(),
    ))
}
impl Watchers {
    pub(crate) async fn maintain(&self, db: &Store) -> Result<()> {
        if self.0.is_empty() {
            return db.maintenance().await;
        }
        let all = self.0.clone();
        // The regular maintenance transaction already updates expiring
        // subscriptions. Wake only active peers and only after that commit.
        let pending = db
            .background(move |tx, now| {
                let mut ready = Vec::new();
                for wake in all.iter() {
                    if wake.slot.available_permits() == 0 && delivery::due(tx, now, &wake.id)? {
                        ready.push(wake.clone());
                    }
                }
                Ok(ready)
            })
            .await?;
        for wake in pending {
            wake.pending.notify_one();
        }
        Ok(())
    }
}

pub(crate) async fn run(db: Store, listeners: Vec<(TcpListener, Endpoint)>) -> io::Result<()> {
    if listeners.is_empty() {
        return std::future::pending().await;
    }
    let mut active = listeners
        .into_iter()
        .map(|(listener, endpoint)| {
            endpoint
                .transport
                .run(db.clone(), listener, 4, move |db, t, io| {
                    connection(db, t, io, endpoint.wake.clone())
                })
        })
        .collect::<FuturesUnordered<_>>();
    active
        .next()
        .await
        .unwrap_or_else(|| Err(io::Error::other("network listeners closed")))
}

async fn connection(
    db: Store,
    tls: Arc<Transport<Peer>>,
    io: TcpStream,
    wake: Arc<Wake>,
) -> LinkResult<()> {
    let (socket, peer) = timeout(EXCHANGE, tls.accept(io, v1::MAX_BYTES)).await??;
    let _active = wake.slot.try_acquire()?;
    transport::while_valid(peer.valid, serve(db, peer, socket, &wake.pending))
        .await
        .ok_or("expired peer")?
}

async fn serve(db: Store, peer: Peer, mut socket: Socket, wake: &Notify) -> LinkResult<()> {
    let mut after = Some(String::new());
    let mut refresh = Instant::now();
    let target = peer.carrier;
    loop {
        let cursor = after.clone();
        let step = db
            .transaction(move |tx, now| {
                if !peer.valid.live(Instant::now()) {
                    return Err(Error::Forbidden);
                }
                delivery::next(tx, now, target, cursor.as_deref())
            })
            .await
            .map_err(|_| "network delivery unavailable")?;
        match step {
            Step::Wait(seconds) => sleep(Duration::from_secs(seconds)).await,
            Step::State(change) => {
                timeout(EXCHANGE, exchange(&mut socket, target, Some(change))).await??;
                db.transaction(move |tx, _| {
                    if !peer.valid.live(Instant::now()) {
                        return Err(Error::Forbidden);
                    }
                    delivery::record(tx, target, change)
                })
                .await
                .map_err(|_| "network receipt unavailable")?;
                refresh = Instant::now();
                if after.is_some() {
                    after = Some(change.network_id.to_string());
                }
            }
            Step::Current if after.take().is_some() => continue,
            Step::Current => {
                // A queued wakeup may refer to a revision just applied. Recheck
                // the database but do not send a redundant synchronization.
                if Instant::now() >= refresh {
                    timeout(EXCHANGE, exchange(&mut socket, target, None)).await??;
                    refresh = Instant::now() + REFRESH;
                }
                tokio::select! {
                    biased;
                    _=socket.next()=>return Err("unexpected network input".into()),
                    _=wake.notified()=>{},
                    _=tokio::time::sleep_until(refresh.into())=>{},
                }
            }
        }
    }
}

async fn exchange(socket: &mut Socket, carrier: Carrier, change: Option<Change>) -> LinkResult<()> {
    let sent = Notice {
        request_id: Uuid::new_v4().try_into()?,
        carrier,
        change,
    };
    let data = v1::encode(Direction::Down, &sent)?;
    socket.send(Frame::text(String::from_utf8(data)?)).await?;
    let Some(Ok(Frame::Text(raw))) = socket.next().await else {
        return Err("missing network receipt".into());
    };
    if v1::decode(Direction::Up, raw.as_bytes())? != sent {
        return Err("mismatched network receipt".into());
    }
    Ok(())
}
