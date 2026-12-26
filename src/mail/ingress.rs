//! One local socket per authority. The process that operates the private
//! inbox directory can submit normalized fixtures. No public mail listener.
use super::{
    Keys,
    delivery::{self, Receipt, Request},
};
use crate::{
    error::{Error, Result},
    store::Store,
};
use std::{
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_WIRE: u64 = 21_000_000;
const REQUEST: Duration = Duration::from_secs(15);

pub(crate) struct Service {
    keys: Keys,
    socket: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
    uid: u32,
    epoch: Uuid,
}
impl Service {
    pub(crate) fn bind(dir: &Path, keys: Keys) -> io::Result<Self> {
        let path = dir.join("inbound.sock");
        // Refuse to replace an existing file or a stale socket automatically.
        let socket = UnixListener::bind(&path)?;
        let info = path.symlink_metadata()?;
        let service = Self {
            keys,
            socket,
            path,
            identity: (info.dev(), info.ino()),
            uid: info.uid(),
            epoch: Uuid::new_v4(),
        };
        fs::set_permissions(&service.path, fs::Permissions::from_mode(0o600))?;
        if service.uid != dir.symlink_metadata()?.uid()
            || service.uid != dir.join("mail.key").symlink_metadata()?.uid()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(service)
    }
    pub(crate) async fn run(self, db: Store) -> io::Result<()> {
        let mut incoming =
            crate::accept::Accept::new(dn7_policy::accept::Backoff::local(), "dn7-server: mail");
        let mut workers = JoinSet::new();
        let mut tick = interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    timeout(Duration::from_secs(5), db.background(super::provision))
                        .await
                        .map_err(|_| io::Error::other("mailbox reconciliation timed out"))?
                        .map_err(|_| io::Error::other("mailbox reconciliation failed"))?;
                }
                Some(completed) = workers.join_next() => {
                    completed.map_err(|_| io::Error::other("mail worker failed"))?;
                }
                conn = incoming.next(|| self.socket.accept()), if workers.len() < 2 => {
                    let (stream, _) = conn?;
                    if stream.peer_cred().is_ok_and(|c| c.uid() == self.uid) {
                        workers.spawn(handle(stream,db.clone(),self.keys.clone(),self.epoch));
                    }
                }
            }
        }
    }
}

async fn handle(mut stream: UnixStream, db: Store, keys: Keys, epoch: Uuid) {
    let _ = timeout(REQUEST, async {
        let response = match receive(&mut stream, db, keys, epoch).await {
            Ok(result) => result,
            Err(Error::InvalidInput | Error::PayloadTooLarge) => Receipt::Invalid,
            Err(_) => Receipt::Retry,
        };
        if let Ok(raw) = serde_json::to_vec(&response) {
            let _ = stream.write_all(&raw).await;
            let _ = stream.shutdown().await;
        }
    })
    .await;
}
impl Drop for Service {
    fn drop(&mut self) {
        if self
            .path
            .symlink_metadata()
            .is_ok_and(|m| (m.dev(), m.ino()) == self.identity)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

enum Operation {
    Resolve {
        delivery_id: String,
        recipient: String,
    },
    Deliver {
        lease: String,
        sealed: delivery::Sealed,
    },
}
async fn receive(peer: &mut UnixStream, db: Store, keys: Keys, epoch: Uuid) -> Result<Receipt> {
    let started = Instant::now();
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::BrowserClockBehind)?
        .as_secs() as i64;
    let mut raw = Zeroizing::new(Vec::new());
    let count = peer
        .take(MAX_WIRE + 1)
        .read_to_end(&mut raw)
        .await
        .map_err(|_| Error::InvalidInput)?;
    if count as u64 > MAX_WIRE {
        return Err(Error::PayloadTooLarge);
    }
    let operation = tokio::task::spawn_blocking(move || -> Result<Operation> {
        Ok(match crate::json::read(&raw)? {
            Request::Resolve {
                delivery_id,
                recipient,
            } => Operation::Resolve {
                delivery_id,
                recipient,
            },
            Request::Deliver {
                delivery_id,
                lease,
                message,
            } => {
                let sealed = delivery::prepare(&keys, &delivery_id, message)?;
                Operation::Deliver { lease, sealed }
            }
        })
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    db.transaction(move |tx, now| {
        if started.elapsed() >= REQUEST || now < wall || now >= wall + super::LEASE {
            return Ok(Receipt::Expired);
        }
        match operation {
            Operation::Resolve {
                delivery_id,
                recipient,
            } => delivery::resolve(tx, now, wall, epoch, &delivery_id, &recipient),
            Operation::Deliver { lease, sealed } => {
                delivery::deliver(tx, now, epoch, &lease, sealed)
            }
        }
    })
    .await
}
