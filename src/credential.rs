//! Typed status check for an operator-configured local daemon.
//! A successful check says nothing about permission to use a credential.
use std::{io, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Locked,
}

/// Check the daemon UID obtained from the kernel before writing even a
/// status request. An unknown reply must never be treated as an unlock.
pub async fn status(path: &Path, daemon_uid: u32) -> io::Result<Status> {
    if !path.is_absolute() || daemon_uid == u32::MAX {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    timeout(Duration::from_secs(2), async {
        let mut stream = UnixStream::connect(path).await?;
        if stream.peer_cred()?.uid() != daemon_uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.write_all(b"STATUS\n").await?;
        stream.shutdown().await?;
        let mut reply = [0; 7];
        stream.read_exact(&mut reply).await?;
        if &reply != b"LOCKED\n" || stream.read(&mut [0]).await? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Status::Locked)
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}
