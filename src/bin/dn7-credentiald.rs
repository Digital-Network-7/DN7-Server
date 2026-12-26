//! Locked-only local status endpoint. No database, key material or HTTP routes.
//! Run `dn7-credentiald ABSOLUTE_SOCKET_PATH ALLOWED_UID [TRUSTED_GID]`.
//! Use a dedicated daemon-owned directory (0700, or 0710 with TRUSTED_GID).
//! A supervisor must check and remove any stale socket before restarting.
#[path = "../accept.rs"]
mod accept;
use std::{
    env, fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt, chown},
    path::Path,
    process::ExitCode,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixSocket, UnixStream},
    sync::Semaphore,
    time::timeout,
};

const STATUS: &[u8] = b"STATUS\n";
const MAX_CLIENTS: usize = 16;
const DEADLINE: Duration = Duration::from_secs(2);
static CAPACITY: Semaphore = Semaphore::const_new(MAX_CLIENTS);

fn bind(path: &Path, group: Option<u32>) -> io::Result<UnixListener> {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let dir = path.parent().ok_or_else(denied)?;
    if !path.is_absolute()
        || path.file_name().is_none()
        || dir.canonicalize()?.as_os_str() != dir.as_os_str()
    {
        return Err(denied());
    }

    // Both endpoints of this private pair belong to this process. Ask the
    // kernel for our effective UID, independent of the launch environment.
    let (local, _peer) = UnixStream::pair()?;
    let owner = local.peer_cred()?.uid();
    // Root or the daemon must control every component. A sticky directory
    // such as /tmp protects its already existing root/daemon-owned children.
    for parent in dir.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let m = parent.symlink_metadata()?;
        if !m.is_dir()
            || (m.uid() != 0 && m.uid() != owner)
            || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
        {
            return Err(denied());
        }
    }
    let m = dir.symlink_metadata()?;
    let (dir_mode, socket_mode) = match group {
        None => (0o700, 0o600),
        Some(gid) if m.gid() == gid => (0o710, 0o660),
        _ => return Err(denied()),
    };
    if m.uid() != owner || m.mode() & 0o7777 != dir_mode {
        return Err(denied());
    }

    // bind fails atomically on any existing entry, including dangling links.
    // Never unlink a path supplied by an operator. Listen only after chmod.
    let socket = UnixSocket::new_stream()?;
    socket.bind(path)?;
    if let Some(gid) = group
        && path.symlink_metadata()?.gid() != gid
    {
        chown(path, None, Some(gid))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(socket_mode))?;
    socket.listen(MAX_CLIENTS as u32)
}

async fn status(mut stream: UnixStream) -> io::Result<()> {
    // Exactly one request followed by a write half-close. Reject trailing
    // bytes without ever collecting a variable-length frame.
    let mut request = [0; STATUS.len()];
    stream.read_exact(&mut request).await?;
    if request == STATUS && stream.read(&mut [0]).await? == 0 {
        stream.write_all(b"LOCKED\n").await?;
    }
    Ok(())
}

async fn run() -> io::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let id = |s: &std::ffi::OsStr| {
        s.to_str()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&v| v != u32::MAX)
            .ok_or_else(invalid)
    };
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (path, uid, group) = match args.as_slice() {
        [path, uid] => (path, id(uid)?, None),
        [path, uid, gid] => (path, id(uid)?, Some(id(gid)?)),
        _ => return Err(invalid()),
    };
    let listener = bind(Path::new(path), group)?;
    let mut incoming =
        accept::Accept::new(dn7_policy::accept::Backoff::local(), "dn7-credentiald:");
    loop {
        let permit = CAPACITY.acquire().await.expect("permanent semaphore");
        let (stream, _) = incoming.next(|| listener.accept()).await?;
        if stream
            .peer_cred()
            .is_ok_and(|credentials| credentials.uid() == uid)
        {
            tokio::spawn(async move {
                let _permit = permit;
                let _ = timeout(DEADLINE, status(stream)).await;
            });
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if run().await.is_err() {
        eprintln!("dn7-credentiald: local endpoint unavailable");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
