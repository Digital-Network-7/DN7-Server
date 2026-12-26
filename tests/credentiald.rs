//! Exercise the standalone daemon, including the kernel's peer credentials.
use std::{
    env, fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    process::{Child, Command},
    time::{sleep, timeout},
};
use uuid::Uuid;

const LIMIT: Duration = Duration::from_secs(5);
struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("dn7-{:016x}", Uuid::new_v4().as_u128() as u64));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn command(&self, uid: u32) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dn7-credentiald"));
        cmd.arg(self.0.join("s"))
            .arg(uid.to_string())
            .kill_on_drop(true)
            .stderr(Stdio::piped())
            .stdout(Stdio::piped());
        cmd
    }

    async fn connect(&self, child: &mut Child) -> UnixStream {
        timeout(LIMIT, async {
            loop {
                assert!(child.try_wait().unwrap().is_none(), "daemon stopped");
                match UnixStream::connect(self.0.join("s")).await {
                    Ok(s) => return s,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        sleep(Duration::from_millis(10)).await
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
        .await
        .unwrap()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn rejected(command: &mut Command) {
    let output = timeout(LIMIT, command.output()).await.unwrap().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"dn7-credentiald: local endpoint unavailable\n"
    );
}

async fn response(mut s: UnixStream, request: &[u8]) -> Vec<u8> {
    timeout(LIMIT, async {
        s.write_all(request).await.unwrap();
        s.shutdown().await.unwrap();
        let mut bytes = vec![];
        s.read_to_end(&mut bytes).await.unwrap();
        bytes
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn local_status_survives_descriptor_pressure() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let dir = Directory::new();
    let uid = dir.0.metadata().unwrap().uid();
    // Only the child is limited. Its listening socket and runtime use some
    // of the 16 descriptors, so the 16-client semaphore cannot mask EMFILE.
    let mut daemon = Command::new("/bin/sh")
        .args(["-c", r#"ulimit -n 16 || exit 1; exec "$@""#, "dn7-test"])
        .arg(env!("CARGO_BIN_EXE_dn7-credentiald"))
        .arg(dir.0.join("s"))
        .arg(uid.to_string())
        .kill_on_drop(true)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut notices = BufReader::new(daemon.stderr.take().unwrap()).lines();
    let mut clients = Vec::new();
    for _ in 0..16 {
        clients.push(dir.connect(&mut daemon).await);
    }
    let warning = timeout(LIMIT, notices.next_line()).await.unwrap().unwrap();
    assert_eq!(
        warning.as_deref(),
        Some("dn7-credentiald: listener retry scheduled")
    );
    drop(clients);
    assert_eq!(
        response(dir.connect(&mut daemon).await, b"STATUS\n").await,
        b"LOCKED\n"
    );
    let recovery = timeout(LIMIT, notices.next_line()).await.unwrap().unwrap();
    assert_eq!(
        recovery.as_deref(),
        Some("dn7-credentiald: listener recovered")
    );
    daemon.kill().await.unwrap();
}

#[tokio::test]
async fn authorized_status_only_and_bounded_wait() {
    let dir = Directory::new();
    let uid = dir.0.metadata().unwrap().uid();
    let mut daemon = dir.command(uid).spawn().unwrap();
    let mut idle = dir.connect(&mut daemon).await;
    assert_eq!(dir.0.join("s").metadata().unwrap().mode() & 0o777, 0o600);
    rejected(&mut dir.command(uid)).await;
    let probe = |daemon_uid: u32| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dn7-server"));
        command
            .arg("credential-status")
            .arg(dir.0.join("s"))
            .arg(daemon_uid.to_string());
        command.kill_on_drop(true);
        command
    };
    let locked = timeout(LIMIT, probe(uid).output()).await.unwrap().unwrap();
    assert!(locked.status.success() && locked.stderr.is_empty());
    assert_eq!(locked.stdout, b"LOCKED\n");
    let wrong = timeout(LIMIT, probe(uid ^ 1).output())
        .await
        .unwrap()
        .unwrap();
    assert!(!wrong.status.success() && wrong.stdout.is_empty());
    assert_eq!(wrong.stderr, b"Credential service status unavailable.\n");
    for frame in [b"UNLOCK\n".as_slice(), b"STATUS\n!", b"STAT"] {
        assert!(
            response(dir.connect(&mut daemon).await, frame)
                .await
                .is_empty()
        );
    }
    assert_eq!(
        response(dir.connect(&mut daemon).await, b"STATUS\n").await,
        b"LOCKED\n"
    );
    assert_eq!(
        timeout(LIMIT, idle.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
    daemon.kill().await.unwrap();
    let output = daemon.wait_with_output().await.unwrap();
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}

#[tokio::test]
async fn status_rejects_unknown_truncated_or_extended_reply() {
    let dir = Directory::new();
    let uid = dir.0.metadata().unwrap().uid();
    let socket = dir.0.join("s");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    for reply in [b"READY!\n".as_slice(), b"LOCKED", b"LOCKED\nextra"] {
        let exchange = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            stream.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"STATUS\n");
            stream.write_all(reply).await.unwrap();
        };
        let ((), result) = tokio::join!(exchange, dn7_server::credential::status(&socket, uid));
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn explicit_group_does_not_override_peer_uid() {
    let dir = Directory::new();
    let m = dir.0.metadata().unwrap();
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o710)).unwrap();
    rejected(&mut dir.command(m.uid())).await;
    rejected(dir.command(m.uid()).arg((m.gid() ^ 1).to_string())).await;
    let mut daemon = dir
        .command(m.uid() ^ 1)
        .arg(m.gid().to_string())
        .spawn()
        .unwrap();
    let mut peer = dir.connect(&mut daemon).await;
    let socket = dir.0.join("s").metadata().unwrap();
    assert_eq!(socket.mode() & 0o777, 0o660);
    assert_eq!(socket.gid(), m.gid());
    // Rejection happens even before the first byte is sent.
    assert_eq!(
        timeout(Duration::from_secs(1), peer.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    daemon.kill().await.unwrap();
}

#[tokio::test]
async fn refuses_existing_entry_symlink_and_unsafe_permissions() {
    let dir = Directory::new();
    let uid = dir.0.metadata().unwrap().uid();
    let link = dir.0.join("alias");
    symlink(&dir.0, &link).unwrap();
    rejected(
        Command::new(env!("CARGO_BIN_EXE_dn7-credentiald"))
            .arg(link.join("s"))
            .arg(uid.to_string())
            .kill_on_drop(true),
    )
    .await;
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o777)).unwrap();
    rejected(&mut dir.command(uid)).await;
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.0.join("s");
    fs::write(&file, b"keep").unwrap();
    rejected(&mut dir.command(uid)).await;
    assert_eq!(fs::read(file).unwrap(), b"keep");
}
