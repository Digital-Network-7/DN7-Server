//! Independent, ephemeral mTLS material for the local control protocols.
use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    sync::Arc,
};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, RootCertStore, crypto::aws_lc_rs::default_provider,
        pki_types::PrivatePkcs8KeyDer,
    },
};
use tokio_tungstenite::{WebSocketStream, client_async};

pub(super) type Socket = WebSocketStream<TlsStream<TcpStream>>;
pub(super) type Failure = Box<dyn std::error::Error + Send + Sync>;

// Run exactly one test under a lower descriptor ceiling. Require actual
// failure and recovery notices so a missing test or fault cannot pass.
pub(super) fn limited_child(name: &str) -> bool {
    limited_listeners_child(name, 1)
}

pub(super) fn limited_listeners_child(name: &str, listeners: usize) -> bool {
    const CHILD: &str = "DN7_SERVER_LIMITED_ACCEPT_TEST";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new("/bin/sh")
            .args(["-c", r#"ulimit -n 48 || exit 1; exec "$@""#, "dn7-test"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{stderr}");
        for notice in ["listener retry scheduled", "listener recovered"] {
            assert_eq!(stderr.matches(notice).count(), listeners, "{stderr}");
        }
        return false;
    }
    true
}

// Queue the connection without yielding on a current-thread runtime before
// calling this. Only the isolated test process opens these descriptors.
pub(super) async fn exhaust_descriptors() {
    let mut files = Vec::new();
    loop {
        assert!(files.len() < 48, "missing child descriptor limit");
        match std::fs::File::open("/dev/null") {
            Ok(file) => files.push(file),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                break;
            }
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    drop(files);
}

/// Hold the real writer until authenticated browser requests exhaust their
/// admission budget. A 503 must precede the first poll of the control request.
pub(super) async fn congested<T>(
    data: &Data,
    app: &Router,
    owner: &Browser,
    origin: &str,
    hold: std::time::Duration,
    action: impl Future<Output = T>,
) -> T {
    use std::time::{Duration, Instant};
    use tokio::{sync::oneshot, task::JoinSet, time::timeout};

    // The caller may stop polling after sending a control frame. Keep the
    // SQLite lock on an independent worker so such a pause cannot turn a
    // short queue exercise into a real control admission timeout.
    let blocker = data.db();
    let (ready, locked) = oneshot::channel();
    let (start, armed) = oneshot::channel::<()>();
    let release = tokio::task::spawn_blocking(move || {
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let locked_at = Instant::now();
        if ready.send(()).is_ok() && armed.blocking_recv().is_ok() {
            std::thread::sleep(hold);
        }
        let releasing = Instant::now();
        blocker.execute_batch("ROLLBACK").unwrap();
        eprintln!(
            "SQLite lock released after {:?}, requested delay {hold:?}",
            locked_at.elapsed()
        );
        releasing
    });
    locked.await.unwrap();
    let mut reads = JoinSet::new();
    for _ in 0..72 {
        let mut request = owner.request("GET", "auth/me");
        request
            .headers_mut()
            .unwrap()
            .insert(header::ORIGIN, origin.parse().unwrap());
        let future = app.clone().oneshot(request.body(Body::empty()).unwrap());
        reads.spawn(async move { (future.await.unwrap().status().as_u16(), Instant::now()) });
    }
    let (first, full) = timeout(Duration::from_secs(1), reads.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first, 503);
    tokio::pin!(action);
    // Poll once with ordinary admission saturated before arming the release.
    assert!(futures_util::poll!(&mut action).is_pending());
    let polled = Instant::now();
    start.send(()).unwrap();
    let value = timeout(Duration::from_secs(3), action).await;
    let finished = Instant::now();
    let releasing = release.await.unwrap();
    assert!(
        finished >= releasing,
        "writer pressure ended the control request before release"
    );
    let value = value.unwrap();
    let mut recovered = None::<Instant>;
    while let Some(read) = reads.join_next().await {
        match read.unwrap() {
            (200, at) => recovered = Some(recovered.map_or(at, |prior| prior.min(at))),
            (503, _) => (),
            (code, _) => panic!("unexpected browser response {code}"),
        }
    }
    let recovered = recovered.expect("no admitted HTTP read completed");
    // Captured by the test harness on failure. No request or peer data.
    eprintln!(
        "After first 503, control polled at {:?}, rollback at {:?}, first 200 at {:?}, response observed at {:?}",
        polled - full,
        releasing - full,
        recovered - full,
        finished - full
    );
    assert!(recovered >= releasing, "a browser read bypassed the writer");
    value
}

pub(super) fn authority(path: &Data, root: &str, leaf: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    fs::write(path.0.join(root), ca.der()).unwrap();
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca).unwrap();
    fs::write(path.0.join(format!("{leaf}.der")), cert.der()).unwrap();
    fs::write(path.0.join(format!("{leaf}.key")), key.serialize_der()).unwrap();
    fs::set_permissions(
        path.0.join(format!("{leaf}.key")),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    ca
}

pub(super) fn client(ca: &CertifiedIssuer<'_, KeyPair>, enroll: Option<PathBuf>) -> TlsConnector {
    named_client(ca, enroll, None)
}

pub(super) fn named_client(
    ca: &CertifiedIssuer<'_, KeyPair>,
    enroll: Option<PathBuf>,
    name: Option<&str>,
) -> TlsConnector {
    let mut params = CertificateParams::new(vec![]).unwrap();
    if let Some(name) = name {
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
    }
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let key = KeyPair::generate().unwrap();
    let leaf = params.signed_by(&key, ca).unwrap();
    if let Some(dir) = enroll {
        fs::write(dir, leaf.der()).unwrap();
    }
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tls = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    TlsConnector::from(Arc::new(tls))
}

pub(super) async fn dial(
    addr: SocketAddr,
    identity: &TlsConnector,
    path: &str,
) -> Result<Socket, Failure> {
    let stream = TcpStream::connect(addr).await?;
    let tls = identity.connect(Ipv4Addr::LOCALHOST.into(), stream).await?;
    let (socket, _) = client_async(format!("wss://{addr}{path}"), tls).await?;
    Ok(socket)
}

/// Provision real browser-owned metadata to test both independent control roles.
pub(super) async fn asset(app: &Router, hostname: &str) -> (Browser, Value) {
    asset_for(app, hostname, "owner@example.invalid").await
}

pub(super) async fn asset_for(app: &Router, hostname: &str, email: &str) -> (Browser, Value) {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    let alice = register(app, email).await;
    let owner = empty(app, alice.request("GET", "auth/me"), 200).await.value["user"]["id"].clone();
    let name = json_req(app, alice.request("POST", "identities"), identity(), 201)
        .await
        .value;
    let mut target = device(name["id"].as_str());
    target["host"] = json!(hostname);
    let host = json_req(app, alice.request("POST", "devices"), target, 201)
        .await
        .value;
    let binding = json!({
        "owner_id":owner,"device_id":host["id"],"device_version":1,"identity_id":name["id"],
        "identity_version":1,"host":host["host"],"port":host["port"],"username":name["username"],
        "kind":name["kind"],"algorithm":"ssh-ed25519","budget_ref":"example-budget",
        "fingerprint":format!("SHA256:{}",STANDARD_NO_PAD.encode([3;32])),
    });

    (alice, binding)
}
