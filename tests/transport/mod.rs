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
    let mut params = CertificateParams::new(vec![]).unwrap();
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
