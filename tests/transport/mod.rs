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
