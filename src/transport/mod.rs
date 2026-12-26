//! Shared transport checks. Each listener has an independent CA and a
//! finite set of authorized leaf certificates, each bound to one exact URI.
mod admission;
pub(crate) use admission::Admission;
mod gate;
pub(crate) mod preflight;
mod reply;
pub(crate) use gate::{Gate, deliver, while_valid};
pub(crate) use reply::Guards;
mod upgrade;
mod validity;
pub(crate) use validity::Validity;

use crate::error::{Error, Result};
use dn7_protocol::handshake::{self, Peer};
use ring::digest::{SHA256, digest};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime},
        server::{ParsedCertificate, WebPkiClientVerifier, danger::ClientCertVerifier},
    },
    server::TlsStream,
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        protocol::WebSocketConfig,
    },
};

pub(crate) type Socket = WebSocketStream<upgrade::Checked<TlsStream<TcpStream>>>;
pub(crate) type LinkResult<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) struct Files<'a>(&'a Path);

impl<'a> Files<'a> {
    pub fn open(path: &'a Path) -> Result<Self> {
        let info = path.symlink_metadata().map_err(|_| Error::InvalidInput)?;
        if !info.is_dir() || info.mode() & 0o077 != 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Self(path))
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        const LIMIT: u64 = 256 * 1024;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.0.join(name))
            .map_err(|_| Error::InvalidInput)?;
        let info = file.metadata().map_err(|_| Error::InvalidInput)?;
        if !info.is_file()
            || info.nlink() != 1
            || !(1..=LIMIT).contains(&info.len())
            || (name.ends_with(".key") && info.mode() & 0o077 != 0)
        {
            return Err(Error::InvalidInput);
        }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::InvalidInput)?;
        if bytes.len() as u64 != info.len() {
            return Err(Error::InvalidInput);
        }
        Ok(bytes)
    }
}

pub(crate) type Fingerprint = [u8; 32];
pub(crate) fn fingerprint(data: &[u8]) -> Fingerprint {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(digest(&SHA256, data).as_ref());
    bytes
}

// Sharing a public key (even via different leaf certificates) would allow
// one private key to exercise both roles. Check every configured listener.
#[derive(Default)]
pub(crate) struct Keys(HashSet<Fingerprint>);
impl Keys {
    fn reserve(&mut self, cert: &CertificateDer<'_>) -> Result<Fingerprint> {
        let key = ParsedCertificate::try_from(cert)
            .map_err(|_| Error::InvalidInput)?
            .subject_public_key_info();
        let id = fingerprint(key.as_ref());
        if !self.0.insert(id) {
            return Err(Error::InvalidInput);
        }
        Ok(id)
    }
}

pub(crate) struct Transport<R> {
    pub address: SocketAddr,
    profile: Profile,
    tls: TlsAcceptor,
    verifier: Arc<dyn ClientCertVerifier>,
    pins: HashMap<Vec<u8>, (&'static str, R)>,
}

#[derive(Clone, Copy)]
enum Profile {
    Local,
    LocalTls13,
    Preflight,
}

impl<R: Copy + Send + Sync + 'static> Transport<R> {
    /// Bound pre-authentication workers as well as established channels.
    /// Each protocol supplies its own handshake, size limit and message loop.
    pub(crate) async fn run<F>(
        self,
        db: crate::store::Store,
        listener: tokio::net::TcpListener,
        limit: usize,
        connect: impl Fn(crate::store::Store, Arc<Self>, TcpStream) -> F,
    ) -> io::Result<()>
    where
        F: Future<Output = LinkResult<()>> + Send + 'static,
    {
        let endpoint = Arc::new(self);
        let mut workers = tokio::task::JoinSet::new();
        let mut incoming = crate::accept::Accept::new(
            dn7_policy::accept::Backoff::default(),
            "dn7-server: control",
        );
        loop {
            tokio::select! {
                Some(_)=workers.join_next(), if !workers.is_empty()=>{}
                next=incoming.next(|| listener.accept())=>{
                    let (stream,_)=next?;
                    if workers.len()>=limit{continue}
                    let connection=connect(db.clone(),endpoint.clone(),stream);
                    workers.spawn(async move{
                        // Raw transport errors may include untrusted payloads.
                        let _=connection.await;
                    });
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum LeafRole {
    Server,
    Client,
}

fn verify_role(der: &[u8], role: LeafRole) -> Result<()> {
    use dn7_policy::identity::{self, Role};
    let cert = identity::parse(der).ok_or(Error::InvalidInput)?;
    let role = match role {
        LeafRole::Client => Role::Client,
        LeafRole::Server => Role::Server,
    };
    identity::has_role(&cert, role)
        .then_some(())
        .ok_or(Error::InvalidInput)
}

impl<R: Copy> Transport<R> {
    pub fn new(
        address: SocketAddr,
        keys: &mut Keys,
        ca: Vec<u8>,
        leaf: Vec<u8>,
        key: Vec<u8>,
    ) -> Result<Self> {
        Self::build(address, keys, ca, leaf, key, Profile::Local)
    }

    pub fn tls13(
        address: SocketAddr,
        keys: &mut Keys,
        ca: Vec<u8>,
        leaf: Vec<u8>,
        key: Vec<u8>,
    ) -> Result<Self> {
        Self::build(address, keys, ca, leaf, key, Profile::LocalTls13)
    }

    fn build(
        address: SocketAddr,
        keys: &mut Keys,
        ca: Vec<u8>,
        leaf: Vec<u8>,
        key: Vec<u8>,
        profile: Profile,
    ) -> Result<Self> {
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err(Error::InvalidInput);
        }
        let provider = Arc::new(default_provider());
        let mut roots = RootCertStore::empty();
        let ca = CertificateDer::from(ca);
        let leaf = CertificateDer::from(leaf);
        keys.reserve(&ca)?;
        keys.reserve(&leaf)?;
        roots.add(ca).map_err(|_| Error::InvalidInput)?;
        verify_role(&leaf, LeafRole::Server)?;
        let roots = Arc::new(roots);
        let name = match profile {
            Profile::Preflight => preflight::HOST
                .try_into()
                .map_err(|_| Error::InvalidInput)?,
            _ => address.ip().into(),
        };
        // Refuse a wrong CA, SAN, purpose or lifetime at startup. Clients
        // still authenticate this identity independently during TLS.
        WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|_| Error::InvalidInput)?
            .verify_server_cert(&leaf, &[], &name, &[], UnixTime::now())
            .map_err(|_| Error::InvalidInput)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|_| Error::InvalidInput)?;
        let strict = [&tokio_rustls::rustls::version::TLS13];
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(if !matches!(profile, Profile::Local) {
                &strict
            } else {
                tokio_rustls::rustls::DEFAULT_VERSIONS
            })
            .map_err(|_| Error::InvalidInput)?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(vec![leaf], PrivatePkcs8KeyDer::from(key).into())
            .map_err(|_| Error::InvalidInput)?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            address,
            profile,
            tls: TlsAcceptor::from(Arc::new(tls)),
            verifier,
            pins: HashMap::new(),
        })
    }

    pub fn pin(
        &mut self,
        keys: &mut Keys,
        leaf: Vec<u8>,
        path: &'static str,
        role: R,
    ) -> Result<Fingerprint> {
        verify_role(&leaf, LeafRole::Client)?;
        let cert = CertificateDer::from(leaf.as_slice());
        self.verifier
            .verify_client_cert(&cert, &[], UnixTime::now())
            .map_err(|_| Error::InvalidInput)?;
        let key = keys.reserve(&cert)?;
        self.pins.insert(leaf, (path, role));
        Ok(key)
    }

    pub async fn accept(&self, stream: TcpStream, max: usize) -> LinkResult<(Socket, R)> {
        let (socket, role, _) = self.upgrade(stream, max, false).await?;
        Ok((socket, role))
    }

    async fn upgrade(
        &self,
        stream: TcpStream,
        max: usize,
        business: bool,
    ) -> LinkResult<(Socket, R, bool)> {
        use dn7_protocol::admission::v1;
        let tls = self.tls.accept(stream).await?;
        let (path, role) = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| match chain {
                [leaf] => Some(leaf),
                _ => None,
            })
            .and_then(|c| self.pins.get(c.as_ref()))
            .copied()
            .ok_or("unregistered peer")?;
        let host = if matches!(self.profile, Profile::Preflight) {
            let session = tls.get_ref().1;
            if session.server_name() != Some(preflight::HOST)
                || session.alpn_protocol() != Some(b"http/1.1")
            {
                return Err("unexpected machine authority".into());
            }
            preflight::HOST.to_owned()
        } else {
            self.address.to_string()
        };
        let mut negotiated = false;
        #[allow(clippy::result_large_err)]
        let verify = |request: &Request, mut response: Response| {
            if valid(request, &host, path)
                && let Some(enabled) =
                    v1::negotiate(request.headers(), business && v1::supported(path))
            {
                if enabled {
                    response.headers_mut().insert(
                        v1::HEADER,
                        axum::http::HeaderValue::from_static(v1::VERSION),
                    );
                    negotiated = true;
                }
                Ok(response)
            } else {
                let mut denial = ErrorResponse::new(None);
                *denial.status_mut() = axum::http::StatusCode::FORBIDDEN;
                Err(denial)
            }
        };
        let limits = WebSocketConfig::default()
            .read_buffer_size(8192)
            .write_buffer_size(0)
            .max_write_buffer_size(2 * max)
            .max_frame_size(Some(max))
            .max_message_size(Some(max));
        let socket =
            accept_hdr_async_with_config(upgrade::Checked::new(tls, path), verify, Some(limits))
                .await?;
        Ok((socket, role, negotiated))
    }
}

/// A single authorized Relay process. Each listener reserves distinct
/// credentials across all configured roles (CA, server and client keys are
/// reserved here, with the server private key matched by rustls).
pub(crate) fn relay(
    files: &Files,
    address: SocketAddr,
    keys: &mut Keys,
    path: &'static str,
) -> Result<(Transport<()>, Validity)> {
    relay_as(files, address, keys, path, ())
}

/// Bind identity to the authenticated listener profile. Wire input cannot
/// choose the node that owns a particular socket.
pub(crate) fn relay_as<R: Copy + Send + Sync + 'static>(
    files: &Files,
    address: SocketAddr,
    keys: &mut Keys,
    path: &'static str,
    role: R,
) -> Result<(Transport<R>, Validity)> {
    let ca = files.read("control-ca.der")?;
    let server = files.read("control.der")?;
    let peer = files.read("instance.der")?;
    let validity = Validity::read(&ca)?
        .intersect(Validity::read(&server)?)
        .intersect(Validity::read(&peer)?);
    let mut transport = Transport::new(address, keys, ca, server, files.read("control.key")?)?;
    transport.pin(keys, peer, path, role)?;
    Ok((transport, validity))
}

fn valid(req: &Request, host: &str, path: &str) -> bool {
    handshake::valid(req, host, path, Peer::Machine)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

    #[tokio::test]
    async fn worker_completion_preserves_the_listener_retry_and_original_hard_error() {
        use std::{future::ready, time::Duration};
        let mut incoming =
            crate::accept::Accept::new(dn7_policy::accept::Backoff::default(), "test");
        let start = tokio::time::Instant::now();
        tokio::select! {
            biased;
            result = incoming.next(|| ready(Err::<(), _>(io::ErrorKind::ConnectionAborted.into()))) => {
                panic!("transient failure reached controller: {result:?}");
            }
            _ = ready(()) => {}
        }
        incoming
            .next(|| {
                assert!(start.elapsed() >= Duration::from_millis(10));
                ready(Ok(()))
            })
            .await
            .unwrap();
        let failure = io::Error::from_raw_os_error(libc::EBADF);
        let mut attempts = [
            Err::<(), _>(io::ErrorKind::Interrupted.into()),
            Err(failure),
        ]
        .into_iter();
        let result = incoming.next(|| ready(attempts.next().unwrap())).await;
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn peer_roles_must_be_explicit_and_exclusive() {
        use rcgen::ExtendedKeyUsagePurpose::{Any, ClientAuth, ServerAuth};
        let key = KeyPair::generate().unwrap();
        for usage in [
            vec![],
            vec![Any],
            vec![ClientAuth, ServerAuth],
            vec![ServerAuth, Any],
        ] {
            let mut cert = CertificateParams::new(vec![]).unwrap();
            cert.extended_key_usages = usage;
            let der = cert.self_signed(&key).unwrap();
            assert!(verify_role(der.der(), LeafRole::Server).is_err());
            assert!(verify_role(der.der(), LeafRole::Client).is_err());
        }
    }

    #[test]
    fn reissuing_the_same_key_does_not_create_an_independent_role() {
        let key = KeyPair::generate().unwrap();
        let cert = |label: &str| {
            CertificateParams::new(vec![label.into()])
                .unwrap()
                .self_signed(&key)
                .unwrap()
                .der()
                .clone()
        };
        let first = cert("one.invalid");
        let second = cert("two.invalid");
        assert_ne!(first, second);
        let mut keys = Keys::default();
        keys.reserve(&first).unwrap();
        assert_eq!(keys.reserve(&second), Err(Error::InvalidInput));
    }
}
