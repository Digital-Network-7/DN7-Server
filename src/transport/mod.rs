//! Shared transport checks. Each listener has an independent CA and a
//! finite set of authorized leaf certificates, each bound to one exact URI.
mod upgrade;

use crate::error::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{SHA256, digest};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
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
    tls: TlsAcceptor,
    verifier: Arc<dyn ClientCertVerifier>,
    pins: HashMap<Vec<u8>, (&'static str, R)>,
}

impl<R: Copy> Transport<R> {
    pub fn new(
        address: SocketAddr,
        keys: &mut Keys,
        ca: Vec<u8>,
        leaf: Vec<u8>,
        key: Vec<u8>,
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
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|_| Error::InvalidInput)?;
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::InvalidInput)?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(vec![leaf], PrivatePkcs8KeyDer::from(key).into())
            .map_err(|_| Error::InvalidInput)?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            address,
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
        let cert = CertificateDer::from(leaf.as_slice());
        self.verifier
            .verify_client_cert(&cert, &[], UnixTime::now())
            .map_err(|_| Error::InvalidInput)?;
        let key = keys.reserve(&cert)?;
        self.pins.insert(leaf, (path, role));
        Ok(key)
    }

    pub async fn accept(&self, stream: TcpStream, max: usize) -> LinkResult<(Socket, R)> {
        let tls = self.tls.accept(stream).await?;
        let (path, role) = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|c| self.pins.get(c.as_ref()))
            .copied()
            .ok_or("unregistered peer")?;
        let host = self.address.to_string();
        #[allow(clippy::result_large_err)]
        let verify = move |request: &Request, response: Response| {
            if valid(request, &host, path) {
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
        Ok((socket, role))
    }
}

fn valid(req: &Request, host: &str, path: &str) -> bool {
    let headers = req.headers();
    req.uri()
        .path_and_query()
        .is_some_and(|p| p.as_str() == path)
        && req.uri().scheme().is_none()
        && req.uri().authority().is_none()
        && headers
            .get_all("host")
            .iter()
            .map(|h| h.as_bytes())
            .eq([host.as_bytes()])
        && [
            "connection",
            "upgrade",
            "sec-websocket-key",
            "sec-websocket-version",
        ]
        .iter()
        .all(|h| headers.get_all(*h).iter().count() == 1)
        && STANDARD.decode_slice(&headers["sec-websocket-key"], &mut [0u8; 16]) == Ok(16)
        && [
            "origin",
            "authorization",
            "proxy-authorization",
            "idempotency-key",
            "cookie",
            "sec-websocket-protocol",
            "sec-websocket-extensions",
            "transfer-encoding",
            "content-length",
        ]
        .iter()
        .all(|h| !headers.contains_key(*h))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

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
