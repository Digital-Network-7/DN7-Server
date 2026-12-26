//! Private loopback TLS peer. Every invocation generates a certificate and
//! credentials, signs and checks actual HTTP bytes, then releases its port.
use super::{Client, Http, SMALL, rustls, wire};
use data_encoding::HEXLOWER;
use ring::{digest, hmac};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(crate) struct Request {
    pub method: String,
    pub target: String,
    pub range: Option<String>,
    pub body: Vec<u8>,
}

pub(crate) fn reply(code: u16, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",
        body.len()
    )
    .into_bytes();
    head.extend_from_slice(body);
    head
}

fn sha(bytes: &[u8]) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA256, bytes).as_ref())
}

// An independent check against our restricted, already canonical ASCII paths
// and sorted S3 query parameters. No authorization value leaves this peer.
fn verify(request: &Request, headers: &BTreeMap<String, String>, access: &str, secret: &str) {
    let timestamp = &headers["x-amz-date"];
    assert_eq!(timestamp.len(), 16);
    let day = &timestamp[..8];
    let scope = format!("{day}/us-east-1/s3/aws4_request");
    let auth = headers["authorization"]
        .strip_prefix(&format!(
            "AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders="
        ))
        .unwrap();
    let (names, signature) = auth.split_once(", Signature=").unwrap();
    let publishing = (request.method == "PUT" && !request.target.contains('?'))
        || (request.method == "POST" && request.target.contains("?uploadId="));
    assert_eq!(
        headers.get("if-none-match").map(String::as_str),
        publishing.then_some("*")
    );
    let expected = [
        "content-type",
        "host",
        "if-none-match",
        "range",
        "x-amz-content-sha256",
        "x-amz-date",
    ]
    .into_iter()
    .filter(|name| headers.contains_key(*name))
    .collect::<Vec<_>>();
    assert_eq!(names, expected.join(";"));
    let mut fields = String::new();
    for name in expected {
        fields.push_str(&format!("{name}:{}\n", headers[name]));
    }
    let (path, query) = request
        .target
        .split_once('?')
        .unwrap_or((&request.target, ""));
    let hash = sha(&request.body);
    assert_eq!(headers["x-amz-content-sha256"], hash);
    let canonical = format!(
        "{}\n{path}\n{query}\n{fields}\n{names}\n{hash}",
        request.method
    );
    let text = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        sha(canonical.as_bytes())
    );
    let mut key = hmac::Key::new(hmac::HMAC_SHA256, format!("AWS4{secret}").as_bytes());
    for part in [day, "us-east-1", "s3", "aws4_request"] {
        key = hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&key, part.as_bytes()).as_ref(),
        );
    }
    hmac::verify(
        &key,
        text.as_bytes(),
        &HEXLOWER.decode(signature.as_bytes()).unwrap(),
    )
    .unwrap();
}

pub(crate) fn serve(replies: Vec<Vec<u8>>) -> (Client, JoinHandle<Vec<Request>>) {
    peer(replies, true)
}
pub(crate) fn peer(
    replies: Vec<Vec<u8>>,
    identity_matches: bool,
) -> (Client, JoinHandle<Vec<Request>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let name = if identity_matches {
        "127.0.0.1"
    } else {
        "wrong.invalid"
    };
    let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let leaf = cert.cert.der().to_owned();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(leaf.clone()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let config = Arc::new(config);
    let access = Uuid::new_v4().simple().to_string();
    let secret = Uuid::new_v4().simple().to_string();
    let client = Client::build(
        &format!("https://{addr}"),
        "us-east-1",
        "server-backups",
        access.clone(),
        secret.clone(),
        || {
            // A configured proxy would send a cleartext CONNECT to our TLS port.
            let proxy = reqwest::Proxy::all(format!("http://{addr}")).unwrap();
            wire::http(Http::builder().proxy(proxy), roots)
        },
    )
    .unwrap();

    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        listener.set_nonblocking(true).unwrap();
        let timeout = Duration::from_secs(10);
        for reply in replies {
            let end = Instant::now() + timeout;
            let tcp = loop {
                match listener.accept() {
                    Ok((socket, peer)) => {
                        assert!(peer.ip().is_loopback());
                        break socket;
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end =>
                    {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("local TLS test accept failed: {e}"),
                }
            };
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(timeout)).unwrap();
            tcp.set_write_timeout(Some(timeout)).unwrap();
            let connection = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = BufReader::new(rustls::StreamOwned::new(connection, tcp));
            let mut first = String::new();
            if !identity_matches {
                assert!(tls.read_line(&mut first).is_err());
                assert!(first.is_empty());
                break;
            }
            tls.read_line(&mut first).unwrap();
            let mut start = first.split_whitespace();
            let method = start.next().unwrap().to_owned();
            let target = start.next().unwrap().to_owned();
            assert_eq!(start.next(), Some("HTTP/1.1"));
            let mut headers = BTreeMap::new();
            loop {
                let mut line = String::new();
                assert_ne!(tls.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.trim_end().split_once(':').unwrap();
                assert!(
                    headers
                        .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                        .is_none()
                );
            }
            assert_eq!(headers["host"], addr.to_string());
            assert_eq!(headers["accept-encoding"], "identity");
            assert!(!headers.contains_key("transfer-encoding"));
            assert!(!headers.contains_key("x-amz-sdk-checksum-algorithm"));
            let length: usize = headers
                .get("content-length")
                .map(|v| v.parse().unwrap())
                .unwrap_or(0);
            assert!(length <= SMALL);
            let mut body = vec![0; length];
            tls.read_exact(&mut body).unwrap();
            let request = Request {
                method,
                target,
                range: headers.get("range").cloned(),
                body,
            };
            verify(&request, &headers, &access, &secret);
            requests.push(request);
            if reply.is_empty() {
                // This request deliberately receives no response. The client
                // must give up before the fixture's own socket deadline.
                if let Err(e) = tls.read(&mut [0u8; 1]) {
                    assert!(!matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ));
                }
                continue;
            }
            let tls = tls.get_mut();
            tls.write_all(&reply).unwrap();
            tls.conn.send_close_notify();
            tls.flush().unwrap();
        }
        requests
    });
    (client, server)
}
