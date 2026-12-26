//! A single deployment check, isolated from all grant issuers and the database.
use super::{Error, Files, Keys, Profile, Result, Transport, Validity};
use dn7_protocol::types::RelayId;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::tungstenite::Message;

pub(super) const HOST: &str = "api.dn7.cn";
use dn7_protocol::handshake::PREFLIGHT_PATH as PATH;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    relay_id: RelayId,
    control: SocketAddr,
}

fn load(dir: &Path) -> Result<(Transport<RelayId>, Validity)> {
    let files = Files::open(dir)?;
    let check: Check = crate::json::read(&files.read("proof.json")?)?;
    let ca = files.read("proof-ca.der")?;
    let server = files.read("proof-server.der")?;
    let peer = files.read("proof-relay.der")?;
    let (_, root) = x509_parser::parse_x509_certificate(&ca).map_err(|_| Error::InvalidInput)?;
    let (_, leaf) = x509_parser::parse_x509_certificate(&peer).map_err(|_| Error::InvalidInput)?;
    let label = format!("dn7-preflight-{}", check.relay_id);
    let mut names = leaf.subject().iter_common_name();
    if !root.is_ca()
        || names.next().and_then(|n| n.as_str().ok()) != Some(label.as_str())
        || names.next().is_some()
    {
        return Err(Error::InvalidInput);
    }
    drop(names);
    let valid = Validity::read(&ca)?
        .intersect(Validity::read(&server)?)
        .intersect(Validity::read(&peer)?);
    let mut keys = Keys::default();
    let mut transport = Transport::build(
        check.control,
        &mut keys,
        ca,
        server,
        files.read("proof-server.key")?,
        Profile::Preflight,
    )?;
    transport.pin(&mut keys, peer, PATH, check.relay_id)?;
    Ok((transport, valid))
}

/// Authenticate exactly one pinned probe on a private loopback listener.
/// No role, bearer token, session or registration record is issued.
pub async fn verify_relay(dir: &Path) -> std::result::Result<(), &'static str> {
    let failed = "relay preflight failed";
    let (endpoint, valid) = load(dir).map_err(|_| failed)?;
    let listener = TcpListener::bind(endpoint.address)
        .await
        .map_err(|_| failed)?;
    println!("Waiting for one Relay preflight.");
    let (stream, _) = timeout(Duration::from_secs(60), listener.accept())
        .await
        .map_err(|_| failed)?
        .map_err(|_| failed)?;
    drop(listener);
    timeout(Duration::from_secs(8), async {
        let (mut ws, id) = endpoint.accept(stream, 1024).await.map_err(|_| failed)?;
        let expected = Message::Text(id.to_string().into());
        if ws.next().await.transpose().map_err(|_| failed)? != Some(expected)
            || !valid.live(Instant::now())
        {
            return Err(failed);
        }
        ws.send(Message::Text(format!("verified:{id}").into()))
            .await
            .map_err(|_| failed)?;
        match ws.next().await {
            Some(Ok(Message::Close(None))) if valid.live(Instant::now()) => Ok(()),
            _ => Err(failed),
        }
    })
    .await
    .map_err(|_| failed)?
}
