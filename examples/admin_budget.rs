//! Generate an isolated, empty Relay role for local administrator UI tests.
//! The CA and client signing keys never leave this process. This directory
//! cannot start an authenticated Relay and contains no approved destinations.
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use serde_json::json;
use std::{
    env,
    error::Error,
    fs::{DirBuilder, OpenOptions},
    io::Write,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn private(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

fn generate(root: &Path) -> Result<()> {
    let relay = root.join("relay");
    let policy = root.join("node-budget");
    for path in [root, &relay, &policy] {
        DirBuilder::new().mode(0o700).create(path)?
    }
    let control = TcpListener::bind("127.0.0.1:0")?;
    let terminal = TcpListener::bind("127.0.0.1:0")?;
    let relay_id = Uuid::new_v4();
    let roles = json!({"relay_id":relay_id,"instance_id":Uuid::new_v4(),
        "control":control.local_addr()?,"terminal":terminal.local_addr()?,"bindings":[]});
    private(&relay.join("relay.json"), &serde_json::to_vec(&roles)?)?;
    let budget = json!({"relay_id":relay_id,"limit_bytes":"800000000000","safety_bytes":"3000000000",
        "min_admission_bytes":"1000000000","sample_ttl_secs":120,"drain_seconds":45,"max_billed_bps":60_000_000});
    private(
        &policy.join("node-budget.json"),
        &serde_json::to_vec(&budget)?,
    )?;

    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca = CertifiedIssuer::self_signed(root_params, KeyPair::generate()?)?;
    private(&relay.join("control-ca.der"), ca.der())?;
    let mut server = CertificateParams::new(vec!["127.0.0.1".into()])?;
    server
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let key = KeyPair::generate()?;
    let leaf = server.signed_by(&key, &ca)?;
    private(&relay.join("control.der"), leaf.der())?;
    private(&relay.join("control.key"), &key.serialize_der())?;
    let mut client = CertificateParams::default();
    client
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let leaf = client.signed_by(&KeyPair::generate()?, &ca)?;
    private(&relay.join("instance.der"), leaf.der())?;
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let root = PathBuf::from(args.next().ok_or("Expected one new test directory")?);
    if root.as_os_str().is_empty() || args.next().is_some() {
        return Err("Expected one new test directory".into());
    }
    generate(&root)
}
