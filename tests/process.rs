//! The standalone process binds only to loopback. Exercise durable browser
//! sessions across abrupt restarts using a fresh directory and a random port.
use serde_json::{Value, json};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    time::timeout,
};
use uuid::Uuid;

struct Data(PathBuf);
impl Data {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("dn7-process-{}", Uuid::new_v4())))
    }
}
impl Drop for Data {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dn7-server"));
    cmd.arg("--data-dir")
        .arg(dir)
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

async fn start(dir: &Path, args: &[&str]) -> (Child, SocketAddr) {
    let mut peer = command(dir)
        .args(args)
        .args(["--listen", "127.0.0.1:0"])
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(peer.stdout.take().unwrap())
        .read_line(&mut line)
        .await
        .unwrap();
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("DN7 Server listening on ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    (peer, addr)
}

async fn http(
    addr: SocketAddr,
    action: &str,
    headers: &str,
    body: &str,
    status: &str,
) -> (String, Option<Value>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{action} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nOrigin: http://localhost:5173\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let (head, payload) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with(&format!("HTTP/1.1 {status} ")));
    let data = if payload.is_empty() {
        None
    } else {
        Some(serde_json::from_str(payload).unwrap())
    };
    (head.to_owned(), data)
}

#[tokio::test]
async fn startup_rejects_public_listeners_unsafe_origins_and_incomplete_budget_setup() {
    let dir = Data::new();
    for args in [
        &["--webapp-api", "--origin", "http://localhost:5173"][..],
        &["--origin", "http://localhost:5173", "--webapp-api"],
        &["--webapp-api", "--webapp-api"],
        &["--webapp-api", "--listen", "0.0.0.0:18700"],
        &["--listen", "0.0.0.0:18700"],
        &["--listen", "[::]:18700"],
        &["--origin", "http://app.example.invalid"],
        &["--origin", "https://example.invalid/"],
        &["--node-budget-dir", ""],
        &["--node-budget-dir", "no-forwarding-role"],
    ] {
        let out = timeout(Duration::from_secs(3), command(&dir.0).args(args).output())
            .await
            .unwrap()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(!dir.0.exists());
    }
}

#[tokio::test]
async fn stored_browser_session_and_revocation_survive_process_replacement() {
    timeout(Duration::from_secs(12), async {
        let data = Data::new();
        let (mut first, addr) = start(&data.0, &[]).await;
        let payload = json!({"email":"test@example.invalid","password":Uuid::new_v4().to_string()});
        let (head, registered) = http(addr, "POST /api/v1/auth/register", "", &payload.to_string(), "201").await;
        let cookie = head.lines().find_map(|line| line.strip_prefix("set-cookie: ")).unwrap().split(';').next().unwrap();
        let registered = registered.unwrap();
        let csrf = registered["csrf_token"].as_str().unwrap();
        let headers = format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n");
        let device = json!({"name":"Persisted","host":"unit.invalid","port":22,"group":"","tags":[],"identity_id":null});
        let (_, created) = http(addr, "POST /api/v1/devices", &headers, &device.to_string(), "201").await;
        first.kill().await.unwrap();
        let (mut second, addr) = start(&data.0, &[]).await;
        let (_, me) = http(addr, "GET /api/v1/auth/me", &headers, "", "200").await;
        assert!(me.unwrap() == registered);
        let (_, devices) = http(addr, "GET /api/v1/devices", &headers, "", "200").await;
        assert_eq!(devices.unwrap()["items"][0], created.unwrap());
        http(addr, "POST /api/v1/auth/logout", &headers, "", "204").await;
        second.kill().await.unwrap();
        let (mut third, addr) = start(&data.0, &[]).await;
        let (_, denied) = http(addr, "GET /api/v1/auth/me", &headers, "", "401").await;
        assert_eq!(denied.unwrap(), json!({"error":{"code":"unauthorized"}}));
        third.kill().await.unwrap();
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn operator_bootstrap_uses_private_stdin_and_independent_local_upstreams() {
    use std::os::unix::fs::DirBuilderExt;
    timeout(Duration::from_secs(15),async {
    let data=Data::new();
    let credentials=Uuid::new_v4().to_string();
    let mut create=Command::new(env!("CARGO_BIN_EXE_dn7-server"));
    create.arg("provision-admin").arg("--data-dir").arg(&data.0)
      .args(["--username","operator","--role","administrator"])
      .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child=create.spawn().unwrap();
    child.stdin.take().unwrap().write_all(credentials.as_bytes()).await.unwrap();
    let out=child.wait_with_output().await.unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty()&&out.stderr.is_empty());

    let config=Data::new();
    fs::DirBuilder::new().mode(0o700).create(&config.0).unwrap();
    fs::write(config.0.join("admin.json"),
       json!({"listen":"127.0.0.1:0","origin":"https://admin.localhost:5174"}).to_string()).unwrap();
    let mut server=command(&data.0).args(["--listen","127.0.0.1:0","--admin-dir"]).arg(&config.0).spawn().unwrap();
    let mut output=BufReader::new(server.stdout.take().unwrap()).lines();
    let admin:SocketAddr=output.next_line().await.unwrap().unwrap().strip_prefix("DN7 Admin upstream listening on ").unwrap().parse().unwrap();
    let public:SocketAddr=output.next_line().await.unwrap().unwrap().strip_prefix("DN7 Server listening on ").unwrap().parse().unwrap();
    assert_ne!(admin,public);
    let request=json!({"username":"operator","password":credentials}).to_string();
    for (address,accepted) in [(admin,true),(public,false)]{
       let mut stream=TcpStream::connect(address).await.unwrap();
       stream.write_all(format!(
          "POST /admin/v1/auth/login HTTP/1.1\r\nHost: admin.localhost:5174\r\nConnection: close\r\nOrigin: https://admin.localhost:5174\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{request}",
          request.len()).as_bytes()).await.unwrap();
       let mut response=String::new();
       stream.read_to_string(&mut response).await.unwrap();
       assert_eq!(response.starts_with("HTTP/1.1 200 "),accepted);
       assert_eq!(response.contains("set-cookie: __Host-dn7_admin="),accepted);
       assert!(!response.contains(&credentials));
    }
    server.kill().await.unwrap();
 }).await.unwrap();
}

#[tokio::test]
async fn webapp_api_flag_selects_the_dedicated_loopback_router() {
    let data = Data::new();
    let (mut server, addr) = start(&data.0, &["--webapp-api"]).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"OPTIONS /api/v1/auth/login HTTP/1.1\r\nHost: api.dn7.cn\r\n\
         Origin: https://app.dn7.cn\r\nSec-Fetch-Site: same-site\r\n\
         Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type\r\n\
         Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut reply = String::new();
    timeout(Duration::from_secs(3), stream.read_to_string(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 204 "));
    assert!(
        reply
            .lines()
            .any(|v| v == "access-control-allow-origin: https://app.dn7.cn")
    );
    let (head, _) = http(addr, "POST /api/v1/auth/register", "", "{}", "404").await;
    assert!(!head.contains("access-control-allow-origin"));
    server.kill().await.unwrap();
}
