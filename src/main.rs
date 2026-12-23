//! Run the HTTP upstream on a local interface behind the WebApp proxy.
use std::{env, ffi::OsString, net::SocketAddr, path::PathBuf, process::ExitCode, time::Duration};
use tokio::{net::TcpListener, signal, time::timeout};

const USAGE: &str = "dn7-server --data-dir DIR [--origin http://localhost:5173] [--listen 127.0.0.1:18700] [--relay-dir DIR] [--agent-dir DIR]";

struct Config {
    data: PathBuf,
    relay: Option<PathBuf>,
    agent: Option<PathBuf>,
    origin: String,
    listen: SocketAddr,
}

fn arguments(mut args: impl Iterator<Item = OsString>) -> Option<Config> {
    let (mut data, mut origin, mut listen, mut relay) = (None, None, None, None);
    let mut agent = None;
    while let Some(key) = args.next() {
        let value = args.next()?;
        match key.to_str()? {
            "--data-dir" if data.is_none() && !value.is_empty() => {
                data = Some(PathBuf::from(value))
            }
            "--relay-dir" if relay.is_none() && !value.is_empty() => {
                relay = Some(PathBuf::from(value))
            }
            "--agent-dir" if agent.is_none() && !value.is_empty() => {
                agent = Some(PathBuf::from(value))
            }
            "--origin" if origin.is_none() => origin = Some(value.into_string().ok()?),
            "--listen" if listen.is_none() => {
                listen = Some(value.to_str()?.parse::<SocketAddr>().ok()?)
            }
            _ => return None,
        }
    }
    let listen = listen.unwrap_or_else(|| ([127, 0, 0, 1], 18700).into());
    listen.ip().is_loopback().then_some(Config {
        data: data?,
        relay,
        agent,
        origin: origin.unwrap_or_else(|| "http://localhost:5173".into()),
        listen,
    })
}

async fn serve(cfg: Config) -> Result<(), &'static str> {
    let (app, controller) = dn7_server::control_plane_with_agents(
        &cfg.data,
        &cfg.origin,
        cfg.relay.as_deref(),
        cfg.agent.as_deref(),
    )
    .await
    .map_err(|e| match e {
        dn7_server::StartupError::Relay => {
            "Check private Relay policy, control address and TLS identities"
        }
        dn7_server::StartupError::Agent => {
            "Check private Agent policy, listener and paired TLS identities"
        }
        dn7_server::StartupError::InvalidOrigin => "Invalid browser origin",
        dn7_server::StartupError::Storage => "Check the private data directory and schema version",
        dn7_server::StartupError::Passwords => "Could not initialize the password service",
    })?;
    let listener = TcpListener::bind(cfg.listen)
        .await
        .map_err(|_| "Cannot bind listener")?;
    let addr = listener
        .local_addr()
        .map_err(|_| "Cannot read listener address")?;
    let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
        .map_err(|_| "Cannot listen for termination")?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = stopped.await;
        })
        .into_future();
    tokio::pin!(server);
    println!("DN7 Server listening on {addr}");
    tokio::select! {
        _ = controller.run() => return Err("Control service stopped unexpectedly"),
        result = &mut server => return result.map_err(|_| "HTTP server stopped unexpectedly"),
        _ = signal::ctrl_c() => {},
        _ = terminate.recv() => {},
    }
    let _ = stop.send(());
    timeout(Duration::from_secs(20), server)
        .await
        .map_err(|_| "Shutdown deadline elapsed")?
        .map_err(|_| "Unable to drain the HTTP server")
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|v| v == "--help") && args.len() == 1 {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some(cfg) = arguments(args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if let Err(message) = serve(cfg).await {
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
