//! Run the HTTP upstream on a local interface behind a trusted reverse proxy.
use std::{
    env,
    ffi::OsString,
    io::{IsTerminal, Read},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};
use tokio::{net::TcpListener, signal, time::timeout};
use zeroize::Zeroizing;

const USAGE: &str = "dn7-server --data-dir DIR [--origin http://localhost:5173 | --webapp-api] [--listen 127.0.0.1:18700] [--relay-dir DIR] [--agent-dir DIR] [--transfer-dir DIR] [--routes-dir DIR] [--metering-dir DIR] [--node-budget-dir DIR] [--admin-dir DIR] [--signup-socket SOCKET [--mail-dir DIR]]\ndn7-server credential-status SOCKET DAEMON_UID\ndn7-server verify-relay PRIVATE_DIR\ndn7-server provision-admin --data-dir DIR --username NAME --role ROLE < private-password-input";

enum Frontend {
    SameOrigin(String),
    WebAppApi,
}

struct Config {
    data: PathBuf,
    relay: Option<PathBuf>,
    agent: Option<PathBuf>,
    transfer: Option<PathBuf>,
    routes: Option<PathBuf>,
    metering: Option<PathBuf>,
    node_budget: Option<PathBuf>,
    admin: Option<PathBuf>,
    signup: Option<PathBuf>,
    mail: Option<PathBuf>,
    frontend: Frontend,
    listen: SocketAddr,
}

fn arguments(mut args: impl Iterator<Item = OsString>) -> Option<Config> {
    let (mut data, mut frontend, mut listen, mut relay) = (None, None, None, None);
    let mut agent = None;
    let mut transfer = None;
    let mut routes = None;
    let mut metering = None;
    let mut node_budget = None;
    let mut admin = None;
    let mut signup = None;
    let mut mail = None;
    while let Some(key) = args.next() {
        if key == "--webapp-api" && frontend.is_none() {
            frontend = Some(Frontend::WebAppApi);
            continue;
        }
        let value = args.next()?;
        if value == "--webapp-api" {
            return None;
        }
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
            "--transfer-dir" if transfer.is_none() && !value.is_empty() => {
                transfer = Some(PathBuf::from(value))
            }
            "--node-budget-dir" if node_budget.is_none() && !value.is_empty() => {
                node_budget = Some(PathBuf::from(value))
            }
            "--metering-dir" if metering.is_none() && !value.is_empty() => {
                metering = Some(PathBuf::from(value))
            }
            "--routes-dir" if routes.is_none() && !value.is_empty() => {
                routes = Some(PathBuf::from(value))
            }
            "--mail-dir" if mail.is_none() && !value.is_empty() => {
                mail = Some(PathBuf::from(value))
            }
            "--signup-socket" if signup.is_none() && !value.is_empty() => {
                signup = Some(PathBuf::from(value))
            }
            "--admin-dir" if admin.is_none() && !value.is_empty() => {
                admin = Some(PathBuf::from(value))
            }
            "--origin" if frontend.is_none() => {
                frontend = Some(Frontend::SameOrigin(value.into_string().ok()?))
            }
            "--listen" if listen.is_none() => {
                listen = Some(value.to_str()?.parse::<SocketAddr>().ok()?)
            }
            _ => return None,
        }
    }
    let listen = listen.unwrap_or_else(|| ([127, 0, 0, 1], 18700).into());
    if mail.is_some() && signup.is_none()
        || signup.is_some() && matches!(frontend, Some(Frontend::WebAppApi))
    {
        return None;
    }
    listen.ip().is_loopback().then_some(Config {
        data: data?,
        relay,
        agent,
        transfer,
        routes,
        metering,
        node_budget,
        admin,
        signup,
        mail,
        frontend: frontend.unwrap_or_else(|| Frontend::SameOrigin("http://localhost:5173".into())),
        listen,
    })
}

async fn serve(cfg: Config) -> Result<(), &'static str> {
    let dirs = dn7_server::ControlDirectories {
        relay: cfg.relay.as_deref(),
        agents: cfg.agent.as_deref(),
        files: cfg.transfer.as_deref(),
        routes: cfg.routes.as_deref(),
        metering: cfg.metering.as_deref(),
        node_budget: cfg.node_budget.as_deref(),
    };
    let (app, controller) = match cfg.frontend {
        Frontend::SameOrigin(origin) => match cfg.signup {
            Some(socket) => match cfg.mail {
                Some(mail) => {
                    dn7_server::mailbox_control_plane(&cfg.data, &origin, dirs, &socket, &mail)
                        .await
                }
                None => {
                    dn7_server::enrollment_control_plane(&cfg.data, &origin, dirs, &socket).await
                }
            },
            None => dn7_server::control_plane_with_options(&cfg.data, &origin, dirs).await,
        },
        Frontend::WebAppApi => dn7_server::webapp_control_plane(&cfg.data, dirs).await,
    }
    .map_err(|e| match e {
        dn7_server::StartupError::Relay => {
            "Check private Relay policy, control address and TLS identities"
        }
        dn7_server::StartupError::Agent => {
            "Check private Agent policy, listener and paired TLS identities"
        }
        dn7_server::StartupError::Transfer => {
            "Check private file policy, credentials, browser HTTPS origin and listener"
        }
        dn7_server::StartupError::Routes => {
            "Check private standby policy, Agent prerequisites, credentials and listener"
        }
        dn7_server::StartupError::NodeBudget => "Check physical Relay budget and role identities",
        dn7_server::StartupError::Metering => {
            "Check metering approval, private credentials and loopback listener"
        }
        dn7_server::StartupError::Membership => {
            "Check membership.json in the private data directory"
        }
        dn7_server::StartupError::Admin => "Check private admin configuration",
        dn7_server::StartupError::InvalidOrigin => "Invalid browser origin",
        dn7_server::StartupError::Storage => "Check the private data directory and schema version",
        dn7_server::StartupError::Mail => {
            "Check the private inbox directory, key and receipt socket"
        }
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
    let management = match cfg.admin {
        Some(path) => {
            let (address, router) = controller
                .admin_application(&path)
                .await
                .map_err(|_| "Check private admin configuration and active administrator")?;
            let admin = TcpListener::bind(address)
                .await
                .map_err(|_| "Cannot bind admin listener")?;
            let admin_addr = admin
                .local_addr()
                .map_err(|_| "Cannot read admin listener")?;
            println!("DN7 Admin upstream listening on {admin_addr}");
            Some((admin, router))
        }
        None => None,
    };
    let (stop, stopped) = tokio::sync::watch::channel(());
    let server = async move {
        let public = http(listener, app, stopped.clone());
        if let Some((admin, router)) = management {
            tokio::try_join!(public, http(admin, router, stopped))?;
            Ok(())
        } else {
            public.await
        }
    };
    tokio::pin!(server);
    let control = controller.run();
    tokio::pin!(control);
    println!("DN7 Server listening on {addr}");
    tokio::select! {
        _ = &mut control => return Err("Control service stopped unexpectedly"),
        result = &mut server => return result.map_err(|_| "HTTP server stopped unexpectedly"),
        _ = signal::ctrl_c() => {},
        _ = terminate.recv() => {},
    }
    let _ = stop.send(());
    tokio::select! {
        _ = &mut control => Err("Control service stopped unexpectedly"),
        result = timeout(Duration::from_secs(20), server) =>
            result.map_err(|_| "Shutdown deadline elapsed")?.map_err(|_| "Unable to drain the HTTP server"),
    }
}

async fn http(
    listener: TcpListener,
    app: axum::Router,
    mut stop: tokio::sync::watch::Receiver<()>,
) -> std::io::Result<()> {
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = stop.changed().await;
        })
        .await
}

async fn provision(mut args: impl Iterator<Item = OsString>) -> Option<()> {
    let (mut data, mut name, mut role) = (None, None, None);
    while let Some(key) = args.next() {
        let value = args.next()?;
        match key.to_str()? {
            "--data-dir" if data.is_none() && !value.is_empty() => {
                data = Some(PathBuf::from(value))
            }
            "--username" if name.is_none() => name = Some(value.into_string().ok()?),
            "--role" if role.is_none() => role = Some(value.into_string().ok()?),
            _ => return None,
        }
    }
    let (dir, name, role) = (data?, name?, role?);
    // An operator password is never accepted in argv, an environment variable,
    // or an interactive terminal that could echo it.
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return None;
    }
    let mut password = Zeroizing::new(String::new());
    stdin.lock().take(131).read_to_string(&mut password).ok()?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    dn7_server::provision_operator(&dir, &name, &role, password)
        .await
        .ok()
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|v| v == "--help") && args.len() == 1 {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.peek().is_some_and(|v| v == "provision-admin") {
        args.next();
        if provision(args).await.is_some() {
            return ExitCode::SUCCESS;
        }
        eprintln!(
            "Provisioning failed. Check exclusive storage, operator identity, role and private stdin."
        );
        return ExitCode::FAILURE;
    }
    if args.peek().is_some_and(|v| v == "credential-status") {
        args.next();
        if let (Some(path), Some(uid), None) = (args.next(), args.next(), args.next())
            && let Some(uid) = uid.to_str().and_then(|n| n.parse().ok())
            && let Ok(dn7_server::credential::Status::Locked) =
                dn7_server::credential::status(&PathBuf::from(path), uid).await
        {
            println!("LOCKED");
            return ExitCode::SUCCESS;
        }
        eprintln!("Credential service status unavailable.");
        return ExitCode::FAILURE;
    }
    if args.peek().is_some_and(|v| v == "verify-relay") {
        args.next();
        if let (Some(dir), None) = (args.next(), args.next())
            && dn7_server::verify_relay(&PathBuf::from(dir)).await.is_ok()
        {
            println!("Relay identity verified. Admission remains disabled.");
            return ExitCode::SUCCESS;
        }
        eprintln!("Relay verification failed. Check private preflight material and transport.");
        return ExitCode::FAILURE;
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
