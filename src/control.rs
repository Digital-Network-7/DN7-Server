//! Private listeners share durable authorization and a maintenance
//! loop. They use distinct CAs, keys, peer identities and protocol codecs.
use crate::{
    StartupError, agent, metering, routes,
    store::{Registry, Store},
    terminal, transfer,
    transport::Keys,
};
use std::{io, path::Path, time::Duration};
use tokio::{
    net::TcpListener,
    time::{MissedTickBehavior, interval, timeout},
};

/// Per-process control service. Call [Controller::run] alongside the HTTP server.
pub struct Controller {
    db: Store,
    pub(crate) browser: crate::web::Browser,
    pub(crate) mail: Option<crate::mail::Service>,
    pub(crate) notices: Option<crate::account::signup::Adapter>,
    relay: Option<(TcpListener, terminal::Transport)>,
    networks: Vec<(TcpListener, crate::networks::link::Endpoint)>,
    agents: Option<(TcpListener, agent::Transport)>,
    files: Option<(TcpListener, transfer::Transport)>,
    routes: Vec<(TcpListener, routes::Transport)>,
    metering: Option<(TcpListener, metering::Transport)>,
}

impl Controller {
    pub(crate) async fn open(
        dir: &Path,
        browser: crate::web::Browser,
        dirs: crate::ControlDirectories<'_>,
    ) -> Result<Self, StartupError> {
        let origin = browser.origin()?;
        let crate::ControlDirectories {
            relay,
            agents,
            files,
            routes,
            metering,
            node_budget,
        } = dirs;
        let mut keys = Keys::default();
        let (terminals, relay) = match relay {
            None => (
                terminal::Registry::dormant().map_err(|_| StartupError::Relay)?,
                None,
            ),
            Some(path) => {
                let (registry, endpoint) =
                    terminal::load(path, origin, &mut keys).map_err(|_| StartupError::Relay)?;
                let bind = TcpListener::bind(endpoint.address)
                    .await
                    .map_err(|_| StartupError::Relay)?;
                (registry, Some((bind, endpoint)))
            }
        };
        let (policy, agents) = match agents {
            None => (Default::default(), None),
            Some(path) => {
                let (policy, endpoint) =
                    agent::load(path, &mut keys).map_err(|_| StartupError::Agent)?;
                let bind = TcpListener::bind(endpoint.address)
                    .await
                    .map_err(|_| StartupError::Agent)?;
                (policy, Some((bind, endpoint)))
            }
        };
        let (transfers, files) = match files {
            None => (
                transfer::Registry::dormant().map_err(|_| StartupError::Transfer)?,
                None,
            ),
            Some(path) => {
                let (registry, endpoint) = transfer::load(path, origin, &terminals, &mut keys)
                    .map_err(|_| StartupError::Transfer)?;
                let listener = TcpListener::bind(endpoint.address)
                    .await
                    .map_err(|_| StartupError::Transfer)?;
                (registry, Some((listener, endpoint)))
            }
        };
        let mut networks = Vec::new();
        let (standby, routes) = match routes {
            None => (routes::Registry::default(), Vec::new()),
            Some(dir) => {
                let agent_address = agents.as_ref().ok_or(StartupError::Routes)?.1.address;
                let loaded = routes::load(
                    dir,
                    &mut keys,
                    &policy,
                    agent_address,
                    &terminals,
                    &transfers,
                )
                .map_err(|_| StartupError::Routes)?;
                for endpoint in loaded.networks {
                    let listener = TcpListener::bind(endpoint.address())
                        .await
                        .map_err(|_| StartupError::Routes)?;
                    networks.push((listener, endpoint));
                }
                let endpoints = loaded.routes;
                // Existing data-plane budgets and cost journals cover one
                // physical node. Never project one node's allowance onto a
                // separate Relay. This multi-listener path is standby only.
                if endpoints.len() > 1
                    && (node_budget.is_some()
                        || relay.is_some()
                        || files.is_some()
                        || metering.is_some())
                {
                    return Err(StartupError::Routes);
                }
                let mut listeners = Vec::with_capacity(endpoints.len());
                for endpoint in endpoints {
                    let listener = TcpListener::bind(endpoint.address)
                        .await
                        .map_err(|_| StartupError::Routes)?;
                    listeners.push((listener, endpoint));
                }
                (loaded.registry, listeners)
            }
        };
        let (traffic, metering) = match metering {
            None => (Default::default(), None),
            Some(path) => {
                let (registry, endpoint) = metering::load(path, &mut keys, &terminals, &transfers)
                    .map_err(|_| StartupError::Metering)?;
                let listener = TcpListener::bind(endpoint.address)
                    .await
                    .map_err(|_| StartupError::Metering)?;
                (registry, Some((listener, endpoint)))
            }
        };
        let budget = match node_budget {
            None => Default::default(),
            Some(dir) => {
                let roles = [
                    terminals.meter_profile().map(|p| p.0),
                    transfers.meter_profile().map(|p| p.0),
                    standby.relay_id(),
                ];
                let mut ids = roles.into_iter().flatten();
                let approved = ids.next().ok_or(StartupError::NodeBudget)?;
                if ids.any(|id| id != approved) {
                    return Err(StartupError::NodeBudget);
                }
                crate::capacity::OperatorBudget::load(dir, approved)
                    .map_err(|_| StartupError::NodeBudget)?
            }
        };
        let registry = Registry {
            budget,
            node: Default::default(),
            metering: traffic,
            routes: standby,
            plans: crate::membership::Catalog::load(dir).map_err(|_| StartupError::Membership)?,
            terminals,
            transfers,
            agents: agent::Registry::new(policy),
        };
        let controls = relay.is_some()
            || agents.is_some()
            || files.is_some()
            || metering.is_some()
            || !routes.is_empty()
            || !networks.is_empty();
        let db =
            Store::with_registry(dir, registry, controls).map_err(|_| StartupError::Storage)?;
        Ok(Self {
            db,
            mail: None,
            notices: None,
            networks,
            relay,
            agents,
            files,
            routes,
            metering,
            browser,
        })
    }

    pub(crate) fn store(&self) -> Store {
        self.db.clone()
    }

    /// Stop the HTTP listener if any configured service or maintenance fails.
    pub async fn run(self) -> io::Result<()> {
        let wake = crate::networks::link::watchers(&self.networks);
        // Subscription deadlines also run on a browser-only authority. A
        // disconnected Relay or the last browser logging out must not stop them.
        tokio::select! {
            result = async {
                match self.relay {
                    Some((listener, transport)) => terminal::run(self.db.clone(), listener, transport).await,
                    None => std::future::pending().await,
                }
            } => result,
            result = async {
                match self.agents {
                    Some((listener, transport)) => agent::run(self.db.clone(), listener, transport).await,
                    None => std::future::pending().await,
                }
            } => result,
            result=async{
                match self.files{
                    Some((listener,transport))=>transfer::run(self.db.clone(),listener,transport).await,
                    None=>std::future::pending().await,
                }
            }=>result,
            result=crate::networks::link::run(self.db.clone(),self.networks)=>result,
            result=routes::run(self.db.clone(),self.routes)=>result,
            result=async {
                match self.metering {
                    Some((listener,transport))=>metering::run(self.db.clone(),listener,transport).await,
                    None=>std::future::pending().await,
                }
            }=>result,
            result = async{
                match self.mail {
                    Some(service)=>service.run(self.db.clone()).await,
                    None=>std::future::pending().await,
                }
            }=>result,
            result = async {
                match self.notices {
                    Some(adapter) => crate::account::signup::notices::run(self.db.clone(),adapter).await,
                    None => std::future::pending().await,
                }
            } => result,
            result = maintain(&self.db,wake) => result,
        }
    }
}

async fn maintain(db: &Store, wake: crate::networks::link::Watchers) -> io::Result<()> {
    let mut tick = interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if !matches!(
            timeout(Duration::from_secs(5), wake.maintain(db)).await,
            Ok(Ok(()))
        ) {
            return Err(io::Error::other("authorization store unavailable"));
        }
    }
}
