//! HTTP and mTLS interfaces share one serialized owner. Live assignments are
//! intentionally process scoped. Session results live in the SQLite journal.

mod api;
mod intent;
mod link;
mod policy;
mod registry;

pub(crate) use api::routes;
pub(crate) use registry::Registry;

use crate::{StartupError, store::Store};
use std::path::Path;
use tokio::net::TcpListener;

/// Per-process control service, available only with an approved mapping.
pub struct Controller {
    db: Store,
    endpoint: Option<(TcpListener, policy::Transport)>,
}

const CAPACITY: usize = 128;

impl Controller {
    pub(crate) async fn open(
        dir: &Path,
        origin: &str,
        relay: Option<&Path>,
    ) -> Result<Self, StartupError> {
        let mut keys = crate::transport::Keys::default();
        let (policy, endpoint) = match relay {
            None => (None, None),
            Some(path) => {
                let (policy, transport) =
                    policy::load(path, origin, &mut keys).map_err(|_| StartupError::Relay)?;
                let bind = TcpListener::bind(transport.address)
                    .await
                    .map_err(|_| StartupError::Relay)?;
                (Some(policy), Some((bind, transport)))
            }
        };
        let db = Store::with_registry(dir, Registry::new(policy).map_err(|_| StartupError::Relay)?)
            .map_err(|_| StartupError::Storage)?;
        Ok(Self { db, endpoint })
    }

    pub(crate) fn store(&self) -> Store {
        self.db.clone()
    }

    /// The HTTP listener must stop if the control service exits unexpectedly.
    pub async fn run(self) -> std::io::Result<()> {
        match self.endpoint {
            Some((socket, transport)) => link::run(self.db, socket, transport).await,
            None => std::future::pending().await,
        }
    }
}
