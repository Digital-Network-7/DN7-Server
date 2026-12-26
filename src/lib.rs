//! DN7 Server's browser account and inventory API.
//!
//! This service runs behind a trusted reverse proxy. See the
//! deployment boundaries in the README before starting an instance.

mod accept;
mod account;
mod admin;
pub use admin::provision_operator;
mod agent;
mod assignment;
mod capacity;
mod control;
pub mod credential;
mod error;
mod host_keys;
mod inventory;
mod json;
mod mail;
mod membership;
mod metering;
mod networks;
mod node;
mod passwords;
mod routes;
pub mod scheduler;
mod session;
mod snippets;
mod store;
#[cfg(feature = "backup")]
pub use store::backup;
mod terminal;
mod transfer;
pub use control::Controller;
mod transport;
pub use transport::preflight::verify_relay;
mod validation;
mod web;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::StatusCode,
    middleware,
    routing::{get, post},
};
use passwords::Passwords;
use std::{path::Path, time::Duration};
use store::Store;
use tower_http::timeout::TimeoutLayer;
use web::Browser;

/// Startup diagnostics never echo the supplied configuration or storage data.
#[derive(Debug)]
pub enum StartupError {
    /// The exact browser Origin must be HTTPS, or HTTP on localhost.
    InvalidOrigin,
    /// Private directory permissions, database creation or schema validation failed.
    Storage,
    /// Private inbox key material or local receipt socket is invalid.
    Mail,
    /// Password service initialization failed.
    Passwords,
    /// Relay mappings, trust material or the dedicated listener failed validation.
    Relay,
    /// Independent file listener, credentials or operator policy are invalid.
    Transfer,
    /// Optional authenticated route listener or its Agent peer mappings are invalid.
    Routes,
    /// The optional independent metering control or budget policy is invalid.
    Metering,
    /// Invalid physical Relay budget, or inconsistent role ownership.
    NodeBudget,
    /// Private Agent listener or its installation credentials were rejected.
    Agent,
    /// Operator configuration, credentials or private endpoint are invalid.
    Admin,
    /// An optional local catalog has invalid traffic limits.
    Membership,
}

#[derive(Clone)]
struct State {
    db: Store,
    passwords: Passwords,
}

/// Open or migrate one private data directory and construct the HTTP service.
/// Call this once at startup, outside the request handling path.
pub fn application(data: &Path, origin: &str) -> Result<Router, StartupError> {
    let origin = validation::origin(origin).ok_or(StartupError::InvalidOrigin)?;
    router(
        Browser::SameOrigin(origin),
        Store::open(data).map_err(|_| StartupError::Storage)?,
    )
}

/// Open an exclusive control plane. Without a mapping terminal admission
/// stays off and account and inventory APIs remain available.
pub async fn control_plane(
    data: &Path,
    origin: &str,
    relay: Option<&Path>,
) -> Result<(Router, Controller), StartupError> {
    control_plane_with_agents(data, origin, relay, None).await
}

/// Open an exclusive control plane with independently optional private
/// listeners for trusted Relay instances and operator-provisioned Agents.
pub async fn control_plane_with_agents(
    data: &Path,
    origin: &str,
    relay: Option<&Path>,
    agents: Option<&Path>,
) -> Result<(Router, Controller), StartupError> {
    control_plane_with_transfers(data, origin, relay, agents, None).await
}

/// Open the local authority with independently enabled terminal, Agent and
/// file listeners. Enabling a terminal does not authorize any file access.
pub async fn control_plane_with_transfers(
    data: &Path,
    origin: &str,
    relay: Option<&Path>,
    agents: Option<&Path>,
    files: Option<&Path>,
) -> Result<(Router, Controller), StartupError> {
    control_plane_with_routes(data, origin, relay, agents, files, None).await
}

/// Enable a separate standby authority only with operator-provisioned Agents.
/// A ready standby is a liveness proof and grants no data or SSH access.
pub async fn control_plane_with_routes(
    data: &Path,
    origin: &str,
    relay: Option<&Path>,
    agents: Option<&Path>,
    files: Option<&Path>,
    routes: Option<&Path>,
) -> Result<(Router, Controller), StartupError> {
    control_plane_with_metering(data, origin, relay, agents, files, routes, None).await
}

/// Enable metering for all configured data planes. Once selected, a live
/// authenticated metering channel is required for each business listener.
pub async fn control_plane_with_metering(
    data: &Path,
    origin: &str,
    relay: Option<&Path>,
    agents: Option<&Path>,
    files: Option<&Path>,
    routes: Option<&Path>,
    metering: Option<&Path>,
) -> Result<(Router, Controller), StartupError> {
    control_plane_with_options(
        data,
        origin,
        ControlDirectories {
            relay,
            agents,
            files,
            routes,
            metering,
            ..Default::default()
        },
    )
    .await
}

/// Each configured service reads a distinct operator-controlled private directory.
#[derive(Clone, Copy, Default)]
pub struct ControlDirectories<'a> {
    /// Terminal control.
    pub relay: Option<&'a Path>,
    /// Device enrollment and presence.
    pub agents: Option<&'a Path>,
    /// File control.
    pub files: Option<&'a Path>,
    /// Device standby through an approved Relay.
    pub routes: Option<&'a Path>,
    /// Per-account traffic allocations.
    pub metering: Option<&'a Path>,
    /// Physical node admission for the same Relay across all forwarding roles.
    pub node_budget: Option<&'a Path>,
}

/// Build the account router and its companion controller. Run the controller
/// alongside the HTTP service and terminate both if either fails.
pub async fn control_plane_with_options(
    data: &Path,
    origin: &str,
    dirs: ControlDirectories<'_>,
) -> Result<(Router, Controller), StartupError> {
    let browser = validation::origin(origin).ok_or(StartupError::InvalidOrigin)?;
    open_plane(data, Browser::SameOrigin(browser), dirs).await
}

/// Dedicated HTTPS WebApp and API origins behind a trusted loopback proxy.
/// Only existing accounts can sign in through this router.
pub async fn webapp_control_plane(
    data: &Path,
    dirs: ControlDirectories<'_>,
) -> Result<(Router, Controller), StartupError> {
    open_plane(data, Browser::WebApp, dirs).await
}

async fn open_plane(
    data: &Path,
    browser: Browser,
    dirs: ControlDirectories<'_>,
) -> Result<(Router, Controller), StartupError> {
    let service = Controller::open(data, browser.clone(), dirs).await?;
    Ok((router(browser, service.store())?, service))
}

/// Opt-in enrollment for an isolated same-origin installation. Its adapter
/// verifies platform assertions and delivers codes out-of-band. This router
/// deliberately excludes legacy email-only registration.
pub async fn enrollment_control_plane(
    data: &Path,
    origin: &str,
    dirs: ControlDirectories<'_>,
    socket: &Path,
) -> Result<(Router, Controller), StartupError> {
    verified_plane(data, origin, dirs, socket, None).await
}

/// Verified enrollment plus private inboxes. Both listeners are local and
/// the hosted API remains completely separate from this configuration.
pub async fn mailbox_control_plane(
    data: &Path,
    origin: &str,
    dirs: ControlDirectories<'_>,
    socket: &Path,
    mail_dir: &Path,
) -> Result<(Router, Controller), StartupError> {
    verified_plane(data, origin, dirs, socket, Some(mail_dir)).await
}

async fn verified_plane(
    data: &Path,
    origin: &str,
    dirs: ControlDirectories<'_>,
    socket: &Path,
    mail_dir: Option<&Path>,
) -> Result<(Router, Controller), StartupError> {
    let frontend = validation::origin(origin).ok_or(StartupError::InvalidOrigin)?;
    let parsed = url::Url::parse(origin).map_err(|_| StartupError::InvalidOrigin)?;
    if !matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
        return Err(StartupError::InvalidOrigin);
    }
    let delivery = account::signup::Adapter::open(socket).map_err(|_| StartupError::Storage)?;
    let browser = Browser::SameOrigin(frontend);
    let mut service = Controller::open(data, browser.clone(), dirs).await?;
    let keys = match mail_dir {
        Some(dir) => Some(
            mail::Keys::load(&service.store(), data, dir)
                .await
                .map_err(|_| StartupError::Mail)?,
        ),
        None => None,
    };
    if let (Some(dir), Some(keys)) = (mail_dir, &keys) {
        service.notices = Some(delivery.clone());
        service.mail =
            Some(mail::Service::bind(dir, keys.clone()).map_err(|_| StartupError::Mail)?);
    }
    Ok((
        account_router(browser, service.store(), Some(delivery), keys)?,
        service,
    ))
}

fn router(browser: Browser, db: Store) -> Result<Router, StartupError> {
    account_router(browser, db, None, None)
}

fn account_router(
    browser: Browser,
    db: Store,
    enrollment: Option<account::signup::Adapter>,
    keys: Option<mail::Keys>,
) -> Result<Router, StartupError> {
    let state = State {
        db,
        passwords: Passwords::new().map_err(|_| StartupError::Passwords)?,
    };
    let routes = Router::new()
        .merge(terminal::routes())
        .merge(transfer::routes())
        .merge(agent::routes())
        .route(
            "/api/v1/host-keys/{id}",
            get(host_keys::inspect).put(host_keys::update),
        )
        .route("/api/v1/account/membership", get(membership::overview))
        .route("/api/v1/account/usage", get(membership::usage::history))
        .merge(account::security::routes())
        .route("/api/v1/auth/login", post(account::login))
        .route("/api/v1/auth/me", get(account::me))
        .route("/api/v1/auth/logout", post(account::logout))
        .route(
            "/api/v1/snippets",
            get(inventory::list::<snippets::Snippet>).post(inventory::create::<snippets::Snippet>),
        )
        .route(
            "/api/v1/snippets/{id}",
            get(inventory::get::<snippets::Snippet>)
                .put(inventory::update::<snippets::Snippet>)
                .delete(inventory::delete::<snippets::Snippet>),
        )
        .route(
            "/api/v1/devices",
            get(inventory::list::<inventory::Device>).post(inventory::create::<inventory::Device>),
        )
        .route(
            "/api/v1/devices/{id}",
            get(inventory::get::<inventory::Device>)
                .put(inventory::update::<inventory::Device>)
                .delete(inventory::delete::<inventory::Device>),
        )
        .route(
            "/api/v1/identities",
            get(inventory::list::<inventory::Identity>)
                .post(inventory::create::<inventory::Identity>),
        )
        .route(
            "/api/v1/identities/{id}",
            get(inventory::get::<inventory::Identity>)
                .put(inventory::update::<inventory::Identity>)
                .delete(inventory::delete::<inventory::Identity>),
        );
    let routes = match keys.clone() {
        Some(keys) => routes.merge(mail::routes(keys)),
        None => routes,
    };
    let registration = if enrollment.is_some() {
        "verified"
    } else {
        "local"
    };
    match browser {
        Browser::SameOrigin(_) => Ok(upstream(
            state,
            match enrollment {
                Some(adapter) => routes
                    .merge(account::signup::routes(adapter, keys))
                    .merge(account::names::routes()),
                None => routes.route("/api/v1/auth/register", post(account::register)),
            }
            .merge(networks::routes())
            .route(
                "/api/v1/auth/registration",
                get(move || async move { axum::Json(serde_json::json!({"mode": registration})) }),
            ),
            browser,
        )),
        // Keep registration out of both routing and preflight. The outer
        // middleware can see the per-route Allow header generated by Axum.
        Browser::WebApp => Ok(Router::new()
            .fallback_service(upstream(state, routes, browser))
            .layer(middleware::from_fn(web::preflight))),
    }
}

fn upstream(state: State, routes: Router<State>, browser: Browser) -> Router {
    routes
        .fallback(|| async { error::Error::NotFound })
        .method_not_allowed_fallback(|| async { error::Error::MethodNotAllowed })
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ))
        .layer(middleware::from_fn_with_state(browser, web::gate))
        .with_state(state)
}
