//! Optional, separate operator authority. Only offline provisioning can
//! create an operator. No role can retrieve credentials or terminal data.
mod audit;
mod auth;
mod capacity;
mod membership;
mod operations;

use crate::{
    Controller, StartupError, State,
    error::{Error, Result},
    passwords::Passwords,
    store::Store,
    transport::Files,
    validation,
    web::{API_HOST, Browser},
};
use axum::{
    Router,
    routing::{get, post, put},
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path, str::FromStr};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    origin: String,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(try_from = "String", rename_all = "lowercase")]
enum Role {
    Observer,
    Support,
    Auditor,
    Administrator,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Observer => "observer",
            Self::Support => "support",
            Self::Auditor => "auditor",
            Self::Administrator => "administrator",
        }
    }
}
impl TryFrom<String> for Role {
    type Error = &'static str;
    fn try_from(raw: String) -> std::result::Result<Self, Self::Error> {
        raw.parse().map_err(|_| "invalid operator role")
    }
}

impl FromStr for Role {
    type Err = Error;
    fn from_str(name: &str) -> Result<Self> {
        match name {
            "observer" => Ok(Self::Observer),
            "support" => Ok(Self::Support),
            "auditor" => Ok(Self::Auditor),
            "administrator" => Ok(Self::Administrator),
            _ => Err(Error::InvalidInput),
        }
    }
}

#[derive(Serialize)]
struct Operator {
    id: String,
    username: String,
    role: Role,
    enabled: bool,
    version: i64,
}

impl Operator {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let name: String = row.get(2)?;
        let role = name.parse().map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(Self {
            id: row.get(0)?,
            username: row.get(1)?,
            role,
            enabled: row.get(3)?,
            version: row.get(4)?,
        })
    }
}

fn valid_name(name: &str) -> bool {
    (3..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

fn valid_password(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && !value.chars().any(char::is_control)
        && !value.trim().is_empty()
}

/// Provision one operator while the server is stopped. Callers must obtain
/// the password through an isolated input stream, never command arguments.
pub async fn provision_operator(
    data: &Path,
    username: &str,
    role: &str,
    password: Zeroizing<String>,
) -> std::result::Result<(), StartupError> {
    if !valid_name(username) || !valid_password(&password) {
        return Err(StartupError::Admin);
    }
    let role = role.parse::<Role>().map_err(|_| StartupError::Admin)?;
    let operator_id = Uuid::new_v4().to_string();
    let name = username.to_string();
    let passwords = Passwords::new().map_err(|_| StartupError::Passwords)?;
    let encoded = passwords
        .hash(password)
        .await
        .map_err(|_| StartupError::Passwords)?;
    let db = Store::open(data).map_err(|_| StartupError::Storage)?;
    db.transaction(move |tx, now| {
        tx.execute(
            "INSERT INTO admin_operators(id,username,password_hash,role,created_at)
      VALUES(?,?,?,?,?)",
            params![operator_id, name, encoded, role.name(), now],
        )?;
        audit::Event::new(audit::Action::Provision)
            .subject(&operator_id)
            .change(None, role.name())
            .record(tx, now, None, "ok")
    })
    .await
    .map_err(|_| StartupError::Admin)
}

impl Controller {
    /// Prepare a separately bound, operator-only HTTP upstream. Preserve the
    /// original HTTPS Host and Origin behind the local trusted reverse proxy.
    pub async fn admin_application(
        &self,
        dir: &Path,
    ) -> std::result::Result<(SocketAddr, Router), StartupError> {
        let read = || -> Result<Config> {
            let files = Files::open(dir)?;
            crate::json::read(&files.read("admin.json")?)
        };
        let config = read().map_err(|_| StartupError::Admin)?;
        let origin = validation::origin(&config.origin).ok_or(StartupError::Admin)?;
        let host = |s: &str| {
            url::Url::parse(s)
                .ok()
                .and_then(|u| u.domain().map(str::to_string))
        };
        let admin = host(&config.origin).ok_or(StartupError::Admin)?;
        if !config.listen.ip().is_loopback()
            || !config.origin.starts_with("https://")
            || !validation::host(&admin).is_ok_and(|canonical| canonical == admin)
            || host(self.browser.origin()?).is_some_and(|name| name.trim_end_matches('.') == admin)
            || (matches!(self.browser, Browser::WebApp) && admin == API_HOST)
        {
            return Err(StartupError::Admin);
        }
        let db = self.store();
        let configured = db
            .transaction(|tx, _| {
                Ok(
                    tx.query_row("SELECT EXISTS(SELECT 1 FROM admin_operators WHERE enabled=1 AND role='administrator')", [], |r| {
                        r.get::<_, bool>(0)
                    })?,
                )
            })
            .await
            .map_err(|_| StartupError::Storage)?;
        if !configured {
            return Err(StartupError::Admin);
        }
        let state = State {
            db,
            passwords: Passwords::new().map_err(|_| StartupError::Passwords)?,
        };
        let routes = Router::new()
            .route("/admin/v1/auth/login", post(auth::login))
            .route("/admin/v1/auth/me", get(auth::me))
            .route("/admin/v1/auth/logout", post(auth::logout))
            .route("/admin/v1/overview", get(operations::overview))
            .route(
                "/admin/v1/overview/networks",
                get(operations::network_overview),
            )
            .route(
                "/admin/v1/overview/placements",
                get(operations::placement_overview),
            )
            .route("/admin/v1/node-budget", get(capacity::read))
            .route("/admin/v1/node-budget/snapshot", put(capacity::snapshot))
            .route("/admin/v1/node-budget/mode", put(capacity::mode))
            .route("/admin/v1/accounts", get(operations::accounts))
            .route(
                "/admin/v1/accounts/{id}/state",
                put(operations::account_state),
            )
            .route(
                "/admin/v1/accounts/{id}/membership",
                get(membership::current).put(membership::change),
            )
            .route("/admin/v1/operators", get(operations::operators))
            .route(
                "/admin/v1/operators/{id}/access",
                put(operations::operator_access),
            )
            .route("/admin/v1/audit", get(operations::events));
        Ok((
            config.listen,
            crate::upstream(state, routes, Browser::SameOrigin(origin)),
        ))
    }
}
