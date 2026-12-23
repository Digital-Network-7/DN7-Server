//! Owner-scoped inventory. Both record types share the same pagination,
//! concurrency and ownership checks. Each type defines its own SQL and rules.

use crate::{
    State,
    account::Session,
    error::{Error, Result},
    validation::{host, label},
    web::{After, Id, Payload, Revision, canonical_id},
};
use axum::{
    Json,
    extract::State as App,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const PAGE_SIZE: usize = 100;

#[derive(Serialize)]
struct Page<T> {
    items: Vec<Record<T>>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct Record<T> {
    id: String,
    version: i64,
    #[serde(flatten)]
    data: T,
}

impl<T: Serialize> Record<T> {
    fn response(self, status: StatusCode) -> Response {
        let etag = format!("\"{}\"", self.version);
        (status, [(header::ETAG, etag)], Json(self)).into_response()
    }
}

pub(crate) trait Entry: Sized + Serialize + Send + 'static {
    const CHECK_HOST_KEYS: bool = false;
    // Only compile-time SQL prefixes enter the query builder, never user data.
    const SELECT: &'static str;
    const DELETE: &'static str;
    fn decode(row: &Row<'_>) -> rusqlite::Result<Self>;
    fn normalize(self) -> Result<Self>;
    fn write(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        id: &str,
        version: Option<i64>,
    ) -> Result<()>;
    fn before_delete(_tx: &Transaction<'_>, _owner: &str, _id: &str) -> Result<()> {
        Ok(())
    }
}

fn decode<T: Entry>(row: &Row<'_>) -> rusqlite::Result<Record<T>> {
    Ok(Record {
        id: row.get("id")?,
        version: row.get("version")?,
        data: T::decode(row)?,
    })
}

fn lookup<T: Entry>(tx: &Transaction<'_>, owner: &str, id: &str) -> Result<Record<T>> {
    let sql = format!("{} WHERE owner_id = ? AND id = ?", T::SELECT);
    tx.query_row(&sql, params![owner, id], decode::<T>)
        .optional()?
        .ok_or(Error::NotFound)
}

pub(crate) async fn list<T: Entry>(
    App(state): App<State>,
    session: Session,
    After(cursor): After,
) -> Result<Response> {
    let page = session
        .access(&state, move |tx, user| {
            let sql = format!(
                "{} WHERE owner_id = ? AND id > ? ORDER BY id LIMIT ?",
                T::SELECT
            );
            let mut stmt = tx.prepare_cached(&sql)?;
            let mut items = stmt
                .query_map(params![user.id, cursor, PAGE_SIZE + 1], decode::<T>)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let next_cursor = if items.len() > PAGE_SIZE {
                items.truncate(PAGE_SIZE);
                items.last().map(|record| record.id.clone())
            } else {
                None
            };
            Ok(Page { items, next_cursor })
        })
        .await?;
    Ok(Json(page).into_response())
}

pub(crate) async fn get<T: Entry>(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
) -> Result<Response> {
    let record = session
        .access(&state, move |tx, user| lookup::<T>(tx, &user.id, &id))
        .await?;
    Ok(record.response(StatusCode::OK))
}

pub(crate) async fn create<T: Entry>(
    App(state): App<State>,
    session: Session,
    Payload(input): Payload<T>,
) -> Result<Response> {
    let data = input.normalize()?;
    let id = Uuid::new_v4().to_string();
    let record = session
        .coordinated(&state, move |tx, user, _, _, registry| {
            data.write(tx, &user.id, &id, None)?;
            if T::CHECK_HOST_KEYS {
                crate::host_keys::asset_written(tx, registry, &user.id, &id)?;
            }
            lookup::<T>(tx, &user.id, &id)
        })
        .await?;
    Ok(record.response(StatusCode::CREATED))
}

pub(crate) async fn update<T: Entry>(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    Revision(version): Revision,
    Payload(input): Payload<T>,
) -> Result<Response> {
    let data = input.normalize()?;
    let record = session
        .coordinated(&state, move |tx, user, _, _, registry| {
            if lookup::<T>(tx, &user.id, &id)?.version != version {
                return Err(Error::VersionConflict);
            }
            data.write(tx, &user.id, &id, Some(version))?;
            if T::CHECK_HOST_KEYS {
                crate::host_keys::asset_written(tx, registry, &user.id, &id)?;
            }
            lookup::<T>(tx, &user.id, &id)
        })
        .await?;
    Ok(record.response(StatusCode::OK))
}

pub(crate) async fn delete<T: Entry>(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    Revision(version): Revision,
) -> Result<StatusCode> {
    session
        .access(&state, move |tx, user| {
            if lookup::<T>(tx, &user.id, &id)?.version != version {
                return Err(Error::VersionConflict);
            }
            T::before_delete(tx, &user.id, &id)?;
            if tx.execute(T::DELETE, params![user.id, id, version])? != 1 {
                return Err(Error::VersionConflict);
            }
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Identity {
    name: String,
    username: String,
    kind: String,
}

impl Entry for Identity {
    const CHECK_HOST_KEYS: bool = true;
    const SELECT: &'static str = "SELECT id, version, name, username, kind FROM identities";
    const DELETE: &'static str = "DELETE FROM identities WHERE owner_id=? AND id=? AND version=?";

    fn decode(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            name: row.get("name")?,
            username: row.get("username")?,
            kind: row.get("kind")?,
        })
    }

    fn normalize(mut self) -> Result<Self> {
        self.name = label(&self.name, 1, 80)?;
        if self.username.chars().any(char::is_whitespace)
            || !matches!(self.kind.as_str(), "password" | "private_key")
        {
            return Err(Error::InvalidInput);
        }
        self.username = label(&self.username, 1, 64)?;
        Ok(self)
    }

    fn write(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        id: &str,
        version: Option<i64>,
    ) -> Result<()> {
        if let Some(old) = version {
            if tx.execute(
                "UPDATE identities SET name=?,username=?,kind=?,version=version+1
                 WHERE owner_id=? AND id=? AND version=?",
                params![self.name, self.username, self.kind, owner, id, old],
            )? != 1
            {
                return Err(Error::VersionConflict);
            }
        } else {
            tx.execute(
                "INSERT INTO identities (owner_id,id,name,username,kind) VALUES (?,?,?,?,?)",
                params![owner, id, self.name, self.username, self.kind],
            )?;
        }
        Ok(())
    }

    fn before_delete(tx: &Transaction<'_>, owner: &str, id: &str) -> Result<()> {
        let used: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE owner_id=? AND identity_id=?)",
            params![owner, id],
            |row| row.get(0),
        )?;
        if used {
            Err(Error::IdentityInUse)
        } else {
            Ok(())
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Device {
    name: String,
    host: String,
    port: u16,
    group: String,
    tags: Vec<String>,
    identity_id: Option<String>,
}

impl Entry for Device {
    const CHECK_HOST_KEYS: bool = true;
    const SELECT: &'static str =
        "SELECT id, version, name, host, port, group_name, tags_json, identity_id FROM devices";
    const DELETE: &'static str = "DELETE FROM devices WHERE owner_id=? AND id=? AND version=?";

    fn decode(row: &Row<'_>) -> rusqlite::Result<Self> {
        let json: String = row.get("tags_json")?;
        let tags = serde_json::from_str(&json).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
        })?;
        Ok(Self {
            name: row.get("name")?,
            host: row.get("host")?,
            port: row.get("port")?,
            group: row.get("group_name")?,
            tags,
            identity_id: row.get("identity_id")?,
        })
    }

    fn normalize(mut self) -> Result<Self> {
        self.name = label(&self.name, 1, 80)?;
        self.host = host(&self.host)?;
        self.group = label(&self.group, 0, 64)?;
        if self.port == 0 || self.tags.len() > 16 {
            return Err(Error::InvalidInput);
        }
        let mut distinct = Vec::with_capacity(self.tags.len());
        for tag in self.tags {
            let cleaned = label(&tag, 1, 32)?;
            if !distinct.contains(&cleaned) {
                distinct.push(cleaned);
            }
        }
        self.tags = distinct;
        if let Some(id) = &self.identity_id {
            canonical_id(id)?;
        }
        Ok(self)
    }

    fn write(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        id: &str,
        version: Option<i64>,
    ) -> Result<()> {
        if let Some(identity) = &self.identity_id {
            let valid: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM identities WHERE owner_id=? AND id=?)",
                params![owner, identity],
                |row| row.get(0),
            )?;
            if !valid {
                return Err(Error::InvalidIdentity);
            }
        }
        let tags = serde_json::to_string(&self.tags).map_err(|_| Error::Unavailable)?;
        if let Some(old) = version {
            if tx.execute(
                "UPDATE devices SET name=?,host=?,port=?,group_name=?,tags_json=?,identity_id=?,version=version+1
                 WHERE owner_id=? AND id=? AND version=?",
                params![self.name,self.host,self.port,self.group,tags,self.identity_id,owner,id,old]
            )? != 1 {
                return Err(Error::VersionConflict);
            }
        } else {
            tx.execute(
                "INSERT INTO devices (owner_id,id,name,host,port,group_name,tags_json,identity_id)
                 VALUES (?,?,?,?,?,?,?,?)",
                params![
                    owner,
                    id,
                    self.name,
                    self.host,
                    self.port,
                    self.group,
                    tags,
                    self.identity_id
                ],
            )?;
        }
        Ok(())
    }
}
