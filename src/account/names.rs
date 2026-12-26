//! A single address namespace, independent of browser logins and mail delivery.
use super::{Session, security, time};
use crate::{
    State,
    error::{Error, Result},
    web::{Payload, Revision},
};
use axum::{Json, Router, extract::State as App, routing::get};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const HOLD: i64 = 30 * 86_400;
const MAX_REV: i64 = 9_007_199_254_740_991;

pub(crate) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/account/name", get(profile).put(update))
        .route("/api/v1/account/name/dismiss", axum::routing::post(dismiss))
}

pub(super) fn normalize(value: &str) -> Result<String> {
    let name = value.to_ascii_lowercase();
    let bytes = name.as_bytes();
    if !(3..=32).contains(&bytes.len())
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || name.contains("..")
        || !bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
        || matches!(
            name.as_str(),
            "admin"
                | "postmaster"
                | "abuse"
                | "support"
                | "security"
                | "noreply"
                | "root"
                | "dn7"
                | "mailer-daemon"
        )
    {
        return Err(Error::InvalidInput);
    }
    Ok(name)
}

pub(super) fn external(raw: &str) -> Result<String> {
    let address = crate::validation::email(raw)?;
    let domain = address.split_once('@').ok_or(Error::InvalidInput)?.1;
    if domain == "dn7.cn" || domain.ends_with(".dn7.cn") {
        return Err(Error::InvalidInput);
    }
    Ok(address)
}

#[derive(Debug, Serialize, PartialEq)]
struct Protected {
    name: String,
    expires_at: i64,
    can_restore: bool,
}
#[derive(Debug, Serialize, PartialEq)]
struct Profile {
    name: String,
    revision: i64,
    year: i64,
    remaining: u8,
    next_reset_at: i64,
    observed_at: i64,
    suggest_name: bool,
    protected: Option<Protected>,
}

fn calendar(tx: &Transaction<'_>, now: i64) -> Result<(i64, i64)> {
    Ok(tx.query_row(
        "SELECT CAST(strftime('%Y',?1,'unixepoch','+8 hours') AS INTEGER),
       unixepoch(?1,'unixepoch','+8 hours','start of year','+1 year','-8 hours')",
        [now],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

// Never expire a name using client time, or revive it after a clock rollback.
pub(super) fn expire(tx: &Transaction<'_>, now: i64) -> Result<()> {
    time::issue(tx, now)?;
    tx.execute(
        "INSERT INTO address_history(owner_id,revision,action,name,recorded_at)
        SELECT c.owner_id,p.revision,'release',c.name,c.expires_at
        FROM address_claims c JOIN address_profiles p USING(owner_id)
        WHERE c.active=0 AND c.expires_at<=? ORDER BY c.expires_at,c.name",
        [now],
    )?;
    tx.execute(
        "DELETE FROM address_claims WHERE active=0 AND expires_at<=?",
        [now],
    )?;
    Ok(())
}

pub(super) fn available(tx: &Transaction<'_>, name: &str) -> Result<()> {
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM address_claims WHERE name=?1)
      OR EXISTS(SELECT 1 FROM accounts WHERE email=?1||'@dn7.cn')",
        [name],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::EmailTaken);
    }
    Ok(())
}

pub(super) fn register(
    tx: &Transaction<'_>,
    id: &str,
    name: &str,
    mail: &str,
    mini: Option<&[u8]>,
    now: i64,
) -> Result<()> {
    let n = tx.execute(
        "INSERT INTO address_profiles(owner_id,recovery_email,verified_at,mini_subject)
        VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
        params![id, mail, now, mini],
    )?;
    if n != 1 {
        return Err(Error::OperationConflict);
    }
    if mini.is_some() {
        tx.execute("INSERT INTO username_prompts VALUES(?)", [id])?;
    }
    tx.execute(
        "INSERT INTO address_claims VALUES(?,?,1,NULL,0)",
        params![name, id],
    )?;
    tx.execute(
        "INSERT INTO address_history(owner_id,revision,action,name,recorded_at)
         VALUES(?,1,'register',?,?)",
        params![id, name, now],
    )?;
    Ok(())
}

fn read(tx: &Transaction<'_>, owner: &str, now: i64) -> Result<Profile> {
    let (year, next_reset_at) = calendar(tx, now)?;
    let (name, revision, spent) = tx
        .query_row(
            "SELECT c.name,p.revision,p.spent_year
         FROM address_profiles p JOIN address_claims c USING(owner_id)
         JOIN accounts a ON a.id=c.owner_id
         WHERE c.owner_id=? AND c.active=1 AND a.email=c.name||'@dn7.cn'",
            [owner],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let protected = tx
        .query_row(
            "SELECT name,expires_at,restorable FROM address_claims WHERE owner_id=? AND active=0",
            [owner],
            |r| {
                Ok(Protected {
                    name: r.get(0)?,
                    expires_at: r.get(1)?,
                    can_restore: r.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(Profile {
        name,
        revision,
        year,
        remaining: u8::from(spent.is_none_or(|v| v < year)),
        next_reset_at,
        observed_at: now,
        suggest_name: tx
            .prepare("SELECT 1 FROM username_prompts WHERE owner_id=?")?
            .exists([owner])?,
        protected,
    })
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Rename {
        name: String,
        #[serde(default)]
        release: Option<String>,
    },
    Restore {
        name: String,
    },
}

fn apply(
    tx: &Transaction<'_>,
    owner: &str,
    revision: i64,
    action: Change,
    now: i64,
) -> Result<Profile> {
    expire(tx, now)?;
    let prior = read(tx, owner, now)?;
    if prior.revision != revision || revision >= MAX_REV {
        return Err(Error::VersionConflict);
    }
    let (next, restore) = match action {
        Change::Rename { name, release } => {
            if prior.remaining == 0 {
                return Err(Error::RenameSpent);
            }
            let value = normalize(&name)?;
            if value == prior.name {
                return Err(Error::InvalidInput);
            }
            // Confirm the exact protected name, not just a boolean from a stale dialog.
            if prior.protected.as_ref().map(|v| &v.name) != release.as_ref() {
                return Err(Error::ReleaseRequired);
            }
            available(tx, &value)?;
            if let Some(old) = &prior.protected {
                tx.execute(
                    "INSERT INTO address_history(owner_id,revision,action,name,recorded_at)
                     VALUES(?,?,'release',?,?)",
                    params![owner, revision, old.name, now],
                )?;
            }
            (value, false)
        }
        Change::Restore { name } => {
            if !prior
                .protected
                .as_ref()
                .is_some_and(|p| p.name == name && p.can_restore && p.expires_at > now)
            {
                return Err(Error::OperationConflict);
            }
            (name, true)
        }
    };
    tx.execute(
        "DELETE FROM address_claims WHERE owner_id=? AND active=0",
        [owner],
    )?;
    if tx.execute(
        "UPDATE address_claims SET active=0,expires_at=?,restorable=?
        WHERE owner_id=? AND active=1",
        params![
            now.checked_add(HOLD).ok_or(Error::Unavailable)?,
            !restore,
            owner
        ],
    )? != 1
    {
        return Err(Error::Unavailable);
    }
    tx.execute(
        "INSERT INTO address_claims VALUES(?,?,1,NULL,0)",
        params![next, owner],
    )?;
    tx.execute(
        "UPDATE address_profiles SET spent_year=?,revision=revision+1 WHERE owner_id=?",
        params![prior.year, owner],
    )?;
    tx.execute("DELETE FROM username_prompts WHERE owner_id=?", [owner])?;
    // Fence in-flight password checks, including a complete A -> B -> A cycle.
    if tx.execute(
        "UPDATE accounts SET email=?1||'@dn7.cn',login_epoch=login_epoch+1
        WHERE id=?2 AND email=?3||'@dn7.cn' AND login_epoch<?4",
        params![next, owner, prior.name, MAX_REV],
    )? != 1
    {
        return Err(Error::VersionConflict);
    }
    tx.execute(
        "INSERT INTO address_history(owner_id,revision,action,name,recorded_at) VALUES(?,?,?,?,?)",
        params![
            owner,
            revision + 1,
            if restore { "restore" } else { "rename" },
            next,
            now
        ],
    )?;
    read(tx, owner, now)
}

async fn profile(App(state): App<State>, session: Session) -> Result<Json<Profile>> {
    session
        .coordinated(&state, |tx, user, _, now, _| {
            expire(tx, now)?;
            read(tx, &user.id, now).map(Json)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Skip {}

async fn dismiss(
    App(state): App<State>,
    session: Session,
    Revision(version): Revision,
    Payload(_): Payload<Skip>,
) -> Result<Json<Profile>> {
    session
        .coordinated(&state, move |tx, user, _, now, _| {
            expire(tx, now)?;
            if read(tx, &user.id, now)?.revision != version {
                return Err(Error::VersionConflict);
            }
            tx.execute("DELETE FROM username_prompts WHERE owner_id=?", [&user.id])?;
            read(tx, &user.id, now).map(Json)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    current_password: Zeroizing<String>,
    // An omitted field keeps the V1 contract for older clients. An explicit
    // null, malformed or out-of-range value is not an absent precondition.
    #[serde(default, deserialize_with = "expected_year")]
    expected_year: Option<i64>,
    #[serde(deserialize_with = "crate::json::object")]
    change: Change,
}

fn expected_year<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<i64>, D::Error> {
    let year = i64::deserialize(deserializer)?;
    if !(1970..=9999).contains(&year) {
        return Err(serde::de::Error::custom("invalid confirmation year"));
    }
    Ok(Some(year))
}

async fn update(
    App(state): App<State>,
    session: Session,
    Revision(version): Revision,
    Payload(input): Payload<Request>,
) -> Result<Json<Profile>> {
    let proof = security::verify_current(&state, &session, input.current_password).await?;
    session
        .coordinated(&state, move |tx, user, _, now, _| {
            proof.check(tx, &user)?;
            // Compare after password verification using the committing
            // transaction's clock, before any release or allowance change.
            if let Some(year) = input.expected_year
                && calendar(tx, now)?.0 != year
            {
                return Err(Error::NameYearChanged);
            }
            apply(tx, &user.id, version, input.change, now).map(Json)
        })
        .await
}

#[cfg(test)]
mod tests;
