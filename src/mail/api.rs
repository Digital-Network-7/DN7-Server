//! Authenticated browser operations. A read always goes through the SQLite
//! owner so it cannot outlive a session, account suspension or batch rotation.
use super::{Keys, MAX_REV, delivery, quota};
use crate::{
    State,
    account::{Session, User, protection, time},
    error::{Error, Result},
    validation,
    web::{Id, Payload, Revision, canonical_id},
};
use axum::{
    Extension, Json, Router,
    extract::State as App,
    routing::{get, post},
};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

const PAGE: usize = 25;
const COLUMNS: &str =
    "id,sender,subject,arrived_at,size,attachment_count,is_read,starred,folder,revision";

pub(super) fn routes() -> Router<State> {
    Router::new()
        .route("/api/v1/mail", get(overview))
        .route("/api/v1/mail/search", post(search))
        .route("/api/v1/mail/messages/{id}", get(detail).put(change))
        .route("/api/v1/mail/messages/{id}/text", post(more))
}

pub(super) fn permit(tx: &Transaction<'_>, uid: &str, hash: &[u8], now: i64) -> Result<i64> {
    time::issue(tx, now)?;
    protection::unlocked_until(tx, uid, hash, now)?.ok_or(Error::InboxLocked)
}
async fn access<T, F>(state: &State, session: &Session, f: F) -> Result<Json<T>>
where
    T: Send + 'static,
    F: FnOnce(&Transaction<'_>, User, i64) -> Result<T> + Send + 'static,
{
    let started = Instant::now();
    session
        .coordinated(state, move |tx, user, hash, now, _| {
            let until = permit(tx, &user.id, hash.as_ref(), now)?;
            let deadline = Duration::from_secs((until - now).min(super::LEASE) as u64);
            if started.elapsed() >= deadline {
                return Err(Error::InboxLocked);
            }
            let response = f(tx, user, now)?;
            let finish = crate::store::wall()?;
            if finish < now || finish >= until || started.elapsed() >= deadline {
                return Err(Error::InboxLocked);
            }
            Ok(Json(response))
        })
        .await
}

#[derive(Serialize)]
struct Overview {
    state: &'static str,
    address: String,
    address_revision: i64,
    used_bytes: i64,
    quota_bytes: i64,
    unread: i64,
    observed_at: i64,
    unlocked_until: i64,
}
async fn overview(App(state): App<State>, session: Session) -> Result<Json<Overview>> {
    let hash = session.digest();
    access(&state, &session, move |tx, user, now| {
        let (revision, matched, used) = tx.query_row(
            "SELECT p.revision,ifnull(m.address_revision=p.revision,0),ifnull(m.stored_bytes,0)
             FROM address_profiles p LEFT JOIN mailboxes m USING(owner_id)
             WHERE p.owner_id=?",
            [&user.id],
            |r| Ok((r.get(0)?, r.get::<_, bool>(1)?, r.get(2)?)),
        )?;
        let unread = tx.query_row(
            "SELECT count(*) FROM mail_items
            WHERE owner_id=? AND folder='inbox' AND is_read=0",
            [&user.id],
            |r| r.get(0),
        )?;
        let unlocked_until = permit(tx, &user.id, hash.as_ref(), now)?;
        Ok(Overview {
            state: if matched { "active" } else { "provisioning" },
            address: user.email,
            address_revision: revision,
            used_bytes: used,
            quota_bytes: quota(&user.plan)?,
            unread,
            observed_at: now,
            unlocked_until,
        })
    })
    .await
}

#[derive(Serialize)]
struct Summary {
    id: String,
    sender: String,
    subject: String,
    arrived_at: i64,
    size: i64,
    attachment_count: u8,
    read: bool,
    starred: bool,
    folder: String,
    revision: i64,
}
fn row(r: &Row<'_>) -> rusqlite::Result<Summary> {
    Ok(Summary {
        id: r.get(0)?,
        sender: r.get(1)?,
        subject: r.get(2)?,
        arrived_at: r.get(3)?,
        size: r.get(4)?,
        attachment_count: r.get(5)?,
        read: r.get(6)?,
        starred: r.get(7)?,
        folder: r.get(8)?,
        revision: r.get(9)?,
    })
}
fn item(tx: &Transaction<'_>, owner: &str, id: &str) -> Result<Summary> {
    tx.query_row(
        &format!(
            "SELECT {COLUMNS} FROM mail_items WHERE id=? AND owner_id=? AND folder!='removed'"
        ),
        params![id, owner],
        row,
    )
    .optional()?
    .ok_or(Error::NotFound)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    folder: String,
    #[serde(default)]
    query: String,
    since: Option<i64>,
    until: Option<i64>,
    after: Option<String>,
}
#[derive(Serialize)]
struct Page {
    items: Vec<Summary>,
    next_cursor: Option<String>,
}

async fn search(
    App(state): App<State>,
    session: Session,
    Payload(input): Payload<Search>,
) -> Result<Json<Page>> {
    // A subject and a substring can put Greek sigma at different word
    // boundaries. Preserve the stored lower-case index (including old mail)
    // and select the extra normalization only for queries that need it.
    let query = validation::label(&input.query, 0, 150)?
        .to_lowercase()
        .replace('ς', "σ");
    let indexed = if query.contains('σ') {
        "replace(indexed_text,'ς','σ')"
    } else {
        "indexed_text"
    };
    let start = input.since.unwrap_or(0);
    let end = input.until.unwrap_or(253402300800);
    if start < 0
        || start >= end
        || end > 253402300800
        || !matches!(
            input.folder.as_str(),
            "inbox" | "archive" | "spam" | "trash" | "starred" | "unread" | "all"
        )
    {
        return Err(Error::InvalidInput);
    }
    let after = input.after.as_deref().map(canonical_id).transpose()?;
    access(&state, &session, move |tx, user, _| {
        let cursor = match after {
            Some(id) => tx
                .query_row(
                    "SELECT serial FROM mail_items WHERE owner_id=? AND id=?",
                    params![user.id, id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::NotFound)?,
            None => i64::MAX,
        };
        let sql = format!(
            "SELECT {COLUMNS} FROM mail_items WHERE owner_id=?1 AND serial<?2
             AND arrived_at>=?3 AND arrived_at<?4
             AND (folder=?5 OR (folder IN ('inbox','archive') AND
                  (?5='all' OR (?5='starred' AND starred=1) OR (?5='unread' AND is_read=0))))
             AND (?6='' OR instr({indexed},?6)>0) ORDER BY serial DESC LIMIT ?7"
        );
        let mut statement = tx.prepare_cached(&sql)?;
        let mut items = statement
            .query_map(
                params![user.id, cursor, start, end, input.folder, query, PAGE + 1],
                row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let next_cursor = if items.len() > PAGE {
            items.pop();
            items.last().map(|r| r.id.clone())
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    })
    .await
}

#[derive(Serialize)]
struct Attachment {
    filename: String,
    size: i64,
    state: &'static str,
}
#[derive(Serialize)]
struct Detail {
    message: Summary,
    attachments: Vec<Attachment>,
    text: String,
    parts: u16,
}
fn block(tx: &Transaction<'_>, keys: &Keys, id: &str, part: i64) -> Result<String> {
    let data = tx
        .query_row(
            "SELECT sealed FROM mail_text WHERE message_id=? AND part=?",
            params![id, part],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let opened = keys.open_mail(&delivery::context(id, part), data)?;
    Ok(std::str::from_utf8(&opened)
        .map_err(|_| Error::Unavailable)?
        .to_owned())
}
async fn detail(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    Extension(keys): Extension<Keys>,
) -> Result<Json<Detail>> {
    access(&state, &session, move |tx, user, _| {
        let message = item(tx, &user.id, &id)?;
        let parts = tx.query_row(
            "SELECT text_blocks FROM mail_items WHERE id=? AND owner_id=?",
            params![id, user.id],
            |r| r.get(0),
        )?;
        let text = block(tx, &keys, &id, 0)?;
        let mut lookup = tx.prepare_cached(
            "SELECT filename,size FROM mail_quarantine WHERE message_id=? ORDER BY part",
        )?;
        let attachments = lookup
            .query_map([id], |r| {
                Ok(Attachment {
                    filename: r.get(0)?,
                    size: r.get(1)?,
                    state: "quarantined",
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if attachments.len() != usize::from(message.attachment_count) {
            return Err(Error::Unavailable);
        }
        Ok(Detail {
            message,
            attachments,
            text,
            parts,
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Next {
    part: u16,
    revision: i64,
}
#[derive(Serialize)]
struct BodyPart {
    part: u16,
    text: String,
}
async fn more(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    Extension(keys): Extension<Keys>,
    Payload(input): Payload<Next>,
) -> Result<Json<BodyPart>> {
    if input.part == 0 || input.part >= 256 {
        return Err(Error::InvalidInput);
    }
    access(&state, &session, move |tx, user, _| {
        let message = item(tx, &user.id, &id)?;
        if message.revision != input.revision {
            return Err(Error::VersionConflict);
        }
        Ok(BodyPart {
            part: input.part,
            text: block(tx, &keys, &id, input.part.into())?,
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Read { value: bool },
    Star { value: bool },
    Inbox {},
    Archive {},
    Spam {},
    Trash {},
    Restore {},
}
async fn change(
    App(state): App<State>,
    session: Session,
    Id(id): Id,
    Revision(version): Revision,
    Payload(action): Payload<Change>,
) -> Result<Json<Summary>> {
    access(&state, &session, move |tx, user, _| {
        let message = item(tx, &user.id, &id)?;
        if message.revision != version || version >= MAX_REV {
            return Err(Error::VersionConflict);
        }
        let folder = message.folder.as_str();
        let mut prior: Option<String> = tx.query_row(
            "SELECT prior_folder FROM mail_items WHERE id=? AND owner_id=?",
            params![id, user.id],
            |r| r.get(0),
        )?;
        let mut next = folder.to_owned();
        let mut read = message.read;
        let mut starred = message.starred;
        match action {
            Change::Read { value } => read = value,
            Change::Star { value } => starred = value,
            Change::Trash {} if folder != "trash" => {
                prior = Some(folder.to_owned());
                next = "trash".into()
            }
            Change::Restore {} if folder == "trash" => {
                next = prior.take().ok_or(Error::Unavailable)?
            }
            Change::Inbox {} if folder != "trash" => next = "inbox".into(),
            Change::Archive {} if folder != "trash" => next = "archive".into(),
            Change::Spam {} if folder != "trash" => next = "spam".into(),
            _ => return Err(Error::OperationConflict),
        }
        if (next.as_str(), read, starred) == (folder, message.read, message.starred) {
            return Ok(message);
        }
        if tx.execute(
            "UPDATE mail_items SET folder=?,prior_folder=?,is_read=?,starred=?,revision=revision+1
            WHERE id=? AND owner_id=? AND revision=?",
            params![next, prior, read, starred, id, user.id, version],
        )? != 1
        {
            return Err(Error::VersionConflict);
        }
        item(tx, &user.id, &id)
    })
    .await
}
