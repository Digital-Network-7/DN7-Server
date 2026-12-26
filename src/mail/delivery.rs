//! Resolve once, then deliver using a short-lived grant. The socket peer
//! never selects a UID, revision, plan, or mailbox contents to overwrite.
use super::{Keys, LEASE, MAX_MESSAGE, PART, quota};
use crate::{
    account::time,
    error::{Error, Result},
    validation,
    web::canonical_id,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{self, SHA256};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Resolve {
        delivery_id: String,
        recipient: String,
    },
    Deliver {
        delivery_id: String,
        lease: String,
        #[serde(deserialize_with = "crate::json::object")]
        message: Message,
    },
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Message {
    sender: String,
    subject: String,
    text: Zeroizing<String>,
    #[serde(deserialize_with = "crate::json::objects")]
    attachments: Vec<Attachment>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    filename: String,
    base64: Zeroizing<String>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum Receipt {
    Ready { lease: String, expires_at: i64 },
    Stored,
    Retry,
    Unknown,
    Changed,
    Expired,
    Full,
    Conflict,
    Invalid,
}

struct Owner {
    uid: String,
    revision: i64,
    available: i64,
}
fn destination(tx: &Transaction<'_>, name: &str, now: i64) -> Result<Option<Owner>> {
    let row = tx
        .query_row(
            "SELECT p.owner_id,p.revision,a.plan,m.stored_bytes FROM address_claims c
         JOIN address_profiles p USING(owner_id)
         JOIN accounts a ON a.id=p.owner_id AND a.email=c.name||'@dn7.cn'
         JOIN mailboxes m ON m.owner_id=p.owner_id AND m.address_revision=p.revision
         JOIN recovery_batches b ON b.owner_id=p.owner_id
         WHERE c.name=?1 AND c.active=1 AND a.suspended=0 AND b.confirmed_at<=?2
           AND p.verified_at<=?2 AND m.provisioned_at<=?2",
            params![name, now],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    row.map(|(uid, revision, plan, used)| {
        Ok(Owner {
            uid,
            revision,
            available: quota(&plan)? - used,
        })
    })
    .transpose()
}

fn lease_hash(epoch: Uuid, lease: &str) -> digest::Digest {
    let mut ctx = digest::Context::new(&SHA256);
    ctx.update(epoch.as_bytes());
    ctx.update(lease.as_bytes());
    ctx.finish()
}
pub(super) fn resolve(
    tx: &Transaction<'_>,
    now: i64,
    started: i64,
    epoch: Uuid,
    id: &str,
    recipient: &str,
) -> Result<Receipt> {
    time::issue(tx, now)?;
    crate::membership::observe(tx, now)?;
    let id = canonical_id(id)?;
    let email = validation::email(recipient)?;
    let name = email.strip_suffix("@dn7.cn").ok_or(Error::InvalidInput)?;
    let prior = tx
        .query_row(
            "SELECT owner_id,address_revision,name,content_hash IS NOT NULL
         FROM mail_receipts WHERE delivery_id=?",
            [&id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?;
    if let Some((_, _, ref bound, stored)) = prior {
        if name != bound {
            return Ok(Receipt::Conflict);
        }
        if stored {
            return Ok(Receipt::Stored);
        }
    }
    let Some(owner) = destination(tx, name, now)? else {
        return Ok(if prior.is_some() {
            Receipt::Changed
        } else {
            Receipt::Unknown
        });
    };
    if prior.is_some_and(|(uid, rev, _, _)| uid != owner.uid || rev != owner.revision) {
        return Ok(Receipt::Changed);
    }
    if now < started || now >= started + LEASE {
        return Ok(Receipt::Expired);
    }
    let lease = Uuid::new_v4().to_string();
    let tag = lease_hash(epoch, &lease);
    tx.execute(
        "INSERT INTO mail_receipts(delivery_id,owner_id,address_revision,name,lease_hash,issued_at,expires_at)
         VALUES(?,?,?,?,?,?,?) ON CONFLICT(delivery_id) DO UPDATE SET
         lease_hash=excluded.lease_hash,issued_at=excluded.issued_at,expires_at=excluded.expires_at",
        params![id,owner.uid,owner.revision,name,tag.as_ref(),now,started+LEASE],
    )?;
    if owner.available <= 0 {
        return Ok(Receipt::Full);
    }
    Ok(Receipt::Ready {
        lease,
        expires_at: started + LEASE,
    })
}

pub(super) struct Sealed {
    id: String,
    hash: digest::Digest,
    size: i64,
    sender: String,
    subject: String,
    text: Vec<Vec<u8>>,
    attachments: Vec<(String, i64, Vec<u8>)>,
}

pub(super) fn context(id: &str, part: i64) -> String {
    format!("dn7:mail:text:v1:{id}:{part}")
}

// Browsers also trim a byte-order mark, unlike Rust's Unicode White_Space.
// Validate the original first so controls cannot disappear during trimming.
// Historical delivery hashes continue to bind the unmodified message.
fn mail_label(input: &str, min: usize, max: usize) -> Result<String> {
    let label = validation::label(input, min, max)?;
    Ok(label
        .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .to_owned())
}

// Keep parsing, decoding, hashing and sealing off the SQLite writer.
pub(super) fn prepare(keys: &Keys, id: &str, msg: Message) -> Result<Sealed> {
    let id = canonical_id(id)?;
    let sender = validation::email(&msg.sender)?;
    if msg.attachments.len() > 32
        || msg.subject.len() > 512
        || msg.text.len() > MAX_MESSAGE
        || msg
            .text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
    {
        return Err(Error::InvalidInput);
    }
    let subject = mail_label(&msg.subject, 0, 512)?;
    let raw = Zeroizing::new(serde_json::to_vec(&msg).map_err(|_| Error::InvalidInput)?);
    let hash = digest::digest(&SHA256, &raw);
    drop(raw);
    let mut size = sender.len() + subject.len() + msg.text.len();
    let mut text = Vec::new();
    let mut plain = msg.text.as_str();
    loop {
        let mut n = plain.len().min(PART);
        while !plain.is_char_boundary(n) {
            n -= 1
        }
        text.push(keys.protect_mail(&context(&id, text.len() as i64), &plain.as_bytes()[..n])?);
        plain = &plain[n..];
        if plain.is_empty() {
            break;
        }
    }
    let mut attachments = Vec::with_capacity(msg.attachments.len());
    for (part, item) in msg.attachments.into_iter().enumerate() {
        let filename = mail_label(&item.filename, 1, 180)?;
        if filename.contains(['/', '\\']) || matches!(item.filename.trim(), "." | "..") {
            return Err(Error::InvalidInput);
        }
        let bytes = Zeroizing::new(
            STANDARD
                .decode(item.base64.as_bytes())
                .map_err(|_| Error::InvalidInput)?,
        );
        size += filename.len() + bytes.len();
        if size > MAX_MESSAGE {
            return Err(Error::PayloadTooLarge);
        }
        let aad = format!("dn7:mail:quarantine:v1:{id}:{part}");
        attachments.push((
            filename,
            bytes.len() as i64,
            keys.protect_mail(&aad, &bytes)?,
        ))
    }
    if size > MAX_MESSAGE {
        return Err(Error::PayloadTooLarge);
    }
    Ok(Sealed {
        id,
        hash,
        size: size as i64,
        sender,
        subject,
        text,
        attachments,
    })
}

pub(super) fn deliver(
    tx: &Transaction<'_>,
    now: i64,
    epoch: Uuid,
    lease: &str,
    msg: Sealed,
) -> Result<Receipt> {
    time::issue(tx, now)?;
    crate::membership::observe(tx, now)?;
    canonical_id(lease)?;
    let receipt = tx
        .query_row(
            "SELECT owner_id,address_revision,name,content_hash,
            issued_at<=?2 AND expires_at>?2 AND lease_hash=?3, expires_at
         FROM mail_receipts WHERE delivery_id=?1",
            params![msg.id, now, lease_hash(epoch, lease).as_ref()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((uid, revision, name, stored, valid, expires)) = receipt else {
        return Ok(Receipt::Unknown);
    };
    if let Some(stored) = stored {
        return Ok(if stored == msg.hash.as_ref() {
            Receipt::Stored
        } else {
            Receipt::Conflict
        });
    }
    // A pre-upgrade retry can name an attachment whose original spelling
    // would now collapse to an empty name or dot. It may only acknowledge
    // the exact stored digest above, never create a new item.
    if msg
        .attachments
        .iter()
        .any(|(name, _, _)| matches!(name.as_str(), "" | "." | ".."))
    {
        return Ok(Receipt::Invalid);
    }
    if !valid {
        return Ok(Receipt::Expired);
    }
    let Some(owner) = destination(tx, &name, now)? else {
        return Ok(Receipt::Changed);
    };
    if owner.uid != uid || owner.revision != revision {
        return Ok(Receipt::Changed);
    }
    if msg.size > owner.available {
        return Ok(Receipt::Full);
    }
    let index = format!("{}\n{}", msg.sender, msg.subject.to_lowercase());
    tx.execute(
        "INSERT INTO mail_items(id,owner_id,sender,subject,indexed_text,arrived_at,size,text_blocks,attachment_count)
         VALUES(?,?,?,?,?,?,?,?,?)",
        params![msg.id,uid,msg.sender,msg.subject,index,now,msg.size,msg.text.len(),msg.attachments.len()],
    )?;
    for (part, sealed) in msg.text.into_iter().enumerate() {
        tx.execute(
            "INSERT INTO mail_text VALUES(?,?,?)",
            params![msg.id, part, sealed],
        )?;
    }
    for (part, (name, size, bytes)) in msg.attachments.into_iter().enumerate() {
        tx.execute(
            "INSERT INTO mail_quarantine VALUES(?,?,?,?,?)",
            params![msg.id, part, name, size, bytes],
        )?;
    }
    tx.execute(
        "UPDATE mail_receipts SET content_hash=? WHERE delivery_id=?",
        params![msg.hash.as_ref(), msg.id],
    )?;
    tx.execute(
        "UPDATE mailboxes SET stored_bytes=stored_bytes+? WHERE owner_id=?",
        params![msg.size, uid],
    )?;
    let finish = crate::store::wall()?;
    if finish < now || finish >= expires {
        // Returning an error rolls back the complete message and quota debit.
        return Err(Error::OperationConflict);
    }
    Ok(Receipt::Stored)
}
