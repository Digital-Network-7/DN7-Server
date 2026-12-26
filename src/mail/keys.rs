//! Storage keys for the optional private inbox. Use independent key bytes
//! for factor sealing, recovery tags, and mailbox content.
use crate::{
    error::{Error, Result},
    passwords::random,
    store::Store,
    transport::Files,
};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac,
};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct Keys(Arc<Material>);
struct Material {
    factor: LessSafeKey,
    recovery: hmac::Key,
    content: LessSafeKey,
}
fn cipher(value: &[u8]) -> Result<LessSafeKey> {
    UnboundKey::new(&aead::AES_256_GCM, value)
        .map(LessSafeKey::new)
        .map_err(|_| Error::InvalidInput)
}
impl Keys {
    pub(crate) async fn load(db: &Store, data: &Path, dir: &Path) -> Result<Self> {
        let data = data.canonicalize().map_err(|_| Error::InvalidInput)?;
        if !dir.is_absolute()
            || dir.canonicalize().ok().as_deref() != Some(dir)
            || dir.starts_with(&data)
            || data.starts_with(dir)
        {
            return Err(Error::InvalidInput);
        }
        let files = Files::open(dir)?;
        let bytes = Zeroizing::new(files.read("mail.key")?);
        let keys = Self::from_bytes(&bytes)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &bytes);
        const LABEL: &[u8] = b"DN7 private inbox key verifier v1";
        db.transaction(move |tx, _| {
            let tag = hmac::sign(&key, LABEL);
            tx.execute(
                "INSERT INTO factor_key SELECT 1,? WHERE NOT EXISTS(SELECT 1 FROM account_factors)
                 AND NOT EXISTS(SELECT 1 FROM factor_setup)
                 AND NOT EXISTS(SELECT 1 FROM mail_items) ON CONFLICT DO NOTHING",
                [tag.as_ref()],
            )?;
            let stored: Vec<u8> = tx.query_row(
                "SELECT verifier FROM factor_key WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            hmac::verify(&key, LABEL, &stored).map_err(|_| Error::InvalidInput)
        })
        .await?;
        Ok(keys)
    }
    fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != 96
            || raw
                .as_chunks::<32>()
                .0
                .iter()
                .any(|part| part.iter().all(|v| *v == 0))
            || raw[..32] == raw[32..64]
            || raw[..32] == raw[64..]
            || raw[32..64] == raw[64..]
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self(Arc::new(Material {
            factor: cipher(&raw[..32])?,
            recovery: hmac::Key::new(hmac::HMAC_SHA256, &raw[32..64]),
            content: cipher(&raw[64..])?,
        })))
    }
    #[cfg(test)]
    pub(crate) fn temporary() -> Self {
        Self::from_bytes(&random::<96>().unwrap()).unwrap()
    }
    pub(crate) fn protect_factor(&self, owner: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        seal(&self.0.factor, owner, bytes)
    }
    pub(crate) fn open_factor(&self, owner: &str, bytes: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
        open(&self.0.factor, owner, bytes)
    }
    pub(crate) fn protect_mail(&self, context: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        seal(&self.0.content, context, bytes)
    }
    pub(crate) fn open_mail(&self, context: &str, bytes: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
        open(&self.0.content, context, bytes)
    }
    pub(crate) fn tag(&self, bytes: &[u8]) -> hmac::Tag {
        hmac::sign(&self.0.recovery, bytes)
    }
    pub(crate) fn matches(&self, bytes: &[u8], tag: &[u8]) -> bool {
        hmac::verify(&self.0.recovery, bytes, tag).is_ok()
    }
}

fn seal(key: &LessSafeKey, context: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<12>()?;
    let mut data = Zeroizing::new(bytes.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(context.as_bytes()),
        &mut *data,
    )
    .map_err(|_| Error::Unavailable)?;
    data.extend_from_slice(&nonce);
    Ok(std::mem::take(&mut *data))
}

fn open(key: &LessSafeKey, context: &str, bytes: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(bytes);
    let n = data
        .len()
        .checked_sub(aead::NONCE_LEN)
        .ok_or(Error::Unavailable)?;
    let nonce = Nonce::try_assume_unique_for_key(&data[n..]).map_err(|_| Error::Unavailable)?;
    data.truncate(n);
    let len = key
        .open_in_place(nonce, Aad::from(context.as_bytes()), &mut data)
        .map_err(|_| Error::Unavailable)?
        .len();
    data.truncate(len);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persisted_values_are_bound_to_their_owner_and_purpose() {
        let keys = Keys::temporary();
        let a = keys.protect_factor("alice", &[1u8; 20]).unwrap();
        assert_eq!(a.len(), 48);
        assert_ne!(a, keys.protect_factor("alice", &[1u8; 20]).unwrap());
        assert!(keys.open_factor("eve", a.clone()).is_err());
        assert!(keys.open_mail("alice", a.clone()).is_err());
        assert_eq!(*keys.open_factor("alice", a).unwrap(), [1u8; 20]);
        let mail = keys.protect_mail("alice:msg", b"fixture").unwrap();
        assert_eq!(*keys.open_mail("alice:msg", mail).unwrap(), b"fixture");
    }
}
