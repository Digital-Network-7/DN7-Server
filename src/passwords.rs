//! Dedicated, bounded workers for password hashing outside the SQLite owner.
use crate::error::{Error, Result};
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::{ParamsString, SaltString},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::Arc;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}

const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;

fn password_hasher() -> Result<Argon2<'static>> {
    let params = Params::new(19 * 1024, 2, 1, Some(HASH_BYTES)).map_err(|_| Error::Unavailable)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn password_hash(password: &[u8]) -> Result<String> {
    let salt = SaltString::encode_b64(&random::<SALT_BYTES>()?).map_err(|_| Error::Unavailable)?;
    password_hasher()?
        .hash_password(password, &salt)
        .map(|phc| phc.to_string())
        .map_err(|_| Error::Unavailable)
}

#[derive(Clone)]
pub(crate) struct Passwords {
    slots: Arc<Semaphore>,
    dummy: Arc<String>,
}

impl Passwords {
    pub(crate) fn new() -> Result<Self> {
        Ok(Self {
            slots: Arc::new(Semaphore::new(2)),
            dummy: Arc::new(password_hash(&random::<32>()?)?),
        })
    }

    async fn compute<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::RateLimited)?;
        tokio::task::spawn_blocking(move || {
            // A cancelled HTTP request cannot release the slot while the hash runs.
            let _slot = permit;
            work()
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}

impl Passwords {
    pub(crate) async fn hash(&self, password: Zeroizing<String>) -> Result<String> {
        self.compute(move || password_hash(password.as_bytes()))
            .await
    }

    pub(crate) async fn verify<T: Send + 'static>(
        &self,
        password: Zeroizing<String>,
        record: Option<(T, String)>,
    ) -> Result<(T, String)> {
        let dummy = self.dummy.clone();
        self.compute(move || {
            let encoded = record
                .as_ref()
                .map_or(dummy.as_str(), |(_, phc)| phc.as_str());
            let hash = PasswordHash::new(encoded).map_err(|_| Error::Unavailable)?;
            // The verifier reads costs from the PHC, overriding the instance.
            // All previous DN7 releases wrote this same Argon2 0.5.3 profile.
            let hasher = password_hasher()?;
            let params = ParamsString::try_from(hasher.params()).map_err(|_| Error::Unavailable)?;
            let salt = hash.salt.ok_or(Error::Unavailable)?;
            let mut salt_bytes = [0; SALT_BYTES];
            let decoded = salt
                .decode_b64(&mut salt_bytes)
                .map_err(|_| Error::Unavailable)?;
            if hash.algorithm.as_str() != "argon2id"
                || hash.version != Some(19)
                || hash.params != params
                || hash.hash.as_ref().map(|output| output.len()) != Some(HASH_BYTES)
                || decoded.len() != SALT_BYTES
            {
                return Err(Error::Unavailable);
            }
            hasher
                .verify_password(password.as_bytes(), &hash)
                .map_err(|_| Error::InvalidCredentials)?;
            record.ok_or(Error::InvalidCredentials)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn previous_hash_verifies_original_bytes() {
        let password = " é旧密碼 ";
        // Generated with the previous implementation and salt b"0123456789abcdef".
        let phc = concat!(
            "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$",
            "qwl3Mqx1Q2+otmq8PgmtyrgbPMmOU+LMNmRdKi9yGMw"
        )
        .to_owned();
        let workers = Passwords::new().unwrap();
        let record = (42, phc);
        assert_eq!(
            workers
                .verify(Zeroizing::new(password.to_owned()), Some(record.clone()))
                .await,
            Ok(record.clone())
        );
        assert_eq!(
            workers
                .verify(Zeroizing::new(password.trim().to_owned()), Some(record))
                .await,
            Err(Error::InvalidCredentials)
        );
    }

    #[tokio::test]
    async fn only_the_pinned_phc_profile_is_admitted() {
        let workers = Passwords::new().unwrap();
        let password = Zeroizing::new("test".to_owned());
        let phc = workers.hash(password.clone()).await.unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_ne!(workers.hash(password.clone()).await.unwrap(), phc);
        for (from, to) in [
            ("argon2id", "argon2i"),
            ("v=19", "v=16"),
            ("m=19456", "m=19457"),
            ("m=19456", "m=8192"),
            ("t=2", "t=3"),
            ("p=1", "p=2"),
        ] {
            let record = (42, phc.replacen(from, to, 1));
            assert_eq!(
                workers.verify(password.clone(), Some(record)).await,
                Err(Error::Unavailable)
            );
        }
    }
}
