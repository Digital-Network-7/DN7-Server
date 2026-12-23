//! Dedicated, bounded workers for password hashing outside the SQLite owner.
use crate::error::{Error, Result};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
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

fn password_hash(password: &[u8]) -> Result<String> {
    let salt = SaltString::encode_b64(&random::<16>()?).map_err(|_| Error::Unavailable)?;
    Argon2::default()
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
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .map_err(|_| Error::InvalidCredentials)?;
            record.ok_or(Error::InvalidCredentials)
        })
        .await
    }
}
