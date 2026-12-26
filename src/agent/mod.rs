//! Independent Agent V1 control plane. The new device receives no SSH
//! capability, historical routing or Relay grant during registration.
mod api;
mod link;
pub(crate) mod monitor;
mod policy;
mod registry;
mod storage;

pub(crate) use api::routes;
pub(crate) use link::run;
pub(crate) use policy::{Policy, Transport, load};
pub(crate) use registry::Registry;
pub(crate) use storage::owns;

use crate::error::{Error, Result};
use std::str::FromStr;
const CAPACITY: usize = 128;

fn fresh<T: FromStr>() -> Result<T> {
    uuid::Uuid::new_v4()
        .to_string()
        .parse()
        .map_err(|_| Error::Unavailable)
}
