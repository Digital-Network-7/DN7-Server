//! Independent file tasks. Credentials and file contents never traverse the
//! browser API. Only the selected, certificate-pinned process can redeem.
mod api;
mod journal;
mod link;
mod policy;
mod registry;
mod task;

pub(crate) use api::routes;
pub(crate) use link::run;
pub(crate) use policy::{Transport, load};
pub(crate) use registry::Registry;

const CAPACITY: usize = 128;
