//! HTTP and mTLS interfaces share one serialized owner. Live assignments are
//! intentionally process scoped. Session results live in the SQLite journal.
mod api;
mod intent;
mod link;
mod policy;
mod registry;

pub(crate) use api::routes;
pub(crate) use link::run;
pub(crate) use policy::Transport;
pub(crate) use registry::Registry;

const CAPACITY: usize = 128;

pub(crate) fn load(
    path: &std::path::Path,
    origin: &str,
    keys: &mut crate::transport::Keys,
) -> crate::error::Result<(Registry, Transport)> {
    let (policy, transport, validity) = policy::load(path, origin, keys)?;
    Ok((Registry::new(Some((policy, validity)))?, transport))
}
