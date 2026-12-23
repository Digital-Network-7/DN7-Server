//! Independent metering control plane. Only authenticated Relay connections
//! can reach the ledger. The browser reads account-wide totals only.
mod ledger;
mod link;
mod policy;
mod registry;
pub(crate) use ledger::{recover, snapshot};
pub(crate) use link::run;
pub(crate) use policy::{Transport, load};
pub(crate) use registry::clock_trusted;
pub(crate) use registry::{Access, Proof, Registry};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    Terminal,
    Files,
}

pub(crate) type Profile<'a> = (
    dn7_protocol::types::RelayId,
    &'a str,
    Vec<&'a crate::assignment::Binding>,
);
