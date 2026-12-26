//! Optional authenticated standby only. Agent presence, target credentials,
//! terminal authority and file authority remain independent.
mod grant;
mod journal;
mod link;
mod placement;
mod policy;
mod registry;

pub(crate) use link::{guarded, run, send};
pub(crate) use policy::{Transport, load};
pub(crate) use registry::{Registry, Reply};

#[cfg(test)]
fn fixture() -> dn7_protocol::route::v1::Route {
    use dn7_protocol::{
        agent::v1::{Binding, Control},
        route::v1::Route,
        types::SequenceNumber,
    };
    fn id<T: std::str::FromStr>() -> T {
        uuid::Uuid::new_v4().to_string().parse().ok().unwrap()
    }
    Route {
        control: Control {
            binding: Binding {
                device_id: id(),
                agent_id: id(),
            },
            boot_id: id(),
            control_id: id(),
        },
        route_id: id(),
        route_epoch: SequenceNumber::new(1),
        relay_id: id(),
        instance_id: id(),
        relay_control_id: id(),
        peer_id: id(),
    }
}
