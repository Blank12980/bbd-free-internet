mod caches;
mod dns_plan;
mod dns_proxy;
mod dns_proxy_transport;
mod dns_resolve_direct;
mod dns_resolve_node;
mod external_dial;
mod health_and_policy;
mod loop_commands;
mod loop_runner;
mod pumps;
pub mod site_tracker;
mod state;
mod tcp_compat_auto;
mod tcp_compat_explicit;
mod tcp_compat_flow;
mod tcp_compat_race;
mod tcp_compat_tg_wa;
mod tcp_domain;
mod tcp_domain_exec;
mod tcp_upstream;
mod tcp_upstream_dial;
mod tun_dispatch;
mod types;
mod udp_nat;
mod udp_nat_core;
mod udp_nat_tunnels;
mod wg_tunnel;

pub use site_tracker::{
    extract_root_domain, sanitize_trackable_domain, SiteActivityTracker, SiteVisitRecord,
};
pub use types::{
    BootfiSession, BootfiSessionConfig, BootfiSessionHandle, EventSink, NoopEventSink,
    OwnerResolver,
};

#[cfg(test)]
mod tests;
