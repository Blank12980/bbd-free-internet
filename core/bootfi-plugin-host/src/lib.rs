//! Host-side runtime for BootFI Rust plugins: Ed25519 signing/verification, capability-restricted
//! `wasmi 0.42.1` sandbox, SSRF/protect(fd) network bridge, and unified `PluginRegistry`.

pub mod crypto;
pub mod net_bridge;
pub mod registry;
pub mod sandbox;

pub use bootfi_plugin_api::*;
pub use crypto::*;
pub use net_bridge::*;
pub use registry::*;
pub use sandbox::*;
