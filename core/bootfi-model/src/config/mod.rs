mod dns_secrets;
mod domain;
mod node;
mod profile;
mod relays;
mod transports;

pub use dns_secrets::*;
pub use domain::*;
pub(crate) use node::dc_ip_map_serde;
pub use node::*;
pub use profile::*;
pub use relays::*;
pub use transports::*;

/// Current portable profile schema version supported by this build.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Unique identifier for a configured outbound node/path.
pub type NodeId = String;

/// Reference key into `SecretBundle`, keeping secrets out of exported profile JSON.
pub type SecretRef = String;

pub(super) fn default_true() -> bool {
    true
}
