//! Outbound transport adapters for BootFI (protected sockets, TLS, local compat, proxies, WireGuard, DNS).

pub mod dns;
pub mod error;
pub mod local_compat;
pub mod proxy;
pub mod socket;
pub mod tls;
pub mod wireguard;

pub use dns::*;
pub use error::*;
pub use local_compat::*;
pub use proxy::*;
pub use socket::*;
pub use tls::*;
pub use tokio_rustls::client::TlsStream;
pub use wireguard::*;
