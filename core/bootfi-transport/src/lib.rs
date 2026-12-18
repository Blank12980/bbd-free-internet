//! Outbound transport adapters for BootFI (protected sockets, TLS, local compat, proxies, WireGuard, DNS).

pub mod cloudflare_edge;
pub mod diag_l7;
pub mod diagnostics;
pub mod dns;
pub mod error;
mod gateway;
pub mod google_gfe;
pub mod local_compat;
pub mod masque;
pub mod proxy;
mod quic_probe;
pub mod service_role;
pub mod socket;
pub mod telegram_ws;
pub mod tls;
mod varint;
pub mod whatsapp_vip;
pub mod wireguard;
pub mod wss_relay;

pub use cloudflare_edge::*;
pub use diag_l7::*;
pub use diagnostics::*;
pub use dns::*;
pub use error::*;
pub use google_gfe::*;
pub use local_compat::*;
pub use proxy::*;
pub use socket::*;
pub use telegram_ws::*;
pub use tls::*;
pub use tokio_rustls::client::TlsStream;
pub use whatsapp_vip::*;
pub use wireguard::*;
pub use wss_relay::*;
