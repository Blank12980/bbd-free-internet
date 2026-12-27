//! Ergonomic Rust SDK for writing BootFI plugins that compile to either portable
//! `wasm32-unknown-unknown` `.wasm` bundles or native compile-time Rust plugins.

pub use bootfi_plugin_api as api;
pub mod guest;
pub mod host;
pub mod macros;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_adapter;

pub use bootfi_plugin_api::*;
pub use guest::GuestPlugin;
#[cfg(not(target_arch = "wasm32"))]
pub use host::with_native_host;
pub use host::{Host, HostStreamSocket, HostUdpSocket};
#[cfg(not(target_arch = "wasm32"))]
pub use native_adapter::NativePluginAdapter;
