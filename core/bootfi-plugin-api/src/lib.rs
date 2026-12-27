//! Pure-Rust plugin API, ABI v1 constants, manifest/capability types, and unified traits
//! shared by the BootFI core host, `bootfi-plugin-sdk`, native compile-time plugins, and WASM plugins.

pub mod abi;
pub mod error;
pub mod hooks;
pub mod manifest;
pub mod traits;

pub use abi::*;
pub use error::*;
pub use hooks::*;
pub use manifest::*;
pub use traits::*;
