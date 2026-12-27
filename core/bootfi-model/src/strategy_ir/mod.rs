//! Strategy IR v1: compact 5–20 byte bytecode of orthogonal DPI bypass primitives
//! with unified validation, protocol-aware Action Mask, and legacy strategy mapping.

mod types;
mod validate;

pub use types::*;
pub use validate::*;

#[cfg(test)]
mod tests;
