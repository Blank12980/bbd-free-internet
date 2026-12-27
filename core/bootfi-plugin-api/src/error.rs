use thiserror::Error;

/// Unified error type shared across plugin API, SDK, host sandbox, and transport bridges.
#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid plugin manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid plugin id: {0}")]
    InvalidId(String),
    #[error("invalid plugin bundle: {0}")]
    InvalidBundle(String),
    #[error("untrusted plugin: {0}")]
    Untrusted(String),
    #[error("invalid plugin signature: {0}")]
    SignatureInvalid(String),
    #[error("capability denied: {0}")]
    CapabilityDenied(String),
    #[error("network scope denied: {0}")]
    ScopeDenied(String),
    #[error("SSRF blocked: {0}")]
    SsrfBlocked(String),
    #[error("plugin compilation failed: {0}")]
    WasmCompile(String),
    #[error("plugin trapped: {0}")]
    WasmTrap(String),
    #[error("plugin ABI mismatch: {0}")]
    AbiMismatch(String),
    #[error("plugin resource limit exceeded: {0}")]
    ResourceLimit(String),
    #[error("plugin call timed out: {0}")]
    Timeout(String),
    #[error("plugin not found: {0}")]
    NotFound(String),
    #[error("plugin I/O error: {0}")]
    Io(String),
    #[error("operation would block")]
    WouldBlock,
    #[error("plugin protocol error: {0}")]
    Protocol(String),
    #[error("unsupported plugin operation: {0}")]
    Unsupported(String),
    #[error("invalid plugin config: {0}")]
    Config(String),
}
