use bootfi_model::FailureClass;
use thiserror::Error;

/// Unified error type across BootFI transport adapters mapped to route failure classes.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("socket protection failed: {0}")]
    ProtectFailed(String),
    #[error("network timeout: {0}")]
    Timeout(String),
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("proxy authentication failed: {0}")]
    Auth(String),
    #[error("TLS certificate or hostname verification failed: {0}")]
    TlsCert(String),
    #[error("protocol error from node: {0}")]
    Protocol(String),
    #[error("UDP is unsupported by this route")]
    UdpUnsupported,
    #[error("packet size {size} exceeds route MTU {mtu}")]
    MtuExceeded { size: usize, mtu: u16 },
    #[error("node configuration error: {0}")]
    InvalidConfig(String),
}

impl TransportError {
    /// Maps a transport error to the deterministic `FailureClass` used by `RouteEngine`.
    pub fn failure_class(&self) -> FailureClass {
        match self {
            Self::ProtectFailed(_) => FailureClass::PolicyDenied,
            Self::Timeout(_) | Self::Io(_) => FailureClass::Network,
            Self::Auth(_) => FailureClass::Auth,
            Self::TlsCert(_) => FailureClass::TlsCert,
            Self::Protocol(_) | Self::InvalidConfig(_) => FailureClass::NodeUnavailable,
            Self::UdpUnsupported => FailureClass::UdpUnsupported,
            Self::MtuExceeded { .. } => FailureClass::MtuExceeded,
        }
    }
}
