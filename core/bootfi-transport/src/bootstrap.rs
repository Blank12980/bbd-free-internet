//! Multi-channel signed bootstrap cascade fallback.
//!
//! Used when direct `arti-client` embedding is omitted (keeping BootFI's core pure-Rust and
//! free of OpenSSL/SQLite C dependencies across all 3 Android NDK ABIs).
//! Order: `DohWithDesync` -> `CfEdge` -> `WebTunnel` -> `DnsTunnel` -> `LocalOrbotSocks5` -> `UnifiedPushCache`.

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

/// Ordered bootstrap acquisition channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapChannel {
    DohWithDesync,
    CfEdge,
    WebTunnel,
    DnsTunnel,
    LocalOrbotSocks5,
    UnifiedPushCache,
}

/// Canonical bootstrap fallback cascade order.
pub const DEFAULT_BOOTSTRAP_CASCADE: &[BootstrapChannel] = &[
    BootstrapChannel::DohWithDesync,
    BootstrapChannel::CfEdge,
    BootstrapChannel::WebTunnel,
    BootstrapChannel::DnsTunnel,
    BootstrapChannel::LocalOrbotSocks5,
    BootstrapChannel::UnifiedPushCache,
];

/// Verifies a detached 64-byte Ed25519 signature (128 hex chars) over `payload` against a pinned
/// 32-byte Ed25519 public key (64 hex chars) using `ring`.
pub fn verify_ed25519_bootstrap(payload: &[u8], signature_hex: &str, pubkey_hex: &str) -> bool {
    if payload.is_empty() || payload.len() > 65_536 {
        return false;
    }
    let Ok(sig) = hex::decode(signature_hex.trim()) else {
        return false;
    };
    let Ok(pk) = hex::decode(pubkey_hex.trim()) else {
        return false;
    };
    if sig.len() != 64 || pk.len() != 32 {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, &pk)
        .verify(payload, &sig)
        .is_ok()
}

/// Filters candidate bootstrap channels by user consent and local availability.
pub fn select_bootstrap_channels(
    allow_dns_tunnel: bool,
    allow_unified_push: bool,
    local_orbot_port: Option<u16>,
) -> Vec<BootstrapChannel> {
    DEFAULT_BOOTSTRAP_CASCADE
        .iter()
        .copied()
        .filter(|ch| match ch {
            BootstrapChannel::DnsTunnel => allow_dns_tunnel,
            BootstrapChannel::UnifiedPushCache => allow_unified_push,
            BootstrapChannel::LocalOrbotSocks5 => local_orbot_port.is_some(),
            BootstrapChannel::DohWithDesync
            | BootstrapChannel::CfEdge
            | BootstrapChannel::WebTunnel => true,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn verify_ed25519_bootstrap_accepts_valid_and_rejects_tampered() {
        let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&[0x7au8; 32]) else {
            panic!("keygen failed");
        };
        let payload = br#"{"endpoints":["wss://r1.example.com/ws"]}"#;
        let sig_hex = hex::encode(kp.sign(payload).as_ref());
        let pk_hex = hex::encode(kp.public_key().as_ref());
        assert!(verify_ed25519_bootstrap(payload, &sig_hex, &pk_hex));
        assert!(!verify_ed25519_bootstrap(
            br#"{"endpoints":["wss://evil.example.com/ws"]}"#,
            &sig_hex,
            &pk_hex
        ));
        assert!(!verify_ed25519_bootstrap(payload, "deadbeef", &pk_hex));
    }

    #[test]
    fn bootstrap_cascade_respects_user_consents() {
        let minimal = select_bootstrap_channels(false, false, None);
        assert_eq!(
            minimal,
            vec![
                BootstrapChannel::DohWithDesync,
                BootstrapChannel::CfEdge,
                BootstrapChannel::WebTunnel,
            ]
        );
        let full = select_bootstrap_channels(true, true, Some(9050));
        assert_eq!(full.len(), 6);
    }
}
