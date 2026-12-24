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

fn verify_ed25519_raw(payload: &[u8], signature_hex: &str, pubkey_hex: &str) -> bool {
    let sig_hex = signature_hex.trim();
    let pk_hex = pubkey_hex.trim();
    if sig_hex.len() != 128
        || pk_hex.len() != 64
        || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !pk_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(pk) = hex::decode(pk_hex) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, &pk)
        .verify(payload, &sig)
        .is_ok()
}

/// Verifies a detached 64-byte Ed25519 signature (128 hex chars) over `payload` against a pinned
/// 32-byte Ed25519 public key (64 hex chars) using `ring`.
pub fn verify_ed25519_bootstrap(payload: &[u8], signature_hex: &str, pubkey_hex: &str) -> bool {
    if payload.is_empty() || payload.len() > 65_536 {
        return false;
    }
    verify_ed25519_raw(payload, signature_hex, pubkey_hex)
}

/// Envelope header parsed from domain-separated v2 signed bootstrap payloads.
#[derive(Debug, Deserialize)]
struct BootstrapEnvelopeV2 {
    seq: u64,
    expires_at_ms: u64,
}

/// Verifies a domain-separated Ed25519 bootstrap payload with expiry and monotonic anti-replay `seq`.
/// Returns `Some(seq)` when the signature is valid, unexpired (`now_ms <= expires_at_ms`), and `seq > last_seq`.
pub fn verify_ed25519_bootstrap_v2(
    domain: &str,
    payload: &[u8],
    signature_hex: &str,
    pubkey_hex: &str,
    now_ms: u64,
    last_seq: u64,
) -> Option<u64> {
    if domain.is_empty()
        || domain.as_bytes().contains(&0)
        || payload.is_empty()
        || payload.len() > 65_536
    {
        return None;
    }
    let mut framed = Vec::with_capacity(domain.len() + 1 + payload.len());
    framed.extend_from_slice(domain.as_bytes());
    framed.push(0);
    framed.extend_from_slice(payload);
    if !verify_ed25519_raw(&framed, signature_hex, pubkey_hex) {
        return None;
    }
    let env: BootstrapEnvelopeV2 = serde_json::from_slice(payload).ok()?;
    if env.seq <= last_seq || now_ms > env.expires_at_ms {
        return None;
    }
    Some(env.seq)
}

/// Filters candidate bootstrap channels by user consent and local availability.
pub fn select_bootstrap_channels(
    allow_dns_tunnel: bool,
    allow_unified_push: bool,
    allow_cf_edge: bool,
    local_orbot_port: Option<u16>,
) -> Vec<BootstrapChannel> {
    DEFAULT_BOOTSTRAP_CASCADE
        .iter()
        .copied()
        .filter(|ch| match ch {
            BootstrapChannel::DnsTunnel => allow_dns_tunnel,
            BootstrapChannel::UnifiedPushCache => allow_unified_push,
            BootstrapChannel::CfEdge => allow_cf_edge,
            BootstrapChannel::LocalOrbotSocks5 => matches!(local_orbot_port, Some(p) if p > 0),
            BootstrapChannel::DohWithDesync | BootstrapChannel::WebTunnel => true,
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
        let minimal = select_bootstrap_channels(false, false, true, None);
        assert_eq!(
            minimal,
            vec![
                BootstrapChannel::DohWithDesync,
                BootstrapChannel::CfEdge,
                BootstrapChannel::WebTunnel,
            ]
        );
        let no_cf = select_bootstrap_channels(false, false, false, Some(0));
        assert_eq!(
            no_cf,
            vec![BootstrapChannel::DohWithDesync, BootstrapChannel::WebTunnel,]
        );
        let full = select_bootstrap_channels(true, true, true, Some(9050));
        assert_eq!(full.len(), 6);
    }

    #[test]
    fn iter3_verify_ed25519_bootstrap_v2_64k_and_nul_domain_rejection() {
        let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&[0x42u8; 32]) else {
            panic!("keygen failed");
        };
        let pk_hex = hex::encode(kp.public_key().as_ref());
        let domain = "bootfi.bootstrap.v2";
        let prefix = br#"{"seq":7,"expires_at_ms":2000000,"pad":""#;
        let suffix = br#""}"#;
        let pad_len = 65_536 - prefix.len() - suffix.len();
        let mut payload = Vec::with_capacity(65_536);
        payload.extend_from_slice(prefix);
        payload.resize(prefix.len() + pad_len, b'a');
        payload.extend_from_slice(suffix);
        assert_eq!(payload.len(), 65_536);

        let mut framed = Vec::with_capacity(domain.len() + 1 + payload.len());
        framed.extend_from_slice(domain.as_bytes());
        framed.push(0);
        framed.extend_from_slice(&payload);
        let sig_hex = hex::encode(kp.sign(&framed).as_ref());

        assert_eq!(
            verify_ed25519_bootstrap_v2(domain, &payload, &sig_hex, &pk_hex, 1_000, 6),
            Some(7)
        );
        assert_eq!(
            verify_ed25519_bootstrap_v2("bad\0domain", &payload, &sig_hex, &pk_hex, 1_000, 6),
            None
        );
    }
}
