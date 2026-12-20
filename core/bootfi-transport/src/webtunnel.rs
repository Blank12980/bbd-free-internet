//! `WebTunnel` transport (Tor-compatible covert-path WebSocket-over-HTTPS with outer desync,
//! CF clean-edge failover, and optional RFC 7685 SNI Push-Out).

use crate::error::TransportError;
use crate::local_compat::DesyncStrategy;
use crate::reality::build_impersonated_client_hello;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{
    connect_wss_tcp_relay_with_options, BoxedAsyncStream, RelayConnectMeta, WssTcpTunnelStream,
};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode, TlsFingerprintPreset, WssRelayConfig};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Configuration parameters for a `WebTunnel` covert-path HTTPS WebSocket bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebTunnelConfig {
    /// Covert HTTPS/WSS URL including secret path (e.g. `https://cover.example.com/secret-path`).
    pub url: String,
    pub sni_override: Option<String>,
    pub desync_mode: TcpDesyncMode,
    pub sni_push_out: bool,
    pub fingerprint: TlsFingerprintPreset,
    pub allow_ipv6: bool,
}

/// Builds a probe ClientHello with optional SNI Push-Out (> 1460B MSS) for WebTunnel diagnostics.
pub fn build_webtunnel_hello_preview(
    sni: &str,
    fingerprint: TlsFingerprintPreset,
    sni_push_out: bool,
) -> Vec<u8> {
    let (hs, _) = build_impersonated_client_hello(
        sni,
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x33u8; 32],
        &[b"http/1.1"],
        fingerprint,
        sni_push_out,
    );
    hs
}

/// Connects a `WebTunnel` stream using covert-path WebSocket Upgrade over TLS with outer desync
/// and Cloudflare clean-edge fallback.
#[allow(clippy::too_many_arguments)]
pub async fn connect_webtunnel(
    cfg: &WebTunnelConfig,
    target_host: &str,
    target_port: u16,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<DesyncStrategy>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(WssTcpTunnelStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let trimmed = cfg.url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(TransportError::InvalidConfig(
            "WebTunnel URL must not contain whitespace or control chars".to_string(),
        ));
    }
    let wss_url = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if trimmed.starts_with("wss://") {
        trimmed.to_string()
    } else {
        return Err(TransportError::InvalidConfig(
            "WebTunnel URL must start with https:// or wss://".to_string(),
        ));
    };
    let effective_desync = outer_desync_override.or_else(|| {
        (cfg.sni_push_out && cfg.desync_mode == TcpDesyncMode::Auto)
            .then_some(DesyncStrategy::TlsRecMicro16)
    });
    let mut wt_tls = tls_profile.clone();
    wt_tls.alpn_http11 = true;
    let wss_cfg = WssRelayConfig {
        url: wss_url,
        backup_urls: Vec::new(),
        sni_override: cfg.sni_override.clone(),
        auth_token_ref: None,
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
    };
    connect_wss_tcp_relay_with_options(
        &wss_cfg,
        target_host,
        target_port,
        None,
        &wt_tls,
        compat,
        edge_override,
        effective_desync,
        true,
        true,
        timeout,
        protector,
    )
    .await
}

/// Probes reachability of a `WebTunnel` endpoint.
pub async fn probe_webtunnel(
    cfg: &WebTunnelConfig,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let _ = connect_webtunnel(
        cfg,
        "example.com",
        443,
        tls_profile,
        &LocalCompatProfile::default(),
        None,
        None,
        timeout,
        protector,
    )
    .await?;
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webtunnel_sni_push_out_places_sni_past_1460_bytes() {
        let hs = build_webtunnel_hello_preview(
            "bridge.example.org",
            TlsFingerprintPreset::Firefox,
            true,
        );
        let pos = hs
            .windows(b"bridge.example.org".len())
            .position(|w| w == b"bridge.example.org");
        assert!(pos.is_some_and(|p| p > 1460));
    }
}
