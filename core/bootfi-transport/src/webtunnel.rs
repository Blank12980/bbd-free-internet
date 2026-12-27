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

/// Options for `connect_webtunnel`.
pub struct WebTunnelConnectReq<'a> {
    pub cfg: &'a WebTunnelConfig,
    pub target_host: &'a str,
    pub target_port: u16,
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub edge_override: Option<SocketAddr>,
    pub outer_desync_override: Option<DesyncStrategy>,
    pub timeout: Duration,
}

/// Connects a `WebTunnel` stream using covert-path WebSocket Upgrade over TLS with outer desync
/// and Cloudflare clean-edge fallback.
pub async fn connect_webtunnel(
    req: WebTunnelConnectReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<(WssTcpTunnelStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let WebTunnelConnectReq {
        cfg,
        target_host,
        target_port,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        timeout,
    } = req;
    let trimmed = cfg.url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(TransportError::InvalidConfig(
            "WebTunnel URL must not contain whitespace or control chars".to_string(),
        ));
    }
    let wss_url = if trimmed
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        format!("wss://{}", &trimmed[8..])
    } else if trimmed
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case("wss://"))
    {
        format!("wss://{}", &trimmed[6..])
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
        crate::wss_relay::WssRelayConnectReq {
            cfg: &wss_cfg,
            target_host,
            target_port,
            auth_token: None,
            tls_profile: &wt_tls,
            compat,
            edge_override,
            outer_desync_override: effective_desync,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: true,
            timeout,
        },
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
        WebTunnelConnectReq {
            cfg,
            target_host: "example.com",
            target_port: 443,
            tls_profile,
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            timeout,
        },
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

    #[tokio::test]
    async fn webtunnel_validates_url_and_reports_refused_loopback() {
        let tls = TlsClientProfile::default();
        let compat = LocalCompatProfile::default();
        let noop = crate::socket::NoopProtector;

        for bad_url in [
            "",
            "http://example.com/p",
            "https://bad url/p",
            "https://a\nb/p",
        ] {
            let cfg = WebTunnelConfig {
                url: bad_url.to_string(),
                sni_override: None,
                desync_mode: TcpDesyncMode::Auto,
                sni_push_out: false,
                fingerprint: TlsFingerprintPreset::Chrome,
                allow_ipv6: false,
            };
            let res = connect_webtunnel(
                WebTunnelConnectReq {
                    cfg: &cfg,
                    target_host: "example.com",
                    target_port: 443,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: None,
                    outer_desync_override: None,
                    timeout: Duration::from_millis(200),
                },
                &noop,
            )
            .await;
            assert!(matches!(res, Err(TransportError::InvalidConfig(_))));
        }

        // Unreachable loopback port exercises wss:// normalization & probe_webtunnel error propagation
        let closed_port = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l.local_addr().map(|a| a.port()).unwrap_or(1),
            Err(e) => panic!("bind: {e}"),
        };
        let cfg = WebTunnelConfig {
            url: format!("wss://127.0.0.1:{closed_port}/wt"),
            sni_override: None,
            desync_mode: TcpDesyncMode::Auto,
            sni_push_out: true,
            fingerprint: TlsFingerprintPreset::Firefox,
            allow_ipv6: false,
        };
        assert!(
            probe_webtunnel(&cfg, &tls, Duration::from_millis(250), &noop)
                .await
                .is_err()
        );
    }
}
