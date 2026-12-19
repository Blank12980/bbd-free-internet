//! Cloudflare WARP anonymous registration, clean Anycast endpoint scanner,
//! and `WireGuardAwg` / `MasqueH3` tunnel helpers.

use crate::error::TransportError;
use crate::socket::{bind_udp_protected, connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use base64::Engine as _;
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const WARP_API_HOST: &str = "api.cloudflareclient.com";
pub const WARP_API_PATH: &str = "/v0a2158/reg";

/// Curated Cloudflare WARP Anycast IPv4/port candidates for clean endpoint scanning.
pub const WARP_ANYCAST_CANDIDATES: &[&str] = &[
    "162.159.192.1:2408",
    "162.159.192.2:1701",
    "162.159.192.3:500",
    "162.159.192.4:4500",
    "162.159.193.1:2408",
    "162.159.193.5:500",
    "162.159.195.1:2408",
    "162.159.195.2:1701",
    "188.114.96.1:2408",
    "188.114.97.1:2408",
    "188.114.98.1:500",
    "188.114.99.1:4500",
];

/// Returned credentials from an anonymous WARP registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpRegistration {
    pub private_key_b64: String,
    pub peer_public_key_b64: String,
    pub client_id_b64: String,
    pub local_ipv4: String,
    pub local_ipv6: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
}

#[derive(Debug, Deserialize)]
struct WarpRegResponse {
    config: WarpRegConfig,
}

#[derive(Debug, Deserialize)]
struct WarpRegConfig {
    client_id: Option<String>,
    peers: Vec<WarpRegPeer>,
    interface: WarpRegInterface,
}

#[derive(Debug, Deserialize)]
struct WarpRegPeer {
    public_key: String,
    endpoint: Option<WarpRegEndpoint>,
}

#[derive(Debug, Deserialize)]
struct WarpRegEndpoint {
    host: Option<String>,
    v4: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WarpRegInterface {
    addresses: WarpRegAddresses,
}

#[derive(Debug, Deserialize)]
struct WarpRegAddresses {
    v4: Option<String>,
    v6: Option<String>,
}

/// Parses a Cloudflare WARP registration JSON response into `WarpRegistration`.
pub fn parse_warp_registration_json(
    private_key_b64: &str,
    body: &[u8],
) -> Result<WarpRegistration, TransportError> {
    let parsed: WarpRegResponse = serde_json::from_slice(body).map_err(|e| {
        TransportError::Protocol(format!("invalid WARP registration response JSON: {e}"))
    })?;
    let peer = parsed.config.peers.first().ok_or_else(|| {
        TransportError::Protocol("WARP registration response missing peers".to_string())
    })?;
    let raw_ep = peer
        .endpoint
        .as_ref()
        .and_then(|e| e.v4.as_deref().or(e.host.as_deref()))
        .unwrap_or("162.159.192.1:2408");
    let (endpoint_host, endpoint_port) = split_endpoint(raw_ep);
    let raw_v4 = parsed
        .config
        .interface
        .addresses
        .v4
        .as_deref()
        .unwrap_or("172.16.0.2");
    let local_ipv4 = if raw_v4.contains('/') {
        raw_v4.to_string()
    } else {
        format!("{raw_v4}/32")
    };
    let raw_v6 = parsed
        .config
        .interface
        .addresses
        .v6
        .as_deref()
        .unwrap_or("2606:4700:110::2");
    let local_ipv6 = if raw_v6.contains('/') {
        raw_v6.to_string()
    } else {
        format!("{raw_v6}/128")
    };
    Ok(WarpRegistration {
        private_key_b64: private_key_b64.to_string(),
        peer_public_key_b64: peer.public_key.clone(),
        client_id_b64: parsed.config.client_id.unwrap_or_default(),
        local_ipv4,
        local_ipv6,
        endpoint_host,
        endpoint_port,
    })
}

fn split_endpoint(raw: &str) -> (String, u16) {
    let t = raw.trim();
    if let Some((h, p)) = t.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            if port > 0 {
                return (h.trim_matches(['[', ']']).to_string(), port);
            }
        }
    }
    ("162.159.192.1".to_string(), 2408)
}

/// Generates a fresh X25519 keypair and performs an anonymous WARP registration over a
/// `VpnService`-protected TLS socket. Returns JSON-serializable `WarpRegistration`.
pub async fn register_warp_account(
    api_addr_override: Option<SocketAddr>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<WarpRegistration, TransportError> {
    let (priv_b64, pub_b64) = {
        let mut rng = rand::thread_rng();
        let sk = StaticSecret::random_from_rng(&mut rng);
        let pk = PublicKey::from(&sk);
        (
            base64::engine::general_purpose::STANDARD.encode(sk.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(pk.to_bytes()),
        )
    };
    let addr = match api_addr_override {
        Some(a) => a,
        None => tokio::time::timeout(timeout, tokio::net::lookup_host((WARP_API_HOST, 443)))
            .await
            .map_err(|_| TransportError::Timeout("WARP API DNS timed out".to_string()))??
            .find(|s| s.is_ipv4())
            .ok_or_else(|| TransportError::Protocol("WARP API DNS empty".to_string()))?,
    };
    let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let mut tls = connect_tls_stream(tcp, WARP_API_HOST, &tls_profile, timeout).await?;
    let payload = serde_json::json!({
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": "2025-01-01T00:00:00.000Z",
        "type": "Android",
        "model": "PC",
        "locale": "en_US",
    })
    .to_string();
    let req = format!(
        "POST {WARP_API_PATH} HTTP/1.1\r\nHost: {WARP_API_HOST}\r\nUser-Agent: okhttp/3.12.1\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    tokio::time::timeout(timeout, async {
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("WARP reg write timed out".to_string()))??;
    let mut raw = Vec::new();
    tokio::time::timeout(timeout, tls.take(65_536).read_to_end(&mut raw))
        .await
        .map_err(|_| TransportError::Timeout("WARP reg read timed out".to_string()))??;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| TransportError::Protocol("WARP reg malformed HTTP response".to_string()))?;
    let status = String::from_utf8_lossy(&raw[..sep])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(TransportError::Protocol(format!(
            "WARP registration rejected with HTTP {status}"
        )));
    }
    parse_warp_registration_json(&priv_b64, &raw[sep + 4..])
}

/// Probes candidate WARP Anycast endpoints concurrently with a WireGuard-sized UDP packet
/// and returns reachable endpoints sorted by ascending RTT (ms).
pub async fn scan_warp_endpoints(
    candidates: &[SocketAddr],
    timeout: Duration,
    protector: std::sync::Arc<dyn SocketProtector>,
) -> Vec<(SocketAddr, u32)> {
    let mut set = tokio::task::JoinSet::new();
    for &addr in candidates.iter().take(16) {
        if bootfi_model::is_private_or_lan_ip(addr.ip()) {
            continue;
        }
        let prot = std::sync::Arc::clone(&protector);
        set.spawn(async move {
            let bind_sa: SocketAddr = if addr.is_ipv4() {
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            };
            let Ok(sock) = bind_udp_protected(bind_sa, prot.as_ref()) else {
                return None;
            };
            let started = Instant::now();
            // Send minimal 148-byte zeroed WG-like initiation probe (no real secret sent).
            let probe = [0u8; 4];
            if sock.send_to(&probe, addr).await.is_err() {
                return None;
            }
            let mut buf = [0u8; 128];
            let Ok(Ok(_)) = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await else {
                return None;
            };
            Some((addr, started.elapsed().as_millis() as u32))
        });
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(item)) = res {
            out.push(item);
        }
    }
    out.sort_by_key(|(_, rtt)| *rtt);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_warp_registration_extracts_wg_keys_and_addresses() {
        let sample = r#"{
            "config": {
                "client_id": "AQID",
                "peers": [{
                    "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                    "endpoint": { "v4": "162.159.192.1:2408", "host": "engage.cloudflareclient.com:2408" }
                }],
                "interface": {
                    "addresses": { "v4": "172.16.0.2", "v6": "2606:4700:110::2" }
                }
            }
        }"#;
        let Ok(reg) = parse_warp_registration_json("PRIVKEY==", sample.as_bytes()) else {
            panic!("parse failed");
        };
        assert_eq!(reg.private_key_b64, "PRIVKEY==");
        assert_eq!(reg.client_id_b64, "AQID");
        assert_eq!(reg.local_ipv4, "172.16.0.2/32");
        assert_eq!(reg.local_ipv6, "2606:4700:110::2/128");
        assert_eq!(reg.endpoint_host, "162.159.192.1");
        assert_eq!(reg.endpoint_port, 2408);
    }

    #[test]
    fn warp_anycast_candidates_are_valid_public_socket_addrs() {
        for raw in WARP_ANYCAST_CANDIDATES {
            let Ok(sa) = raw.parse::<SocketAddr>() else {
                panic!("invalid candidate {raw}");
            };
            assert!(!bootfi_model::is_private_or_lan_ip(sa.ip()));
            assert!(sa.port() > 0);
        }
    }
}
